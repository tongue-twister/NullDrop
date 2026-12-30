//! Stateful, chunk-by-chunk STREAM sealer and opener with O(chunk) memory.
//! Supports wire format v1 and v2 (docs/FORMAT.md §1–§7, §10).

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

use crate::format::{
    FormatError, CHUNK_SIZE, HEADER_LEN, MAX_METADATA_BYTES, NONCE_PREFIX_LEN, SALT_LEN, TAG_LEN,
    VERSION, VERSION_V2,
};
use crate::metadata::{
    build_preamble_v2, compute_pad_len_v2, derive_cipher_for_version, validate_metadata_bytes,
    validate_preamble_any, V2_FIXED_PREFIX_SIZE,
};
use crate::stream::{
    build_nonce, build_preamble, compute_pad_len, csprng_io_error, derive_cipher,
    is_all_zero_nonce_prefix, FRAME_MAX_LEN, LEN_PREFIX_SIZE,
};

/// Prepared chunk framing and nonce ready for external AES-256-GCM encryption
/// (e.g., WebCrypto `crypto.subtle.encrypt`).
pub struct PreparedSealChunk {
    pub index: u32,
    pub is_final: bool,
    pub nonce: [u8; 12],
    pub framed_plaintext: Zeroizing<Vec<u8>>,
    pub include_preamble: bool,
}

/// Stateful incremental sealer producing chunk 0 = `preamble || frame_0`
/// and subsequent chunks = `frame_i`.
pub struct StreamSealer {
    cipher: Aes256Gcm,
    preamble: [u8; HEADER_LEN],
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    wire_version: u8,
    original_len: u64,
    metadata_len: u32,
    prefix_bytes: Zeroizing<Vec<u8>>,
    prefix_pos: usize,
    total_chunks: u32,
    total_wire_bytes: u64,
    chunk_idx: u32,
    file_bytes_remaining: u64,
    remaining_total: u64,
}

impl StreamSealer {
    /// Creates a new v1 sealer with a fresh random 20-byte salt and non-zero 7-byte nonce prefix.
    pub fn new(key: &[u8; 32], original_len: u64) -> Result<Self, FormatError> {
        let (salt, nonce_prefix) = random_salt_and_nonce_prefix()?;
        Self::init_v1(key, original_len, salt, nonce_prefix)
    }

    /// Creates a new v2 sealer with encrypted metadata (`<= 4096` valid UTF-8 bytes)
    /// and a fresh random 20-byte salt and non-zero 7-byte nonce prefix.
    pub fn new_v2(key: &[u8; 32], original_len: u64, metadata: &[u8]) -> Result<Self, FormatError> {
        validate_metadata_bytes(metadata)?;
        let (salt, nonce_prefix) = random_salt_and_nonce_prefix()?;
        Self::init_v2(key, original_len, metadata, salt, nonce_prefix)
    }

    /// Deterministic v1 constructor for KAT vector cross-checking.
    #[cfg(feature = "test-vectors")]
    pub fn new_deterministic(
        key: &[u8; 32],
        original_len: u64,
        salt: [u8; SALT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
    ) -> Result<Self, FormatError> {
        Self::init_v1(key, original_len, salt, nonce_prefix)
    }

    /// Deterministic v2 constructor for KAT vector cross-checking.
    #[cfg(feature = "test-vectors")]
    pub fn new_v2_deterministic(
        key: &[u8; 32],
        original_len: u64,
        metadata: &[u8],
        salt: [u8; SALT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
    ) -> Result<Self, FormatError> {
        Self::init_v2(key, original_len, metadata, salt, nonce_prefix)
    }

    fn init_v1(
        key: &[u8; 32],
        original_len: u64,
        salt: [u8; SALT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
    ) -> Result<Self, FormatError> {
        if is_all_zero_nonce_prefix(&nonce_prefix) {
            return Err(FormatError::HeaderNoncePrefixZero);
        }

        let preamble = build_preamble(&salt, &nonce_prefix);
        let cipher = derive_cipher(key, &salt)?;
        let pad_len = compute_pad_len(original_len)?;

        let prefix_bytes = Zeroizing::new(original_len.to_be_bytes().to_vec());
        let total_plaintext_len = (LEN_PREFIX_SIZE as u64)
            .checked_add(original_len)
            .and_then(|v| v.checked_add(pad_len))
            .ok_or(FormatError::LengthPrefixInvalid)?;
        let chunk_size_u64 = u64::from(CHUNK_SIZE);
        let total_chunks_u64 = total_plaintext_len.div_ceil(chunk_size_u64);
        let total_chunks =
            u32::try_from(total_chunks_u64).map_err(|_| FormatError::LengthPrefixInvalid)?;

        let total_wire_bytes = (HEADER_LEN as u64)
            .checked_add(total_plaintext_len)
            .and_then(|v| v.checked_add((TAG_LEN as u64).checked_mul(total_chunks_u64)?))
            .ok_or(FormatError::LengthPrefixInvalid)?;

        Ok(Self {
            cipher,
            preamble,
            nonce_prefix,
            wire_version: VERSION,
            original_len,
            metadata_len: 0,
            prefix_bytes,
            prefix_pos: 0,
            total_chunks,
            total_wire_bytes,
            chunk_idx: 0,
            file_bytes_remaining: original_len,
            remaining_total: total_plaintext_len,
        })
    }

    fn init_v2(
        key: &[u8; 32],
        original_len: u64,
        metadata: &[u8],
        salt: [u8; SALT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
    ) -> Result<Self, FormatError> {
        validate_metadata_bytes(metadata)?;
        if is_all_zero_nonce_prefix(&nonce_prefix) {
            return Err(FormatError::HeaderNoncePrefixZero);
        }

        let metadata_len = metadata.len() as u32;
        let preamble = build_preamble_v2(&salt, &nonce_prefix);
        let cipher = derive_cipher_for_version(key, &salt, VERSION_V2)?;
        let pad_len = compute_pad_len_v2(original_len, metadata_len)?;

        let mut prefix_bytes =
            Zeroizing::new(Vec::with_capacity(V2_FIXED_PREFIX_SIZE + metadata.len()));
        prefix_bytes.extend_from_slice(&original_len.to_be_bytes());
        prefix_bytes.extend_from_slice(&metadata_len.to_be_bytes());
        prefix_bytes.extend_from_slice(metadata);

        let total_plaintext_len = (prefix_bytes.len() as u64)
            .checked_add(original_len)
            .and_then(|v| v.checked_add(pad_len))
            .ok_or(FormatError::LengthPrefixInvalid)?;
        let chunk_size_u64 = u64::from(CHUNK_SIZE);
        let total_chunks_u64 = total_plaintext_len.div_ceil(chunk_size_u64);
        let total_chunks =
            u32::try_from(total_chunks_u64).map_err(|_| FormatError::LengthPrefixInvalid)?;

        let total_wire_bytes = (HEADER_LEN as u64)
            .checked_add(total_plaintext_len)
            .and_then(|v| v.checked_add((TAG_LEN as u64).checked_mul(total_chunks_u64)?))
            .ok_or(FormatError::LengthPrefixInvalid)?;

        Ok(Self {
            cipher,
            preamble,
            nonce_prefix,
            wire_version: VERSION_V2,
            original_len,
            metadata_len,
            prefix_bytes,
            prefix_pos: 0,
            total_chunks,
            total_wire_bytes,
            chunk_idx: 0,
            file_bytes_remaining: original_len,
            remaining_total: total_plaintext_len,
        })
    }

    /// Resumes an interrupted v1 sealing session at `start_chunk_idx` using the
    /// persisted `salt` and `nonce_prefix` from the original `StreamSealer`.
    ///
    /// # Security
    /// Reusing `(key, salt, nonce_prefix)` with different plaintext causes
    /// catastrophic AES-256-GCM nonce reuse (confidentiality and authenticity
    /// loss). Callers MUST ONLY resume with the exact same immutable input
    /// stream and MUST start a fresh `StreamSealer::new` if the input changes.
    pub fn resume(
        key: &[u8; 32],
        original_len: u64,
        salt: [u8; SALT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
        start_chunk_idx: u32,
    ) -> Result<Self, FormatError> {
        let sealer = Self::init_v1(key, original_len, salt, nonce_prefix)?;
        Self::fast_forward(sealer, start_chunk_idx)
    }

    /// Resumes an interrupted v2 sealing session at `start_chunk_idx` using the
    /// persisted `metadata`, `salt`, and `nonce_prefix`.
    ///
    /// Note: `metadata` may be any valid UTF-8 bytes of length `metadata_len`
    /// when `start_chunk_idx > 0` (chunk 0 was already sealed and uploaded),
    /// or the exact original metadata bytes when `start_chunk_idx == 0`.
    ///
    /// # Security
    /// Reusing `(key, salt, nonce_prefix)` with different plaintext or metadata
    /// causes catastrophic AES-256-GCM nonce reuse (confidentiality and
    /// authenticity loss). Callers MUST ONLY resume with the exact same
    /// immutable input stream and MUST start a fresh `StreamSealer::new_v2` if
    /// the input or metadata changes.
    pub fn resume_v2(
        key: &[u8; 32],
        original_len: u64,
        metadata: &[u8],
        salt: [u8; SALT_LEN],
        nonce_prefix: [u8; NONCE_PREFIX_LEN],
        start_chunk_idx: u32,
    ) -> Result<Self, FormatError> {
        let sealer = Self::init_v2(key, original_len, metadata, salt, nonce_prefix)?;
        Self::fast_forward(sealer, start_chunk_idx)
    }

    fn fast_forward(mut sealer: Self, start_chunk_idx: u32) -> Result<Self, FormatError> {
        if start_chunk_idx > sealer.total_chunks {
            return Err(FormatError::ChunkAuth);
        }
        if start_chunk_idx == 0 {
            return Ok(sealer);
        }

        let prefix_len = sealer.prefix_bytes.len();
        let total_plaintext_len = sealer.remaining_total;
        let skipped_plaintext = u64::from(start_chunk_idx)
            .checked_mul(u64::from(CHUNK_SIZE))
            .ok_or(FormatError::ChunkAuth)?
            .min(total_plaintext_len);
        let skipped_file = skipped_plaintext
            .saturating_sub(prefix_len as u64)
            .min(sealer.original_len);

        sealer.chunk_idx = start_chunk_idx;
        sealer.prefix_pos = prefix_len;
        sealer.file_bytes_remaining = sealer.original_len - skipped_file;
        sealer.remaining_total = total_plaintext_len - skipped_plaintext;
        Ok(sealer)
    }

    /// Returns the 40-byte stream preamble (used as AAD for every chunk).
    pub fn preamble(&self) -> [u8; HEADER_LEN] {
        self.preamble
    }

    /// Returns the wire format version (`1` or `2`).
    pub fn wire_version(&self) -> u8 {
        self.wire_version
    }

    /// Returns the v2 metadata length in bytes (`0` for v1 or empty v2 metadata).
    pub fn metadata_len(&self) -> u32 {
        self.metadata_len
    }

    /// Returns the 20-byte per-stream HKDF salt.
    pub fn salt(&self) -> [u8; SALT_LEN] {
        let mut out = [0u8; SALT_LEN];
        out.copy_from_slice(&self.preamble[8..8 + SALT_LEN]);
        out
    }

    /// Returns the 7-byte per-stream nonce prefix.
    pub fn nonce_prefix(&self) -> [u8; NONCE_PREFIX_LEN] {
        self.nonce_prefix
    }

    /// Returns the next chunk index to be sealed.
    pub fn current_chunk_index(&self) -> u32 {
        self.chunk_idx
    }

    /// Returns the number of input file bytes already consumed.
    pub fn file_offset(&self) -> u64 {
        self.original_len - self.file_bytes_remaining
    }

    /// Exact total wire bytes across all chunks (40-byte preamble + all frames).
    pub fn total_wire_bytes(&self) -> u64 {
        self.total_wire_bytes
    }

    /// Exact total chunk count (`>= 1`).
    pub fn total_chunks(&self) -> u32 {
        self.total_chunks
    }

    /// Returns `true` once all chunks have been emitted.
    pub fn is_done(&self) -> bool {
        self.chunk_idx >= self.total_chunks
    }

    /// Returns `true` if the next chunk to be emitted is the final chunk.
    pub fn next_is_final(&self) -> bool {
        !self.is_done() && self.chunk_idx + 1 == self.total_chunks
    }

    /// Exact number of file plaintext bytes expected by the next `seal_next_chunk` call.
    pub fn next_plaintext_needed(&self) -> usize {
        if self.is_done() {
            return 0;
        }
        let this_len = self.remaining_total.min(u64::from(CHUNK_SIZE)) as usize;
        let prefix_here = (self.prefix_bytes.len() - self.prefix_pos).min(this_len);
        let space_for_file = this_len - prefix_here;
        self.file_bytes_remaining.min(space_for_file as u64) as usize
    }

    /// Prepares the next framed plaintext chunk and 12-byte nonce without
    /// encrypting, advancing the sealer state identically to [`Self::seal_next_chunk`].
    ///
    /// Intended for external AES-256-GCM encryption (e.g., WebCrypto `crypto.subtle.encrypt`)
    /// using [`Self::preamble`] as AAD.
    pub fn prepare_next_chunk(
        &mut self,
        plaintext_slice: &[u8],
    ) -> Result<PreparedSealChunk, FormatError> {
        if self.is_done() {
            return Err(FormatError::ChunkAuth);
        }

        let expected = self.next_plaintext_needed();
        if plaintext_slice.len() != expected {
            return Err(FormatError::ChunkAuth);
        }

        let this_len = self.remaining_total.min(u64::from(CHUNK_SIZE)) as usize;
        let mut chunk_buf = Zeroizing::new(vec![0u8; this_len]);
        let mut offset = 0usize;

        if self.prefix_pos < self.prefix_bytes.len() && offset < this_len {
            let take = (self.prefix_bytes.len() - self.prefix_pos).min(this_len - offset);
            chunk_buf[offset..offset + take]
                .copy_from_slice(&self.prefix_bytes[self.prefix_pos..self.prefix_pos + take]);
            self.prefix_pos += take;
            offset += take;
        }

        if !plaintext_slice.is_empty() {
            chunk_buf[offset..offset + plaintext_slice.len()].copy_from_slice(plaintext_slice);
            self.file_bytes_remaining -= plaintext_slice.len() as u64;
            offset += plaintext_slice.len();
        }

        // Remaining bytes in chunk_buf[offset..this_len] are already 0x00 padding.
        let _ = offset;

        let index = self.chunk_idx;
        let is_final = index + 1 == self.total_chunks;
        let nonce = build_nonce(&self.nonce_prefix, index, is_final);

        self.chunk_idx += 1;
        self.remaining_total -= this_len as u64;

        Ok(PreparedSealChunk {
            index,
            is_final,
            nonce,
            framed_plaintext: chunk_buf,
            include_preamble: index == 0,
        })
    }

    /// Seals the next chunk from `plaintext_slice` (which MUST have length
    /// equal to `next_plaintext_needed()`).
    ///
    /// Chunk 0 returns `40-byte preamble || frame_0`; subsequent chunks return `frame_i`.
    /// Also returns `is_final` for this chunk.
    pub fn seal_next_chunk(
        &mut self,
        plaintext_slice: &[u8],
    ) -> Result<(Vec<u8>, bool), FormatError> {
        let prepared = self.prepare_next_chunk(plaintext_slice)?;
        let nonce = Nonce::from_slice(&prepared.nonce);
        let ciphertext = self
            .cipher
            .encrypt(
                nonce,
                Payload {
                    msg: prepared.framed_plaintext.as_slice(),
                    aad: &self.preamble,
                },
            )
            .map_err(|_| FormatError::ChunkAuth)?;

        let out = if prepared.include_preamble {
            let mut combined = Vec::with_capacity(HEADER_LEN + ciphertext.len());
            combined.extend_from_slice(&self.preamble);
            combined.extend_from_slice(&ciphertext);
            combined
        } else {
            ciphertext
        };

        Ok((out, prepared.is_final))
    }
}

fn random_salt_and_nonce_prefix() -> Result<([u8; SALT_LEN], [u8; NONCE_PREFIX_LEN]), FormatError> {
    let mut salt = [0u8; SALT_LEN];
    getrandom::getrandom(&mut salt).map_err(csprng_io_error)?;

    let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
    loop {
        getrandom::getrandom(&mut nonce_prefix).map_err(csprng_io_error)?;
        if !is_all_zero_nonce_prefix(&nonce_prefix) {
            break;
        }
    }
    Ok((salt, nonce_prefix))
}

/// Stateful incremental opener validating the 40-byte preamble (auto-detecting
/// wire format v1 and v2) and decrypting frames `0..N-1` in order with O(chunk) memory.
pub struct StreamOpener {
    cipher: Aes256Gcm,
    preamble: [u8; HEADER_LEN],
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    wire_version: u8,
    expected_index: u32,
    done: bool,
    poisoned: bool,
    len_prefix_buf: [u8; LEN_PREFIX_SIZE],
    len_prefix_filled: usize,
    declared_len: Option<u64>,
    metadata_len: Option<u32>,
    metadata_bytes: Option<Zeroizing<Vec<u8>>>,
    emitted_file_bytes: u64,
    total_decrypted_bytes: u64,
}

impl StreamOpener {
    /// Validates the 40-byte preamble (v1 `0x01` or v2 `0x02`) and initializes
    /// the stream cipher with the version-matched HKDF info.
    pub fn new(key: &[u8; 32], preamble_bytes: &[u8]) -> Result<Self, FormatError> {
        let preamble: [u8; HEADER_LEN] = preamble_bytes
            .try_into()
            .map_err(|_| FormatError::ChunkAuth)?;
        let (wire_version, salt, nonce_prefix) = validate_preamble_any(&preamble)?;
        let cipher = derive_cipher_for_version(key, &salt, wire_version)?;

        Ok(Self {
            cipher,
            preamble,
            nonce_prefix,
            wire_version,
            expected_index: 0,
            done: false,
            poisoned: false,
            len_prefix_buf: [0u8; LEN_PREFIX_SIZE],
            len_prefix_filled: 0,
            declared_len: None,
            metadata_len: None,
            metadata_bytes: None,
            emitted_file_bytes: 0,
            total_decrypted_bytes: 0,
        })
    }

    /// Resumes an interrupted v1 download at `next_index` using saved non-secret
    /// stream progress metadata.
    pub fn resume(
        key: &[u8; 32],
        preamble_bytes: &[u8],
        next_index: u32,
        declared_len: u64,
        emitted_file_bytes: u64,
        total_decrypted_bytes: u64,
    ) -> Result<Self, FormatError> {
        let mut opener = Self::new(key, preamble_bytes)?;
        if opener.wire_version != VERSION {
            return Err(FormatError::HeaderVersion);
        }
        if next_index == 0 {
            if emitted_file_bytes != 0 || total_decrypted_bytes != 0 {
                return Err(FormatError::ChunkAuth);
            }
            return Ok(opener);
        }

        let expected_decrypted = u64::from(next_index)
            .checked_mul(u64::from(CHUNK_SIZE))
            .ok_or(FormatError::ChunkAuth)?;
        if total_decrypted_bytes != expected_decrypted {
            return Err(FormatError::ChunkAuth);
        }
        let expected_emitted =
            declared_len.min(total_decrypted_bytes.saturating_sub(LEN_PREFIX_SIZE as u64));
        if emitted_file_bytes != expected_emitted {
            return Err(FormatError::ChunkAuth);
        }

        opener.expected_index = next_index;
        opener.len_prefix_buf = declared_len.to_be_bytes();
        opener.len_prefix_filled = LEN_PREFIX_SIZE;
        opener.declared_len = Some(declared_len);
        opener.emitted_file_bytes = emitted_file_bytes;
        opener.total_decrypted_bytes = total_decrypted_bytes;
        Ok(opener)
    }

    /// Resumes an interrupted v2 download at `next_index` using saved non-secret
    /// stream progress metadata (including `metadata_len` and `metadata_bytes`).
    #[allow(clippy::too_many_arguments)]
    pub fn resume_v2(
        key: &[u8; 32],
        preamble_bytes: &[u8],
        next_index: u32,
        declared_len: u64,
        metadata_len: u32,
        metadata_bytes: Vec<u8>,
        emitted_file_bytes: u64,
        total_decrypted_bytes: u64,
    ) -> Result<Self, FormatError> {
        let mut opener = Self::new(key, preamble_bytes)?;
        if opener.wire_version != VERSION_V2 {
            return Err(FormatError::HeaderVersion);
        }
        if metadata_bytes.len() != metadata_len as usize {
            return Err(FormatError::ChunkAuth);
        }
        validate_metadata_bytes(&metadata_bytes)?;
        if next_index == 0 {
            if emitted_file_bytes != 0 || total_decrypted_bytes != 0 {
                return Err(FormatError::ChunkAuth);
            }
            return Ok(opener);
        }

        let expected_decrypted = u64::from(next_index)
            .checked_mul(u64::from(CHUNK_SIZE))
            .ok_or(FormatError::ChunkAuth)?;
        if total_decrypted_bytes != expected_decrypted {
            return Err(FormatError::ChunkAuth);
        }
        let prefix_len = (V2_FIXED_PREFIX_SIZE as u64)
            .checked_add(u64::from(metadata_len))
            .ok_or(FormatError::LengthPrefixInvalid)?;
        let expected_emitted = declared_len.min(total_decrypted_bytes.saturating_sub(prefix_len));
        if emitted_file_bytes != expected_emitted {
            return Err(FormatError::ChunkAuth);
        }

        opener.expected_index = next_index;
        opener.len_prefix_buf = declared_len.to_be_bytes();
        opener.len_prefix_filled = LEN_PREFIX_SIZE;
        opener.declared_len = Some(declared_len);
        opener.metadata_len = Some(metadata_len);
        opener.metadata_bytes = Some(Zeroizing::new(metadata_bytes));
        opener.emitted_file_bytes = emitted_file_bytes;
        opener.total_decrypted_bytes = total_decrypted_bytes;
        Ok(opener)
    }

    /// Returns the 40-byte stream preamble (used as AAD for every chunk).
    pub fn preamble(&self) -> [u8; HEADER_LEN] {
        self.preamble
    }

    /// Permanently poisons this opener so all subsequent calls fail with
    /// [`FormatError::ChunkAuth`]. Call this if an external AEAD decrypt fails.
    pub fn poison(&mut self) {
        self.poisoned = true;
    }

    /// Returns `true` if this opener has been poisoned by an earlier error.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Returns the wire format version (`1` or `2`).
    pub fn wire_version(&self) -> u8 {
        self.wire_version
    }

    /// Returns the decrypted v2 metadata bytes once chunk 0 has been opened
    /// (`None` for v1 streams or before chunk 0 is opened).
    pub fn metadata_bytes(&self) -> Option<&[u8]> {
        self.metadata_bytes.as_ref().map(|v| v.as_slice())
    }

    /// Returns the v2 metadata length in bytes once chunk 0 has been opened.
    pub fn metadata_len(&self) -> Option<u32> {
        self.metadata_len
    }

    /// Returns the next expected chunk index.
    pub fn next_index(&self) -> u32 {
        self.expected_index
    }

    /// Returns the declared original file length once chunk 0 has been opened.
    pub fn declared_len(&self) -> Option<u64> {
        self.declared_len
    }

    /// Returns the number of original file bytes emitted so far.
    pub fn emitted_file_bytes(&self) -> u64 {
        self.emitted_file_bytes
    }

    /// Returns the total decrypted plaintext bytes (including length prefix, metadata, and padding) so far.
    pub fn total_decrypted_bytes(&self) -> u64 {
        self.total_decrypted_bytes
    }

    /// Returns `true` after the final chunk has been successfully opened.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Validates monotonicity, frame length bounds, and derives the 12-byte
    /// nonce for opening chunk `index` via an external AES-256-GCM decryptor
    /// (e.g., WebCrypto `crypto.subtle.decrypt`). Does not advance `expected_index`;
    /// any validation error permanently poisons the opener.
    pub fn prepare_open_chunk(
        &mut self,
        index: u32,
        frame_len: usize,
        is_final: bool,
    ) -> Result<[u8; 12], FormatError> {
        match self.prepare_open_chunk_inner(index, frame_len, is_final) {
            Ok(nonce) => Ok(nonce),
            Err(e) => {
                self.poisoned = true;
                Err(e)
            }
        }
    }

    fn prepare_open_chunk_inner(
        &self,
        index: u32,
        frame_len: usize,
        is_final: bool,
    ) -> Result<[u8; 12], FormatError> {
        if self.poisoned || self.done || index != self.expected_index {
            return Err(FormatError::ChunkAuth);
        }
        if !(TAG_LEN..=FRAME_MAX_LEN).contains(&frame_len) {
            return Err(FormatError::ChunkAuth);
        }
        if !is_final && frame_len != FRAME_MAX_LEN {
            return Err(FormatError::ChunkAuth);
        }
        Ok(build_nonce(&self.nonce_prefix, index, is_final))
    }

    /// Validates a contiguous batch of frames starting at `expected_index` and
    /// derives their 12-byte nonces without advancing `expected_index`. Any
    /// validation error permanently poisons the opener; callers must still feed
    /// decrypted plaintexts into [`Self::finish_open_chunk`] strictly in index
    /// order `start_index..start_index + frame_lens.len()`.
    pub fn prepare_open_batch(
        &mut self,
        start_index: u32,
        frame_lens: &[usize],
        final_flags: &[bool],
    ) -> Result<Vec<[u8; 12]>, FormatError> {
        match self.prepare_open_batch_inner(start_index, frame_lens, final_flags) {
            Ok(nonces) => Ok(nonces),
            Err(e) => {
                self.poisoned = true;
                Err(e)
            }
        }
    }

    fn prepare_open_batch_inner(
        &self,
        start_index: u32,
        frame_lens: &[usize],
        final_flags: &[bool],
    ) -> Result<Vec<[u8; 12]>, FormatError> {
        if self.poisoned
            || self.done
            || start_index != self.expected_index
            || frame_lens.is_empty()
            || frame_lens.len() != final_flags.len()
        {
            return Err(FormatError::ChunkAuth);
        }
        let mut nonces = Vec::with_capacity(frame_lens.len());
        let mut seen_final = false;
        for (offset, (&frame_len, &is_final)) in
            frame_lens.iter().zip(final_flags.iter()).enumerate()
        {
            if seen_final {
                return Err(FormatError::ChunkAuth);
            }
            let offset_u32 = u32::try_from(offset).map_err(|_| FormatError::ChunkAuth)?;
            let index = start_index
                .checked_add(offset_u32)
                .ok_or(FormatError::ChunkAuth)?;
            if !(TAG_LEN..=FRAME_MAX_LEN).contains(&frame_len) {
                return Err(FormatError::ChunkAuth);
            }
            if !is_final && frame_len != FRAME_MAX_LEN {
                return Err(FormatError::ChunkAuth);
            }
            nonces.push(build_nonce(&self.nonce_prefix, index, is_final));
            if is_final {
                seen_final = true;
            }
        }
        Ok(nonces)
    }

    /// Validates an already-authenticated chunk plaintext, parses v1/v2 length
    /// prefix and metadata, strips padding, and advances opener state.
    /// Any error permanently poisons the opener.
    pub fn finish_open_chunk(
        &mut self,
        index: u32,
        plaintext: &[u8],
        is_final: bool,
    ) -> Result<Vec<u8>, FormatError> {
        if self.poisoned {
            return Err(FormatError::ChunkAuth);
        }
        match self.finish_open_chunk_inner(index, plaintext, is_final) {
            Ok(out) => Ok(out),
            Err(e) => {
                self.poisoned = true;
                Err(e)
            }
        }
    }

    fn finish_open_chunk_inner(
        &mut self,
        index: u32,
        plaintext: &[u8],
        is_final: bool,
    ) -> Result<Vec<u8>, FormatError> {
        if self.done || index != self.expected_index {
            return Err(FormatError::ChunkAuth);
        }
        if plaintext.len() > CHUNK_SIZE as usize {
            return Err(FormatError::ChunkAuth);
        }
        if !is_final && plaintext.len() != CHUNK_SIZE as usize {
            return Err(FormatError::ChunkAuth);
        }

        self.total_decrypted_bytes = self
            .total_decrypted_bytes
            .checked_add(plaintext.len() as u64)
            .ok_or(FormatError::LengthPrefixInvalid)?;

        let mut slice: &[u8] = plaintext;
        if self.wire_version == VERSION_V2 {
            if index == 0 {
                if slice.len() < V2_FIXED_PREFIX_SIZE {
                    return Err(FormatError::LengthPrefixInvalid);
                }
                let orig_len =
                    u64::from_be_bytes(slice[0..LEN_PREFIX_SIZE].try_into().expect("8 bytes"));
                let meta_len_u32 = u32::from_be_bytes(
                    slice[LEN_PREFIX_SIZE..V2_FIXED_PREFIX_SIZE]
                        .try_into()
                        .expect("4 bytes"),
                );
                let meta_len = meta_len_u32 as usize;
                if meta_len > MAX_METADATA_BYTES {
                    return Err(FormatError::MetadataTooLarge(meta_len, MAX_METADATA_BYTES));
                }
                let header_end = V2_FIXED_PREFIX_SIZE + meta_len;
                if slice.len() < header_end {
                    return Err(FormatError::LengthPrefixInvalid);
                }
                let meta = &slice[V2_FIXED_PREFIX_SIZE..header_end];
                validate_metadata_bytes(meta)?;

                self.len_prefix_buf = orig_len.to_be_bytes();
                self.len_prefix_filled = LEN_PREFIX_SIZE;
                self.declared_len = Some(orig_len);
                self.metadata_len = Some(meta_len_u32);
                self.metadata_bytes = Some(Zeroizing::new(meta.to_vec()));
                slice = &slice[header_end..];
            }
        } else if self.len_prefix_filled < LEN_PREFIX_SIZE {
            let need = LEN_PREFIX_SIZE - self.len_prefix_filled;
            let take = need.min(slice.len());
            self.len_prefix_buf[self.len_prefix_filled..self.len_prefix_filled + take]
                .copy_from_slice(&slice[..take]);
            self.len_prefix_filled += take;
            slice = &slice[take..];

            if self.len_prefix_filled == LEN_PREFIX_SIZE {
                self.declared_len = Some(u64::from_be_bytes(self.len_prefix_buf));
            }
        }

        let mut out = Vec::new();
        if let Some(target_len) = self.declared_len {
            if self.emitted_file_bytes < target_len && !slice.is_empty() {
                let remaining = target_len - self.emitted_file_bytes;
                let to_emit = usize::try_from(remaining)
                    .unwrap_or(usize::MAX)
                    .min(slice.len());
                out.extend_from_slice(&slice[..to_emit]);
                self.emitted_file_bytes += to_emit as u64;
            }
        }

        if is_final {
            let Some(target_len) = self.declared_len else {
                return Err(FormatError::LengthPrefixInvalid);
            };
            let prefix_total = if self.wire_version == VERSION_V2 {
                let meta_len = self.metadata_len.ok_or(FormatError::LengthPrefixInvalid)?;
                (V2_FIXED_PREFIX_SIZE as u64)
                    .checked_add(u64::from(meta_len))
                    .ok_or(FormatError::LengthPrefixInvalid)?
            } else {
                LEN_PREFIX_SIZE as u64
            };
            let available_body = self
                .total_decrypted_bytes
                .checked_sub(prefix_total)
                .ok_or(FormatError::LengthPrefixInvalid)?;
            if target_len > available_body {
                return Err(FormatError::LengthPrefixInvalid);
            }
            self.done = true;
        } else {
            self.expected_index = self
                .expected_index
                .checked_add(1)
                .ok_or(FormatError::ChunkAuth)?;
        }

        Ok(out)
    }

    /// Opens and authenticates frame `index`, returning only the file plaintext
    /// bytes belonging to this chunk (length prefix, v2 metadata, and padding stripped).
    pub fn open_chunk(
        &mut self,
        index: u32,
        frame: &[u8],
        is_final: bool,
    ) -> Result<Vec<u8>, FormatError> {
        let nonce_bytes = match self.prepare_open_chunk(index, frame.len(), is_final) {
            Ok(n) => n,
            Err(e) => {
                self.poisoned = true;
                return Err(e);
            }
        };
        let nonce = Nonce::from_slice(&nonce_bytes);
        let plaintext = match self.cipher.decrypt(
            nonce,
            Payload {
                msg: frame,
                aad: &self.preamble,
            },
        ) {
            Ok(pt) => Zeroizing::new(pt),
            Err(_) => {
                self.poisoned = true;
                return Err(FormatError::ChunkAuth);
            }
        };
        self.finish_open_chunk(index, &plaintext, is_final)
    }
}
