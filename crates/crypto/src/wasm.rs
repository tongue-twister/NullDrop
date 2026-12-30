//! Thin `wasm-bindgen` adapter over the pure-Rust incremental API.
//! Compiled only for `target_arch = "wasm32"`.

use std::fmt::Write as _;

use sha2::{Digest, Sha256};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::incremental::{PreparedSealChunk, StreamOpener, StreamSealer};
use crate::metadata::derive_stream_key_from_preamble;
use crate::password::{
    unwrap_dek_with_password, wrap_dek_with_password, SALT_LEN as PW_SALT_LEN, WRAPPED_DEK_LEN,
};

const MAX_SAFE_INTEGER_F64: f64 = 9_007_199_254_740_991.0; // 2^53 - 1

/// Generates a 32-byte random DEK using the browser CSPRNG (`crypto.getRandomValues`).
#[wasm_bindgen(js_name = generateFileKey)]
pub fn wasm_generate_file_key() -> Result<Vec<u8>, JsValue> {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(key.as_mut()).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(key.to_vec())
}

/// Validates a 40-byte v1 or v2 preamble and derives the 32-byte per-stream
/// AES-256-GCM key via HKDF-SHA256 for immediate import into WebCrypto.
#[wasm_bindgen(js_name = deriveStreamKey)]
pub fn wasm_derive_stream_key(key: Vec<u8>, preamble: &[u8]) -> Result<Vec<u8>, JsValue> {
    let key = Zeroizing::new(key);
    let key_arr = Zeroizing::new(
        <[u8; 32]>::try_from(key.as_slice())
            .map_err(|_| JsValue::from_str("key must be 32 bytes"))?,
    );
    let stream_key = derive_stream_key_from_preamble(&key_arr, preamble)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(stream_key.to_vec())
}

/// Prepared chunk framing and nonce ready for WebCrypto `crypto.subtle.encrypt`.
#[wasm_bindgen(js_name = PreparedSealChunk)]
pub struct WasmPreparedSealChunk {
    inner: PreparedSealChunk,
}

#[wasm_bindgen(js_class = PreparedSealChunk)]
impl WasmPreparedSealChunk {
    pub fn index(&self) -> u32 {
        self.inner.index
    }

    #[wasm_bindgen(js_name = isFinal)]
    pub fn is_final(&self) -> bool {
        self.inner.is_final
    }

    #[wasm_bindgen(js_name = includePreamble)]
    pub fn include_preamble(&self) -> bool {
        self.inner.include_preamble
    }

    pub fn nonce(&self) -> Vec<u8> {
        self.inner.nonce.to_vec()
    }

    #[wasm_bindgen(js_name = framedPlaintext)]
    pub fn framed_plaintext(&self) -> Vec<u8> {
        self.inner.framed_plaintext.as_slice().to_vec()
    }
}

/// Result of wrapping a 32-byte DEK with a password in WASM.
#[wasm_bindgen]
pub struct WrappedDek {
    salt: Vec<u8>,
    wrapped: Vec<u8>,
}

#[wasm_bindgen]
impl WrappedDek {
    #[wasm_bindgen(getter)]
    pub fn salt(&self) -> Vec<u8> {
        self.salt.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn wrapped(&self) -> Vec<u8> {
        self.wrapped.clone()
    }
}

/// Wraps a 32-byte DEK with a UTF-8 password using Argon2id + AES-256-GCM.
#[wasm_bindgen]
pub fn wrap_dek_with_password_wasm(password: String, dek: Vec<u8>) -> Result<WrappedDek, JsValue> {
    let password = Zeroizing::new(password);
    let dek = Zeroizing::new(dek);
    let dek_arr = Zeroizing::new(
        <[u8; 32]>::try_from(dek.as_slice())
            .map_err(|_| JsValue::from_str("dek must be 32 bytes"))?,
    );
    let (salt, wrapped) = wrap_dek_with_password(password.as_bytes(), &dek_arr)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(WrappedDek {
        salt: salt.to_vec(),
        wrapped: wrapped.to_vec(),
    })
}

/// Unwraps a 48-byte password-wrapped DEK using Argon2id + AES-256-GCM.
#[wasm_bindgen]
pub fn unwrap_dek_with_password_wasm(
    password: String,
    salt: &[u8],
    wrapped: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let password = Zeroizing::new(password);
    let salt_arr = <[u8; PW_SALT_LEN]>::try_from(salt)
        .map_err(|_| JsValue::from_str("invalid password or corrupted link"))?;
    let wrapped_arr = <[u8; WRAPPED_DEK_LEN]>::try_from(wrapped)
        .map_err(|_| JsValue::from_str("invalid password or corrupted link"))?;
    let dek = unwrap_dek_with_password(password.as_bytes(), &salt_arr, &wrapped_arr)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(dek.to_vec())
}

#[wasm_bindgen(js_name = StreamSealer)]
pub struct WasmStreamSealer {
    inner: StreamSealer,
}

#[wasm_bindgen(js_class = StreamSealer)]
impl WasmStreamSealer {
    #[wasm_bindgen(constructor)]
    pub fn new(key: Vec<u8>, total_plaintext_len: f64) -> Result<WasmStreamSealer, JsValue> {
        let key = Zeroizing::new(key);
        let key_arr = Zeroizing::new(
            <[u8; 32]>::try_from(key.as_slice())
                .map_err(|_| JsValue::from_str("key must be 32 bytes"))?,
        );
        if !total_plaintext_len.is_finite()
            || total_plaintext_len < 0.0
            || total_plaintext_len > MAX_SAFE_INTEGER_F64
            || total_plaintext_len.fract() != 0.0
        {
            return Err(JsValue::from_str("invalid plaintext length"));
        }
        let len_u64 = total_plaintext_len as u64;
        let inner =
            StreamSealer::new(&key_arr, len_u64).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(WasmStreamSealer { inner })
    }

    #[wasm_bindgen(js_name = totalWireBytes)]
    pub fn total_wire_bytes(&self) -> f64 {
        self.inner.total_wire_bytes() as f64
    }

    #[wasm_bindgen(js_name = totalChunks)]
    pub fn total_chunks(&self) -> u32 {
        self.inner.total_chunks()
    }

    #[wasm_bindgen(js_name = nextPlaintextNeeded)]
    pub fn next_plaintext_needed(&self) -> usize {
        self.inner.next_plaintext_needed()
    }

    #[wasm_bindgen(js_name = isDone)]
    pub fn is_done(&self) -> bool {
        self.inner.is_done()
    }

    #[wasm_bindgen(js_name = nextIsFinal)]
    pub fn next_is_final(&self) -> bool {
        self.inner.next_is_final()
    }

    pub fn preamble(&self) -> Vec<u8> {
        self.inner.preamble().to_vec()
    }

    #[wasm_bindgen(js_name = prepareNextChunk)]
    pub fn prepare_next_chunk(
        &mut self,
        plaintext: &[u8],
    ) -> Result<WasmPreparedSealChunk, JsValue> {
        let inner = self
            .inner
            .prepare_next_chunk(plaintext)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(WasmPreparedSealChunk { inner })
    }

    #[wasm_bindgen(js_name = sealNextChunk)]
    pub fn seal_next_chunk(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, JsValue> {
        let (chunk, _is_final) = self
            .inner
            .seal_next_chunk(plaintext)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(chunk)
    }
}

#[wasm_bindgen(js_name = StreamSealerV2)]
pub struct WasmStreamSealerV2 {
    inner: StreamSealer,
}

#[wasm_bindgen(js_class = StreamSealerV2)]
impl WasmStreamSealerV2 {
    #[wasm_bindgen(constructor)]
    pub fn new(
        key: Vec<u8>,
        total_plaintext_len: f64,
        metadata_json: String,
    ) -> Result<WasmStreamSealerV2, JsValue> {
        let key = Zeroizing::new(key);
        let metadata_json = Zeroizing::new(metadata_json);
        let key_arr = Zeroizing::new(
            <[u8; 32]>::try_from(key.as_slice())
                .map_err(|_| JsValue::from_str("key must be 32 bytes"))?,
        );
        if !total_plaintext_len.is_finite()
            || total_plaintext_len < 0.0
            || total_plaintext_len > MAX_SAFE_INTEGER_F64
            || total_plaintext_len.fract() != 0.0
        {
            return Err(JsValue::from_str("invalid plaintext length"));
        }
        let len_u64 = total_plaintext_len as u64;
        let inner = StreamSealer::new_v2(&key_arr, len_u64, metadata_json.as_bytes())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(WasmStreamSealerV2 { inner })
    }

    #[wasm_bindgen(js_name = totalWireBytes)]
    pub fn total_wire_bytes(&self) -> f64 {
        self.inner.total_wire_bytes() as f64
    }

    #[wasm_bindgen(js_name = totalChunks)]
    pub fn total_chunks(&self) -> u32 {
        self.inner.total_chunks()
    }

    #[wasm_bindgen(js_name = nextPlaintextNeeded)]
    pub fn next_plaintext_needed(&self) -> usize {
        self.inner.next_plaintext_needed()
    }

    #[wasm_bindgen(js_name = isDone)]
    pub fn is_done(&self) -> bool {
        self.inner.is_done()
    }

    #[wasm_bindgen(js_name = nextIsFinal)]
    pub fn next_is_final(&self) -> bool {
        self.inner.next_is_final()
    }

    pub fn preamble(&self) -> Vec<u8> {
        self.inner.preamble().to_vec()
    }

    #[wasm_bindgen(js_name = prepareNextChunk)]
    pub fn prepare_next_chunk(
        &mut self,
        plaintext: &[u8],
    ) -> Result<WasmPreparedSealChunk, JsValue> {
        let inner = self
            .inner
            .prepare_next_chunk(plaintext)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(WasmPreparedSealChunk { inner })
    }

    #[wasm_bindgen(js_name = sealNextChunk)]
    pub fn seal_next_chunk(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, JsValue> {
        let (chunk, _is_final) = self
            .inner
            .seal_next_chunk(plaintext)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(chunk)
    }
}

#[wasm_bindgen(js_name = StreamOpener)]
pub struct WasmStreamOpener {
    inner: StreamOpener,
}

#[wasm_bindgen(js_class = StreamOpener)]
impl WasmStreamOpener {
    #[wasm_bindgen(constructor)]
    pub fn new(key: Vec<u8>, preamble: &[u8]) -> Result<WasmStreamOpener, JsValue> {
        let key = Zeroizing::new(key);
        let key_arr = Zeroizing::new(
            <[u8; 32]>::try_from(key.as_slice())
                .map_err(|_| JsValue::from_str("key must be 32 bytes"))?,
        );
        let inner =
            StreamOpener::new(&key_arr, preamble).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(WasmStreamOpener { inner })
    }

    pub fn preamble(&self) -> Vec<u8> {
        self.inner.preamble().to_vec()
    }

    pub fn poison(&mut self) {
        self.inner.poison();
    }

    #[wasm_bindgen(js_name = isPoisoned)]
    pub fn is_poisoned(&self) -> bool {
        self.inner.is_poisoned()
    }

    #[wasm_bindgen(js_name = prepareOpenChunk)]
    pub fn prepare_open_chunk(
        &mut self,
        index: u32,
        frame_len: usize,
        is_final: bool,
    ) -> Result<Vec<u8>, JsValue> {
        self.inner
            .prepare_open_chunk(index, frame_len, is_final)
            .map(|n| n.to_vec())
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen(js_name = prepareOpenBatch)]
    pub fn prepare_open_batch(
        &mut self,
        start_index: u32,
        frame_lens: &[u32],
        final_flags: &[u8],
    ) -> Result<Vec<u8>, JsValue> {
        let lens: Vec<usize> = frame_lens.iter().map(|&l| l as usize).collect();
        let flags: Vec<bool> = final_flags.iter().map(|&f| f != 0).collect();
        let nonces = self
            .inner
            .prepare_open_batch(start_index, &lens, &flags)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let mut flat = Vec::with_capacity(nonces.len() * 12);
        for n in nonces {
            flat.extend_from_slice(&n);
        }
        Ok(flat)
    }

    #[wasm_bindgen(js_name = finishOpenChunk)]
    pub fn finish_open_chunk(
        &mut self,
        index: u32,
        plaintext: &[u8],
        is_final: bool,
    ) -> Result<Vec<u8>, JsValue> {
        self.inner
            .finish_open_chunk(index, plaintext, is_final)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen(js_name = openChunk)]
    pub fn open_chunk(
        &mut self,
        index: u32,
        frame: &[u8],
        is_final: bool,
    ) -> Result<Vec<u8>, JsValue> {
        self.inner
            .open_chunk(index, frame, is_final)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    #[wasm_bindgen(js_name = isDone)]
    pub fn is_done(&self) -> bool {
        self.inner.is_done()
    }

    #[wasm_bindgen(js_name = wireVersion)]
    pub fn wire_version(&self) -> u8 {
        self.inner.wire_version()
    }

    #[wasm_bindgen(js_name = metadataJson)]
    pub fn metadata_json(&self) -> Option<String> {
        self.inner
            .metadata_bytes()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(ToString::to_string)
    }

    #[wasm_bindgen(js_name = declaredLen)]
    pub fn declared_len(&self) -> Option<f64> {
        self.inner.declared_len().map(|n| n as f64)
    }
}

/// Incremental streaming SHA-256 hasher for O(chunk) memory verification in the browser.
#[wasm_bindgen(js_name = Sha256Stream)]
pub struct WasmSha256Stream {
    hasher: Sha256,
}

impl Default for WasmSha256Stream {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen(js_class = Sha256Stream)]
impl WasmSha256Stream {
    #[wasm_bindgen(constructor)]
    pub fn new() -> WasmSha256Stream {
        WasmSha256Stream {
            hasher: Sha256::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    pub fn finalize(self) -> Vec<u8> {
        self.hasher.finalize().to_vec()
    }

    #[wasm_bindgen(js_name = finalizeHex)]
    pub fn finalize_hex(self) -> String {
        let digest = self.hasher.finalize();
        let mut out = String::with_capacity(64);
        for b in digest {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::WasmSha256Stream;

    #[test]
    fn sha256_stream_matches_nist_abc_vector() {
        let mut s = WasmSha256Stream::new();
        s.update(b"a");
        s.update(b"bc");
        assert_eq!(
            s.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
