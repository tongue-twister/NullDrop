# NullDrop — Wire Format (normative)

Version: 1
Status: normative. Changes require a human-approved edit to this file
and a security review pass.

## 1. Stream layout

A NullDrop stream is a 40-byte preamble followed by one or more chunk
frames. The preamble is plaintext. Chunk frames are AEAD ciphertext.

    offset  size  field
    0       4     magic        = "NDRP" (0x4E 0x44 0x52 0x50)
    4       1     version      = 0x01
    5       3     chunk_size   = 0x010000 (65536, big-endian)
    8       20    salt         (random per stream)
    28      4     reserved     = 0x00000000
    32      7     nonce_prefix (random per stream)
    39      1     reserved2    = 0x00
    40      ...   chunk frames

A chunk frame is: ciphertext || tag(16 bytes).
Plaintext of one chunk is at most chunk_size bytes.

## 2. Header validation

open_stream reads exactly 40 bytes and MUST reject with a distinct error
code if any of the following holds:

- magic != "NDRP"                       -> ERR_HEADER_MAGIC
- version != 0x01                       -> ERR_HEADER_VERSION
- chunk_size != 0x010000                -> ERR_HEADER_CHUNK_SIZE
- reserved != 0x00000000                -> ERR_HEADER_RESERVED_NONZERO
- reserved2 != 0x00                     -> ERR_HEADER_RESERVED2_NONZERO
- nonce_prefix == 0x00 * 7              -> ERR_HEADER_NONCE_PREFIX_ZERO

reserved and reserved2 are the v2+ extension hooks. Unknown values are
rejected, not ignored, to prevent silent downgrade.

## 3. Key derivation

- DEK: 32 random bytes, generated on the sender, lives only in the
  URL fragment. Never transmitted.
- StreamKey = HKDF-SHA256(DEK,
                           salt  = header.salt,
                           info  = "nulldrop/v1/segment",
                           len   = 32)

A fresh random salt per stream is mandatory. It is what keeps nonces
apart across streams that reuse a DEK.

## 4. AEAD

AES-256-GCM. 96-bit nonce. 128-bit tag. 64 KiB plaintext chunks.
The 40-byte preamble is passed as AAD to every chunk.

This is the STREAM construction. 64 KiB chunks keep memory at
O(chunk size) and avoid the per-message plaintext limit of GCM.

## 5. Nonce

    nonce(12) = nonce_prefix(7) || uint32_be(index)(4) || final_flag(1)

- nonce_prefix is stream bytes 32..39.
- index starts at 0 and increments by 1 per chunk.
- final_flag is 1 on the last chunk and 0 on all others.

Chunk count is determined by EOF. Frame boundaries are fixed: every
non-final frame is exactly 65536 + 16 bytes; the final frame is the
remaining bytes (at least 16 for the tag). A stream with zero frames,
or a short frame followed by more bytes, is malformed.

The receiver uses final_flag = 1 for the frame at index
chunk_count - 1 and final_flag = 0 for every earlier frame, where
chunk_count is the number of frames read up to EOF.

Every chunk-level failure returns FormatError::ChunkAuth. This
includes: AEAD tag mismatch, wrong key, reordered chunk, duplicated
chunk, truncated stream, extended stream, zero frames, and a short
frame followed by more bytes. The cases are intentionally not
distinguished. A receiver that reports "truncated" vs "reordered" is
an oracle; the spec forbids the distinction.

## 6. Plaintext framing and padding (sender-side rule)

The plaintext that is chunked and sealed is:

    uint64_be(original_len) || file_bytes || 0x00 * pad_len

original_len is the exact byte length of file_bytes. pad_len is chosen
per §7. The plaintext is then chunked uniformly into 64 KiB chunks;
the last chunk may be short, or may be exactly 64 KiB.

No tail marker. No special last-chunk handling. Empty file:
original_len = 0, plaintext = uint64_be(0) followed by padding.

Receiver: decrypts frames until EOF, concatenates plaintext, reads the
first 8 bytes as original_len, outputs the next original_len bytes,
discards the rest. It MUST decrypt every frame (no early stop). If
original_len exceeds the total decrypted plaintext length, open_stream
MUST reject with FormatError::LengthPrefixInvalid.

## 7. PURB length buckets (sender-side rule)

Buckets: { m * 2^e | e in 0..48, m in 1..=255 }, deduplicated, sorted.

Sender algorithm:

    unpadded_len   = 8 + original_len
    unpadded_total = 40 + unpadded_len + 16 * ceil(unpadded_len / 65536)
    bucket         = next_purb_bucket(unpadded_total)
    find n >= ceil(unpadded_len / 65536) such that
        padded_len = bucket - 40 - 16 * n
        padded_len >= unpadded_len
        ceil(padded_len / 65536) == n
    pad_len = padded_len - unpadded_len

Then total ciphertext length is exactly `bucket`. If no such n exists
for `bucket` (the 16-byte inter-chunk dead zone), advance to
`bucket = next_purb_bucket(bucket + 1)` and repeat; only fall back to
`pad_len = 0` if no larger bucket exists within `u64` / `u32` chunk
bounds.

Receiver does not need the bucket rule; it reads the length prefix.

## 8. URL fragment

    https://<host>/d/<drop_id>#<base64url(DEK)>
    or
    https://<host>/d/<drop_id>#<base64url(DEK)>&n=<base64url(filename)>
    or (v1.9.0+, password-protected)
    https://<host>/d/<drop_id>#p1.<base64url(salt)>.<base64url(wrapped_dek)>
    or
    https://<host>/d/<drop_id>#p1.<base64url(salt)>.<base64url(wrapped_dek)>&n=<base64url(filename)>

The fragment is never sent in HTTP requests. It is the only place the
key (or password-wrapped key) and optional filename are stored. Clients
MUST strip the fragment before building any HTTP request. A unit test
MUST assert this for every client.

### Password-protected `#p1.` format (v1.9.0+)

- `salt`: 16 random bytes (128 bits, OS CSPRNG), encoded as 22-char
  unpadded base64url.
- `wrapped_dek`: 48 bytes = AES-256-GCM ciphertext of the 32-byte DEK
  followed by the 16-byte authentication tag, encoded as 64-char
  unpadded base64url.
- Key & nonce derivation:
  `Argon2id(password = password_utf8, salt = salt, m = 65536 KiB, t = 3, p = 4, len = 44)`
  - `wrapping_key = out[0..32]` (32 bytes)
  - `nonce        = out[32..44]` (12 bytes)
- AEAD AAD: `b"nulldrop/v1/pw-wrap\0" || salt` (36 bytes).
- Verification order on receive: split fragment key part on `.` → check
  `"p1"` prefix → decode `salt` (16 bytes) and `wrapped_dek` (48 bytes)
  as canonical unpadded base64url → derive `wrapping_key` + `nonce` via
  Argon2id → AES-256-GCM decrypt with AAD → 32-byte DEK. Wrong password
  or tampered `salt`/`wrapped_dek` → generic `"invalid password or
  corrupted link"` (no oracle). Receiver MUST unwrap BEFORE calling
  `POST /v1/drops/:id/claim`.
- Unknown `p<N>.` prefixes MUST be rejected with a clear `"unsupported
  link version"` error.
- `&n=<filename>` (if present, v1 links only) is NOT password-protected.
  v2 senders (v2.0.0+) MUST omit `&n=` from the fragment and instead
  encrypt the filename inside the AEAD stream (§10). For v1 backward
  compatibility (`--wire-format v1`), senders who want the filename
  secret should use `--no-name-in-url` (CLI) so the fragment omits `&n=`.
- Passwords are treated as raw UTF-8 bytes with no Unicode
  normalization. Visually identical strings with different Unicode
  normalization forms may not match.
- Backward compatibility:
  - New clients accept both `#<43-char-b64url>` (unprotected) and
    `#p1.<salt>.<wrapped_dek>` (password-protected).
  - Old clients (v1.8.0 and earlier) fail cleanly on `#p1.` because the
    43-char DEK length check rejects `p1....` without panicking, echoing
    the fragment, or making any network request.

- `<base64url(filename)>` (v1 only, deprecated for v2 senders) is
  optional unpadded base64url of the original filename basename (UTF-8),
  at most 100 UTF-8 bytes. v2 senders (v2.0.0+) MUST NOT emit `&n=`;
  filename and optional MIME type live inside the v2 AEAD stream (§10).
  v2 receivers MUST continue to accept `&n=` on v1 streams for backward
  compatibility. If the basename exceeds 100 UTF-8 bytes or is invalid,
  a v1 sender omits `&n=`.
- Because `&n=` lives strictly inside the URL fragment, the relay never
  sees the filename.
- Backward compatibility: receivers MUST accept `#<base64url(DEK)>`
  without `&n=` and fall back to `nulldrop-<first 8 chars of drop_id>.bin`.
- Receiver sanitization: before displaying or saving a decoded filename,
  receivers MUST sanitize it: extract basename only (strip up to the
  last `/` or `\`), remove ASCII control characters, reject `..`, trim
  leading/trailing whitespace and dots, reject Windows reserved names
  (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), and cap
  length at 100 UTF-8 bytes. If invalid or empty after sanitization,
  fall back to `nulldrop-<first 8 chars of drop_id>.bin`. The original
  file extension is preserved as-is.

The web receiver parses the 32-byte DEK from the fragment immediately
on load, validates it, and strips it from the address bar via
`history.replaceState(null, "", location.pathname)` before any network
call. The fragment is never sent in any request. Reload without a
fragment shows "missing decryption key" and makes no request. The
receiver DOM never displays the key or the full link; the sender UI
displays the share URL and QR. `Referrer-Policy: no-referrer` is
required (meta tag and HTTP header).

CLI clients MUST strip/reject any fragment in every built HTTP request
URL and MUST never include the fragment in any request. CLI `receive`
MAY accept the share URL from stdin or a TTY prompt to avoid
shell-history exposure; accepting the URL in argv is permitted but
documented in `--help` as a user responsibility (shell history/`ps`).
CLI error messages and logs MUST NOT echo the fragment or the full URL
with fragment, except the sender's intentional share URL output (stdout
human mode / JSON success) and QR.

## 9. Dependency allowlists (normative)

### 9.1 Crypto crate

The crypto crate may depend on exactly these crates (workspace-pinned):

    aes-gcm  0.10.x
    argon2   0.5.x (default-features = false, features = ["alloc", "zeroize"])
    hkdf     0.12.x
    sha2     0.10.x
    getrandom 0.2.x
    thiserror 1.x
    zeroize  1.x
    subtle   2.x

Target-specific dependencies (`cfg(target_arch = "wasm32")` only):

    wasm-bindgen 0.2.x
    js-sys       0.3.x  (only if needed)

Dev-dependencies: hex 0.4.x.

Note: The WASM module is a thin adapter over a pure-Rust incremental
API (`StreamSealer` / `StreamOpener`). `format.rs` constants, offsets,
and error variants are unchanged. Existing `seal_stream` / `open_stream`
behavior is unchanged and MUST be cross-checked byte-for-byte by tests
against the incremental API and the KAT vectors.

Note (Phase 04 CLI resume helpers): Phase 04 CLI is permitted to add
minimal resume helpers to `crates/crypto/src/incremental.rs` only:
- `StreamSealer::salt()`, `StreamSealer::nonce_prefix()`
- `StreamSealer::resume(key, original_len, salt, nonce_prefix, start_chunk_idx)`
- `StreamOpener::resume(key, preamble, next_index, declared_len, emitted_file_bytes, total_decrypted_bytes)`
  or an equivalent snapshot/restore API sufficient for CLI download resume

`format.rs` MUST remain untouched. `seal_stream`/`open_stream` behavior
and output MUST remain byte-identical (cross-check tests required in
Phase 04). `wasm-pack` build must remain green.

### 9.2 Relay crate

The relay crate may depend on exactly these crates (workspace-pinned):

    axum               0.7.x
    tokio              1.x    (features: rt-multi-thread, macros, net, signal, time)
    rusqlite           0.44.x (features: bundled)
    serde              1.x    (features: derive)
    serde_json         1.x
    clap               4.x    (features: derive)
    tracing            0.1.x
    tracing-subscriber 0.3.x  (features: env-filter)
    base64             0.22.x
    time               0.3.x  (features: formatting, parsing, macros)
    tower-http         0.6.x  (features: fs)
    sha2               (workspace)
    getrandom          (workspace)
    subtle             (workspace)
    hex                (workspace)
    thiserror          (workspace)
    zeroize            (workspace)
    ring               0.17.x
    nulldrop-license   (path)

Dev-dependencies: tower 0.5.x (features: util), tempfile 3.x.

Note: `tower-http` (`fs` feature) is used only for optional static web
serving when `NULLDROP_WEB_DIR` is set. No other `tower-http` features
may be enabled without human approval.

### 9.3 Web client dependencies (normative)

- Zero runtime npm dependencies. No framework runtime, no CDN, no
  analytics.
- Vendored third-party code is allowed only under `web/vendor/` with
  its `LICENSE` file and an entry in this section:
  - QR encoder: Nayuki `qrcodegen` core (MIT), `web/vendor/qrcodegen/`,
    rendered as inline SVG (no `<canvas>`).
- `devDependencies` only:
  - `typescript` 5.x
  - `esbuild` 0.2x
  - `@playwright/test` 1.x
  - `@types/node` 22.x
- `web/package-lock.json` is committed and its diff is a review trigger
  like `Cargo.lock`.
- Runtime/build tooling: Node 22 LTS; pin the Node image tag and the
  `wasm-pack` version in `Dockerfile` and `web/README.md`.
- WASM build command:
  `wasm-pack build crates/crypto --target web --features wasm`
  (generated `pkg/` is not committed).

### 9.4 CLI client dependencies (normative)

The CLI crate (`crates/cli`) may depend on exactly these crates
(workspace-pinned):

Runtime:

    ureq             = { version = "2", default-features = false, features = ["tls", "socks-proxy"] }
    qrcodegen        = "1.8"
    rpassword        = "7"
    ctrlc            = "3"
    nulldrop-crypto  (path)
    clap             (workspace, features: derive)
    serde            (workspace, features: derive)
    serde_json       (workspace)
    base64           (workspace)
    hex              (workspace)
    sha2             (workspace)
    zeroize          (workspace)
    thiserror        (workspace)
    time             (workspace)
    ring             (workspace, 0.17.x)
    nulldrop-license (path)

Dev-dependencies (tests only; NOT in `[dependencies]`, so the `nulldrop`
binary remains synchronous with no async runtime):

    tempfile         = "3"
    nulldrop-relay   (path; in-process relay with real SQLite temp DB for CLI integration tests)
    tokio            = { workspace = true }  (must use the version already pinned in workspace Cargo.toml / Cargo.lock; must NOT add any new crate to Cargo.lock)
    axum             = { workspace = true }  (same constraint; used only to construct and serve nulldrop_relay::build_router(AppState) in tests)

Notes:
- `ureq` MUST use `rustls` + `webpki-roots` only; no `native-tls`, no
  OpenSSL, and no `tokio`. If `ureq` 2's exact feature name differs,
  choose the minimal rustls-only feature set and report the exact
  features; no other HTTP client crate is permitted. The `socks-proxy`
  feature is used only for Phase 05 Tor mode via `socks5h://`;
  `socks5://` (local DNS) is rejected by the CLI.
- `qrcodegen` is pure Rust, zero dependencies, MIT (same Nayuki encoder
  project as `web/vendor/qrcodegen`).
- No async runtime in the CLI. This rule applies to the `nulldrop`
  binary's `[dependencies]`. Test code under `[dev-dependencies]` may
  use `tokio` + `axum` to run the in-process `nulldrop-relay`; no other
  async crates, and no async runtime in `[dependencies]`. No HTTP client
  other than `ureq`. No `tracing` crate in the CLI. No `--verbose` flag.
- The fault-injecting test TCP proxy uses `std::net` only (no extra
  crate).
- Any `Cargo.lock` diff is a review trigger as usual. No other crates
  without human approval.

### 9.5 CLI binary embedding (v1.3.0 single-binary distribution)

- `include_dir = "0.7"` (compile-time directory embedding; MIT; proc-macro
  only) is approved for `crates/cli` (embedding `web/dist` into the
  `nulldrop` binary) and `crates/relay` (`EmbeddedSource` implementation of
  `WebSource`).
- For the in-process relay (`nulldrop`, `nulldrop start`, `nulldrop relay`),
  `crates/cli` may depend on workspace-pinned `tokio`, `axum`, and path
  dependency `nulldrop-relay` in `[dependencies]` (no new crates in
  `Cargo.lock` beyond `include_dir` and its proc-macro/transitive crates).
  CLI HTTP client paths (`send`, `receive`, `cancel`, and single-instance
  probes) continue to use `ureq` only.

### 9.6 License crate (`crates/license`, v1.7.0 / library-only v1.8.0)

The license crate (`crates/license`) provides shared Ed25519 license
signing/verification/parsing (`nulldrop_license` library); the operator CLI
commands (`nulldrop license keygen|issue|check`) live in `crates/cli`. It may
depend on:

    ring       0.17.x (already present in Cargo.lock via rustls)
    serde      (workspace, features: derive)
    serde_json (workspace)
    base64     (workspace)
    time       (workspace)
    getrandom  (workspace)
    zeroize    (workspace)
    thiserror  (workspace)

### 9.7 Vending crate (`crates/vending`, v2.6.0 / v2.7.0)

The isolated payment and blind-credit vending daemon (`crates/vending`) may
depend on:

    blind-rsa-signatures = { version = "0.19", default-features = false }

in addition to workspace-pinned `axum`, `tokio`, `rusqlite`, `ring`, `ureq`,
`serde`, `serde_json`, `sha2`, `hex`, `base64`, `zeroize`, `subtle`, `time`,
`thiserror`, `tracing`, `tracing-subscriber`, and path dependency
`nulldrop-license`.

`blind-rsa-signatures 0.19` is approved ONLY for `crates/vending` (NEVER for
`crates/relay` or `crates/crypto`); workspace MSRV is `1.88`.

Any addition to §9.1, §9.2, §9.3, §9.4, §9.5, §9.6, or §9.7 requires a
human-approved change to this section, a `Cargo.lock` or
`web/package-lock.json` diff review, and a `cargo audit --deny warnings` pass
(for Rust changes).

## 10. Wire format v2 (v2.0.0+)

Wire format v2 changes the plaintext framing to carry encrypted metadata
(filename and optional MIME type) inside the AEAD stream. The 40-byte
preamble layout, 64 KiB chunking, nonce construction, and AAD are
unchanged except for the version byte (`0x02`) and HKDF info string.

### 10.1 Preamble and key derivation

    offset  size  field
    0       4     magic        = "NDRP" (0x4E 0x44 0x52 0x50)
    4       1     version      = 0x02
    5       3     chunk_size   = 0x010000 (65536, big-endian)
    8       20    salt         (random per stream)
    28      4     reserved     = 0x00000000
    32      7     nonce_prefix (random per stream, non-zero)
    39      1     reserved2    = 0x00
    40      ...   chunk frames

- `StreamKey = HKDF-SHA256(DEK, salt = header.salt, info = "nulldrop/v2/segment", len = 32)`
- Domain separation: the version byte (`0x02`), HKDF info
  (`"nulldrop/v2/segment"`), and 40-byte preamble AAD together prevent
  cross-version confusion between v1 and v2 streams.

### 10.2 Plaintext framing and metadata

    uint64_be(original_len)
    || uint32_be(metadata_len)
    || metadata_json_bytes    (metadata_len bytes, 0..=4096)
    || file_bytes             (original_len bytes)
    || 0x00 * pad_len

- `MAX_METADATA_BYTES = 4096` (4 KiB). Because `8 + 4 + 4096 = 4108 <= 65536`,
  the length prefixes and metadata always fit entirely inside chunk 0.
- `metadata_len == 0`: no metadata; receiver falls back to
  `nulldrop-<first 8 chars of drop_id>.bin` (unless `-o` is specified).
- `metadata_len > 0`: MUST be valid UTF-8 and `<= 4096` bytes.
  `nulldrop-crypto` validates size (`FormatError::MetadataTooLarge`) and
  UTF-8 (`FormatError::MetadataInvalidUtf8`) and treats the bytes as
  opaque UTF-8; JSON parsing and filename sanitization happen in the CLI
  (`serde_json`) and Web (`JSON.parse`) clients.
- JSON schema (single-file drop):
  ```json
  {"filename": "<str>", "mime": "<str>"}
  ```
  Both fields are optional, and `kind` is omitted. Receivers MUST run
  `sanitize_filename` on `filename` before saving or displaying it.
- JSON schema (multi-file bundle, v2.1.0+):
  ```json
  {
    "kind": "bundle",
    "files": [
      {"name": "<sanitized_filename>", "size": 123, "mime": "<optional>"}
    ]
  }
  ```
  Bundles reuse `version = 0x02` unchanged. The payload `file_bytes` is the
  raw concatenation `file_0 || file_1 || ... || file_{N-1}` with
  `original_len = sum(file_i.size)` and standard v2 PURB padding (§10.3).
  Bundle validation rules:
  - `kind` MUST equal `"bundle"`.
  - `files` MUST be a non-empty array (`len >= 1`). Each entry MUST carry a
    non-empty string `name` and an integer `size >= 0` (0-byte files are
    permitted); `mime` is optional.
  - Total size invariant: the checked sum of `entry.size` across all entries
    MUST equal `original_len` (`StreamOpener::declared_len()`). Any mismatch
    or `u64` overflow MUST cause the receiver to reject the stream before
    writing or exposing any file.
  - Filename validation: every `entry.name` MUST pass `sanitize_filename`
    (flat filenames only; no directory separators, `..`, reserved names, or
    control/NUL characters). Reject if any entry sanitizes to `None`/empty.
  - Duplicate rejection: both senders and receivers MUST reject bundles where
    any two sanitized filenames collide case-insensitively
    (Unicode case-folding via `to_lowercase()` / `.toLowerCase()`).
  - 4 KiB cap: senders MUST serialize the bundle metadata JSON and verify
    `metadata_bytes.len() <= 4096` *before* creating a drop on the relay.
  - Omit-filename mode (`--no-name-in-url` / web omit-filename): for bundles,
    senders replace real filenames with synthetic names `file-01.bin`,
    `file-02.bin`, ... so the manifest remains valid while omitting original
    filenames from encrypted metadata.
- Receiver validation: `8 + 4 + metadata_len + original_len` MUST NOT
  exceed the total decrypted plaintext length (else
  `FormatError::LengthPrefixInvalid`).

### 10.3 PURB padding

Same bucket algorithm as §7 with:

    unpadded_len = 8 + 4 + metadata_len + original_len

Padding covers both the metadata and file payload.

### 10.4 URL fragment and backward compatibility

- v2 senders MUST omit `&n=` from the URL fragment:
  - Unprotected: `https://<host>/d/<drop_id>#<base64url(DEK)>`
  - Password-protected: `https://<host>/d/<drop_id>#p1.<base64url(salt)>.<base64url(wrapped_dek)>`
- v2 receivers auto-detect the preamble version (`0x01` vs `0x02`):
  - `0x01`: v1 HKDF info and framing; `&n=` from URL fragment used for
    filename. v1 streams remain readable indefinitely.
  - `0x02`: v2 HKDF info and framing; filename read from decrypted stream
    metadata (ignoring any `&n=`).
- v1 receivers on v2 streams fail at the preamble version check
  (`FormatError::HeaderVersion`). v2.0+ clients map `HeaderVersion` to
  an explicit update hint for future wire versions.
