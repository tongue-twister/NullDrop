# NullDrop v1.0.0

First MVP release of **NullDrop** — a one-time, end-to-end encrypted file drop with a blind relay, browser client, single-binary CLI, and opt-in Tor transport.

> **Wormhole-level ease + OnionShare-level anonymity + blind relay.**

## Highlights

- **Crypto core (`crates/crypto`):** AES-256-GCM 64 KiB chunked STREAM construction, HKDF-SHA256 per-stream key derivation, 40-byte AAD preamble, `uint64_be` length-prefix framing, PURB length-bucket padding, non-oracle collapsed `ChunkAuth` error, independent KAT vectors, and a `wasm-bindgen` incremental API with resume helpers.
- **Blind relay (`crates/relay`):** Rust (`axum` + bundled SQLite) relay with `uploading -> ready -> claimed -> deleted` state machine, atomic single-winner claims, synchronous deletion + background expiry sweep, opaque chunk storage, proof-of-work gate with adaptive difficulty, per-IP rate limits (optional `NULLDROP_DISABLE_IP_RATE_LIMIT=true` for `.onion` deployments), optional static web serving, exact-origin CORS, and allowlisted logging.
- **Web client (`web/`):** Vanilla TypeScript + WebCrypto + WASM, zero runtime npm dependencies, immediate URL fragment strip (`history.replaceState`), zero browser storage, explicit-click claim, Web Worker PoW solver, vendored MIT inline-SVG QR code, strict CSP/Referrer-Policy headers, and Tor Browser Standard support.
- **CLI client (`crates/cli`):** Single synchronous static binary (`nulldrop send|receive|cancel`) using `ureq` (rustls + `webpki-roots`, no OpenSSL, no `tokio` in `[dependencies]`), owner-only (`0700`/`0600`) atomic resume state (download state never stores the DEK), `0600` `.part` decryption with immediate unlink on `FormatError`, 409 crash-window recovery, `SIGINT` state preservation, `--json` mode, and Unicode QR output.
- **Tor transport:** Opt-in CLI `--tor` / `--tor-proxy` / `NULLDROP_TOR_PROXY` (`socks5h://` only, fail-closed with zero direct fallback, `.onion` pre-DNS rejection without Tor, `45s/120s/120s` timeouts) and a `docker compose --profile tor` v3 hidden-service sidecar (`osminogin/tor-simple:0.4.8.16`).

## Security & verification

- All five implementation phases (`phase-01` through `phase-05`) passed independent security review passes and are tagged.
- Workspace tests (`nulldrop-crypto`, `nulldrop-relay`, `nulldrop-cli`, Playwright e2e), `cargo clippy --workspace -- -D warnings`, `cargo fmt --check`, `wasm-pack` build, and `cargo audit --deny warnings` are all green.
- Threat-model reminder (A3): a global passive observer can correlate traffic timing; Tor raises the cost, it does not solve it.

## Deferred out of v1.0.0

- Post-quantum interactive key exchange (ML-KEM-768 / PQXDH — v1 file content is already encrypted with AES-256-GCM + 256-bit out-of-band DEK; addressed PQ drops are a v2 wire-format topic).
- Payments / Pro licenses (conflicts with the no-account / no-identity model; v1.0.0 ships free, self-hosted, open source under Apache-2.0).
- Mobile apps, group transfers, I2P, embedded Tor (`arti`).

See [`CHANGELOG.md`](CHANGELOG.md) for full details.
