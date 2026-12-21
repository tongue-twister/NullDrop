# NullDrop — Agent Guidelines

## What this project is
NullDrop is a one-time, end-to-end encrypted file drop.
The relay is blind: it never sees plaintext, keys, or party identities.
A file is claimed once, with a short grace period, then deleted.

## Stack (versions pinned in Cargo.toml / package.json)
- Relay: Rust (axum) + SQLite, Docker deployable
- Crypto core: Rust, compiled to native and WASM (wasm-bindgen)
- Web client: vanilla TS + WebCrypto, no framework runtime
- CLI: Rust (clap), single static binary

## Commands (exact, copy-pasteable)
- `cargo test --workspace`
- `cargo test -p nulldrop-crypto`
- `cargo test -p nulldrop-crypto --features wasm` — WASM build sanity
- `cargo clippy --workspace -- -D warnings`
- `cargo fmt --check`
- `cargo audit --deny warnings` — supply-chain gate, run before each phase sign-off
- `docker compose up relay`
- `wasm-pack build crates/crypto --target web --features wasm`
- `cd web && npm ci`
- `cd web && npm run typecheck`
- `cd web && npm run build`
- `cd web && npm run test`
- `cd web && npm run test:e2e`

## Architecture map
- `crates/crypto/`: chunked AEAD, HKDF, nonce, padding. No I/O.
- `crates/relay/`: blind storage, claim state machine, TTL, rate limits.
- `crates/cli/`: nulldrop send / receive.
- `web/`: browser client. Key lives in URL fragment, never sent.
- `docs/`: THREAT_MODEL.md, FORMAT.md, API.md are normative.

## Non-negotiable security rules
1. The decryption key MUST live only in the URL fragment (#...).
   It MUST never appear in HTTP requests, logs, or relay state.
2. The relay MUST never log file content, keys, or raw drop IDs.
3. A claimed drop MUST be deleted after the grace period (<= 5 min).
4. Nonce = nonce_prefix(7) || uint32_be(index) || final_flag(1).
   nonce_prefix lives at stream bytes 32..39, not inside any chunk.
   final_flag is 1 only on the last chunk. Reject reordering,
   truncation, extension, and chunk duplication with distinct error codes.
5. Padding: round ciphertext up to the next PURB length bucket.
6. No analytics, no telemetry, no third-party SDK in any client.
7. The web client MUST parse and strip the URL fragment immediately on
   load and MUST never send it. Zero browser storage (localStorage,
   sessionStorage, IndexedDB, cookies). No service worker. No console
   logging of keys, fragments, or plaintext. No analytics, telemetry,
   or CDN. POST /v1/drops/:id/claim happens only on an explicit user
   click.

## Testing standards
- Crypto and relay modules: >= 80% line coverage, known-answer vectors.
- Any diff to Cargo.lock is a review trigger. The security review agent
  checks it for new transitive dependencies.
- Any diff to web/package-lock.json is a review trigger, like Cargo.lock.
- Every nonce/truncation/reordering case gets a negative test.
- No mocking the storage layer in integration tests; use a temp DB.
- Browser e2e tests must not depend on wall-clock sleeps for "expired"
  UI states; use route interception for 410 and the real 404 after DELETE.

## Boundaries (never touch without human approval)
- docs/THREAT_MODEL.md
- docs/FORMAT.md §9 (§9.1–§9.3 Dependencies) — additions require human approval.
- crates/crypto/src/format.rs
- Cargo.lock — any change triggers a review pass.
- web/package-lock.json — any change triggers a review pass.
- any */generated/* directory
- .env* files

## Out of scope for the MVP
Tor transport, PQ crypto, mobile app, payments, group transfers.
These belong to phase 05+. Do not add them "while you are here."
