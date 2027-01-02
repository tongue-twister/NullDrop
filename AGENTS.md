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
- `cargo test -p nulldrop-cli`
- `cargo build -p nulldrop-cli --release`
- `cargo run -p nulldrop-cli -- --help`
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
- `crates/license/`: Ed25519 license signing/verification library (CLI commands live in `crates/cli`).
- `web/`: browser client. Key lives in URL fragment, never sent.
- `docs/`: THREAT_MODEL.md, FORMAT.md, API.md are normative.
- `docs/vault/00-Index.md`: Obsidian Second Brain (architecture overview, ADRs, active specs, gotchas, and `05-Now.md` rolling state).

## Non-negotiable security rules
1. The decryption key MUST live only in the URL fragment (#...). It
   MUST never appear in HTTP requests, logs, or relay state. Exception:
   the CLI sender may store the DEK transiently in the owner-only
   (0600) upload resume state file while an upload is in progress (see
   docs/THREAT_MODEL.md §5); it is unlinked immediately on completion,
   cancel, expiry, or unrecoverable error, and --no-resume disables
   it.
2. The relay MUST never log file content, keys, or raw drop IDs.
3. A claimed drop MUST be deleted after the grace period (<= 5 min).
4. Nonce = nonce_prefix(7) || uint32_be(index) || final_flag(1).
   nonce_prefix lives at stream bytes 32..39, not inside any chunk.
   final_flag is 1 only on the last chunk. Reject reordering,
   truncation, extension, and chunk duplication with distinct error codes.
5. Padding: round ciphertext up to the next PURB length bucket.
6. No analytics, no telemetry, no third-party SDK in any client.
7. The web client MUST parse and strip the URL fragment immediately on
   load and MUST never send it. Zero browser storage (`sessionStorage`,
   `IndexedDB`, cookies) and no service worker. Narrow opt-in exception
   (v2.8.0+): unspent blind-signed `ndc1.` passbook tokens ONLY may be
   stored under the single literal `localStorage` key
   `"nulldrop_passbook_v1"` when the user explicitly checks
   `#credits-remember-checkbox` (default OFF, zero keys on default visit;
   removed immediately on uncheck, Clear, or 0 balance). Decryption keys,
   URL fragments, drop IDs, filenames, passwords, and `ndl1.` single-use
   licenses remain strictly forbidden from all browser storage. No
   console logging of keys, fragments, or plaintext. No analytics,
   telemetry, or CDN. POST /v1/drops/:id/claim happens only on an
   explicit user click.
8. The CLI MUST strictly parse the fragment as either:
   a) unpadded base64url decoding to exactly 32 bytes (unprotected), or
   b) the `#p1.<b64url(salt)>.<b64url(wrapped_dek)>[&n=<filename>]` form
      per `docs/FORMAT.md §8` (password-protected).
   Unknown `p<N>.` prefixes MUST be rejected with a clear `"unsupported
   link version"` error. The CLI MUST never include the fragment in any
   HTTP request URL, MUST NOT have a `--verbose` flag, and MUST NOT echo
   the fragment or full URL with fragment in errors or logs (except the
   intentional sender share URL output/QR). Download resume state MUST
   never contain the DEK or password. Partial decrypted output MUST go
   only to an owner-only (0600) `.part` file and be unlinked immediately
   on any `FormatError`.
9. When the CLI is invoked in Tor mode (--tor, --tor-proxy, or
   NULLDROP_TOR_PROXY set), all HTTP requests MUST go through the
   configured SOCKS5h proxy. No silent fallback to direct connection;
   if the proxy is unreachable the CLI MUST exit with a network error.
   .onion hostnames MUST be rejected unless Tor mode is active.
   socks5:// (local DNS) MUST be rejected; only socks5h:// is accepted.
10. Relay MUST verify license signature BEFORE base64url-decoding or
    parsing the payload JSON. Invalid signature -> 403 LICENSE_INVALID
    before any DB access. `used_licenses` stores `id_hash`
    (`SHA-256("nulldrop/v1/license-id" || id_bytes)`), never raw `id`.
11. Admin endpoints (/admin/*) MUST require either a valid Bearer token
    (NULLDROP_ADMIN_TOKEN) OR localhost auto-allow (only when token unset
    AND trust_proxy=false AND socket peer is loopback AND no proxy headers
    present). Origin header must match Host header. Never set CORS allow
    headers on /admin/*.
12. Password-protected drops: the sender MUST optionally wrap the DEK
    with Argon2id(password, salt) + AES-256-GCM per `docs/FORMAT.md §8`.
    The receiver MUST unwrap before any claim request. Wrong password
    MUST NOT burn the drop (no claim on unwrap failure). Error message
    MUST be generic (`"invalid password or corrupted link"`) — no oracle
    distinguishing wrong password from tampered ciphertext.

## Testing standards
- Crypto and relay modules: >= 80% line coverage, known-answer vectors.
- Any diff to Cargo.lock is a review trigger. The security review agent
  checks it for new transitive dependencies.
- Any diff to web/package-lock.json is a review trigger, like Cargo.lock.
- Every nonce/truncation/reordering case gets a negative test.
- No mocking the storage layer in integration tests; use a temp DB.
- Browser e2e tests must not depend on wall-clock sleeps for "expired"
  UI states; use route interception for 410 and the real 404 after DELETE.
- CLI integration tests spawn the real nulldrop binary with
  CARGO_BIN_EXE_nulldrop and an in-process nulldrop-relay using a real
  SQLite temp DB; no sleeps; the fault-injecting TCP proxy uses std::net
  only (no new crate).
- License crate tests must include known-answer roundtrip (issue +
  verify + tamper rejection).

## Boundaries (never touch without human approval)
- docs/THREAT_MODEL.md
- docs/FORMAT.md §9 (§9.1–§9.6 Dependencies) — additions require human approval.
- crates/crypto/src/format.rs
- crates/license/**
- Cargo.lock — any change triggers a review pass.
- web/package-lock.json — any change triggers a review pass.
- any */generated/* directory
- .env* files

## Workflow & Customizations
- Project memory: start from `docs/vault/00-Index.md` and `docs/vault/05-Now.md`.
- Advisor & planning: use `.agents/skills/nulldrop-advisor/SKILL.md` (read-only on code; writes specs/ADRs to `docs/vault/`).
- Post-task sync: run `.agents/skills/sync-vault/SKILL.md` to update `docs/vault/05-Now.md` and `[[wikilinks]]`.
- Security review: always run as a fresh session against `harness/review-security.md` (never same pass as authoring).
