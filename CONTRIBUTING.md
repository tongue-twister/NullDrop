# Contributing to NullDrop

Thank you for your interest in contributing to NullDrop! Because NullDrop is a
privacy-critical, blind-relay encrypted file drop, all contributions must uphold
the project's normative specifications and non-negotiable security invariants.

## Development Setup

Requirements:

- **Rust** `1.100.1` (pinned in CI and `Dockerfile`) with `clippy`, `rustfmt`,
  and the `wasm32-unknown-unknown` target:
  ```sh
  rustup component add clippy rustfmt
  rustup target add wasm32-unknown-unknown
  ```
- **`wasm-pack` `0.13.1`** (for building `crates/crypto/pkg/`)
- **Node.js 22 LTS** (for building and testing `web/`)
- **`cargo-audit`** (supply-chain gate)

## Build, Test & Verification Commands

Run all of the following before opening a pull request:

```sh
# 1. Build WASM crypto package and web client
wasm-pack build crates/crypto --target web --features wasm
cd web && npm ci && npm run typecheck && npm run build && npm run test && cd ..

# 2. Rust formatting, lint, tests, WASM feature test, and supply-chain audit
cargo fmt --check
cargo clippy --workspace -- -D warnings
cargo test --workspace
cargo test -p nulldrop-crypto --features wasm
cargo audit --deny warnings

# 3. Browser end-to-end tests (requires built relay binary)
cargo build -p nulldrop-relay --bin relay
cd web && npm run test:e2e && cd ..
```

## Non-Negotiable Security Rules (Summary)

Full normative rules are defined in [`AGENTS.md`](AGENTS.md),
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md),
[`docs/FORMAT.md`](docs/FORMAT.md), and [`docs/API.md`](docs/API.md):

1. **Fragment-only DEK:** The decryption key MUST live only in the URL fragment
   (`#...`) and never appear in HTTP requests, logs, or relay state (only
   transiently in CLI `0600` upload resume state, unlinked immediately on
   completion/cancel/error).
2. **Blind relay logging:** Never log file content, keys, or raw `drop_id`
   values on the relay.
3. **One-time claim & deletion:** Claimed drops MUST expire and be deleted
   within the bounded grace period (`<= 5 min` base, sliding cap).
4. **STREAM nonce & framing:** Reject chunk reordering, duplication, truncation,
   and extension with a single collapsed `FormatError::ChunkAuth` (no oracle).
5. **PURB padding:** Round ciphertext sizes up to valid PURB length buckets.
6. **Zero third-party SDKs:** No analytics, telemetry, or external CDN assets.
7. **Zero browser storage:** No `localStorage`, `sessionStorage`, `IndexedDB`,
   cookies, service workers, `console.*`, or `innerHTML` in `web/src/`.
8. **Strict CLI fragment & file hygiene:** Strict base64url / `#p1.` parsing,
   `0600` `.part` files (`O_NOFOLLOW` on Unix), unlinked on any `FormatError`,
   no `--verbose` flag.
9. **Fail-closed Tor mode:** Only `socks5h://` is accepted; no fallback to
   direct connections; `.onion` URLs rejected unless Tor mode is active.
10. **Verify-before-decode licenses:** Relay verifies Ed25519 signature BEFORE
    decoding/parsing JSON; `used_licenses` stores only hashed IDs.
11. **Fail-closed `/admin/*`:** Bearer token required unless strict unproxied
    loopback; Origin/Host/CSRF checks enforced; never set CORS allow headers on
    `/admin/*`.
12. **Password unwrap-before-claim:** Unwrap `#p1.` locally via Argon2id before
    claiming; wrong password must not burn the drop and must emit a generic
    non-oracle error.

## Protected Boundaries

Do **not** modify any of the following without explicit maintainer approval and
a dedicated security review pass against [`harness/review-security.md`](harness/review-security.md):

- `docs/THREAT_MODEL.md`
- `docs/FORMAT.md §9` (dependency allowlists)
- `crates/crypto/src/format.rs`
- `crates/license/**`
- `Cargo.lock` and `web/package-lock.json` (any diff triggers a dependency
  review pass)

## Security Review

All security-relevant pull requests are audited in a fresh review pass against
[`harness/review-security.md`](harness/review-security.md). For reporting
vulnerabilities, see [`SECURITY.md`](SECURITY.md).
