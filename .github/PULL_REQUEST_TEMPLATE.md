## Summary

<!-- Briefly describe what changed and why. -->

## Security & Boundary Checklist

- [ ] **Rules 1–12 (`AGENTS.md`):** No DEK/fragment leakage, no raw `drop_id` logging, zero browser storage (`localStorage`/`sessionStorage`/`IndexedDB`/`document.cookie`), no `console.*` or `innerHTML` in `web/src/`, fail-closed Tor `socks5h://`, fail-closed `/admin/*`, and non-oracle password/chunk errors preserved.
- [ ] **Protected boundaries:** Did NOT modify `docs/THREAT_MODEL.md`, `docs/FORMAT.md §9`, `crates/crypto/src/format.rs`, or `crates/license/**` without explicit approval.
- [ ] **Dependencies:** No unapproved changes to `Cargo.lock` or `web/package-lock.json` (if changed, explain every crate/package diff).

## Verification

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --workspace -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `cargo test -p nulldrop-crypto --features wasm`
- [ ] `cargo audit --deny warnings`
- [ ] `wasm-pack build crates/crypto --target web --features wasm`
- [ ] `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
