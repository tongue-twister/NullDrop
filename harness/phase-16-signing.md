# Phase 16 — Release Signing & SLSA Provenance (v1.14.1)

## Goal
Add cryptographic release signing and build provenance to NullDrop's GitHub
Actions release workflow without adding any runtime or build-time Rust/npm
dependencies and without changing crypto, wire format, relay, CLI, or web
behavior:
1. Keyless OIDC blob signing with Sigstore `cosign` (`sigstore/cosign-installer@v3`
   + `cosign sign-blob --yes`), publishing `.sig` files alongside every release
   binary.
2. GitHub-native SLSA build provenance attestations via
   `actions/attest-build-provenance@v1`, verifiable with `gh attestation verify`.
3. User-facing verification instructions in `README.md` and `docs/INSTALL.md`.

## Normative constraints
- Zero changes to `crates/**`, `docs/FORMAT.md`, `docs/API.md`,
  `docs/ABUSE.md`, `docs/THREAT_MODEL.md`, `docs/FAQ.md`, `docs/HOSTED.md`,
  `docs/OPERATIONS.md`, `web/vendor/**`, `web/src/assets/**`,
  `web/package-lock.json`, `.github/workflows/ci.yml`.
- Zero new Rust or npm dependencies (`Cargo.lock` changes limited to workspace
  version bump `1.14.0 -> 1.14.1`).
- Workflow permissions limited to `contents: write`, `id-token: write`, and
  `attestations: write`.
- `SHA256SUMS.txt` covers both release binaries and their `.sig` files.

## Deliverables
1. **Docs (phase-16.0):**
   - `README.md`: "Verify release signatures" section (SLSA provenance, cosign
     blob signature, SHA-256 baseline).
   - `docs/INSTALL.md`: expanded "Verify download" section with `gh attestation
     verify` and `cosign verify-blob`.
   - `docs/HARDENING.md`: launch readiness items for cosign signing and SLSA
     attestations.
   - `CHANGELOG.md`: `[1.14.1]` entry.
   - `harness/phase-16-signing.md`.
2. **CI workflow (phase-16.1):**
   - `.github/workflows/release.yml`:
     - Top-level permissions: `contents: write`, `id-token: write`,
       `attestations: write`.
     - `build` job: install cosign (`sigstore/cosign-installer@v3`), run
       `cosign sign-blob --yes --output-signature "${OUT}.sig" "$OUT"` for each
       built binary (and any archive), upload both binaries and `.sig` files.
     - `release` job: run `actions/attest-build-provenance@v1` over downloaded
       binaries/archives, generate `SHA256SUMS.txt` covering both binaries and
       `.sig` files, publish all binaries, `.sig` files, `LICENSE`, and
       `SHA256SUMS.txt` to the GitHub Release.
3. **Release (v1.14.1):**
   - Version bump `1.14.0 -> 1.14.1` in `Cargo.toml`, `Cargo.lock`,
     `web/package.json`, `web/src/index.html`.
   - Annotated tag `v1.14.1`.

## Out of scope
- Hardware/offline signing keys (keyless Sigstore OIDC is used instead).
- Apple Developer ID code signing and notarization (separate).
- Windows Authenticode / Trusted Signing (separate).

## Done means
- `.github/workflows/release.yml` parses cleanly with PyYAML.
- `cargo fmt --check`, `cargo build --workspace`, `cargo test --workspace`,
  `cargo clippy --workspace -- -D warnings`, `cargo audit --deny warnings` all
  pass in `rust:1.89.0-bookworm`.
- Security grep checks (`localStorage|sessionStorage|indexedDB|document.cookie`,
  `console.`) in `web/src/` are empty.
- `Cargo.lock` diff vs `v1.14.0` contains workspace version bumps only.
- 3 clean commits (`phase-16.0`, `phase-16.1`, `release: v1.14.1`) with
  annotated tag `v1.14.1` on HEAD.
