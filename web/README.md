# NullDrop Web Client

Vanilla TypeScript + WebCrypto + WASM browser client for NullDrop.
Zero runtime npm dependencies, zero framework runtime, zero browser storage,
zero analytics/telemetry, zero CDN assets.

## Pinned toolchain versions
- Rust: `rust:1.89.0-bookworm`
- `wasm-pack`: `v0.13.1`
- Node.js: `node:22.14.0-bookworm-slim` (Node 22 LTS)
- Playwright container (for headless Chromium e2e): `mcr.microsoft.com/playwright:v1.50.0-noble`

## Known devDependency advisories
- `GHSA-7mvr-c777-76hp` on `playwright <1.55.1` / `@playwright/test 1.50.0` (high, dev-only).
- **Impact:** Dev-only; Playwright is never bundled into `web/dist`, and `npm audit --omit=dev` reports 0 vulnerabilities.
- **Reason:** `@playwright/test` is pinned to `1.50.0` to match `mcr.microsoft.com/playwright:v1.50.0-noble`, where browsers are pre-installed (the advisory concerns Playwright downloading browsers over unverified TLS, which does not occur in this container).
- **Remediation:** Bump `@playwright/test` and the Playwright container image tag together, re-run `npm run test:e2e`, and update `web/package-lock.json` and this README.

## Build

1. Build the WASM crypto core (generated `crates/crypto/pkg/` is not committed):
   ```sh
   wasm-pack build crates/crypto --target web --features wasm
   ```
2. Install devDependencies, typecheck, and bundle into `web/dist`:
   ```sh
   cd web
   npm ci
   npm run typecheck
   npm run build
   ```

> **Single-binary embedding (v1.3.0+):** The `nulldrop` single binary embeds
> `web/dist/` at compile time. Run `npm run build` before
> `cargo build --release -p nulldrop-cli`, or a placeholder page will be
> embedded instead. Set `NULLDROP_WEB_DIR` at runtime only if you want to
> override the embedded web client with a directory on disk.

## Tests

- Unit tests (`node --test`):
  ```sh
  cd web && npm run test
  ```
- Headless Chromium e2e tests (spawns the compiled `relay` binary against a temp directory and dynamically chosen free port):
  ```sh
  # Build relay binary first (e.g. cargo build --release -p nulldrop-relay)
  cd web && NULLDROP_RELAY_BIN=../target/release/relay npm run test:e2e
  ```
  In Docker (using the pinned Playwright image):
  ```sh
  docker run --rm -v "$PWD:/work" -w /work/web \
    -e NULLDROP_RELAY_BIN=/work/target/release/relay \
    mcr.microsoft.com/playwright:v1.50.0-noble \
    sh -c "npm ci && npm run test:e2e"
  ```

## Manual Tor Browser Verification Checklist

NullDrop targets **Tor Browser Standard** security level (JavaScript +
WebAssembly enabled). Safer and Safest levels disable WebAssembly and are
unsupported (the UI displays a clear startup notice).

Before releasing a web build, verify manually in Tor Browser (Standard):
- [ ] Open `https://<relay>/` (or `.onion/`). Page loads with zero console
      errors and zero blocked CSP violations.
- [ ] Verify footer displays the A3 global-passive-observer notice.
- [ ] Upload a test file (> 1 MB). Confirm PoW Worker completes, progress
      advances, and share URL + inline SVG QR code render.
- [ ] Open the share link in a new Tor Browser tab. Confirm the `#...`
      fragment disappears from the address bar immediately on load and no
      network request is made until clicking **Download & decrypt**.
- [ ] Inspect DevTools Network tab: confirm zero requests contain the key
      fragment, `Referrer-Policy: no-referrer` and `Content-Security-Policy`
      are present, and no third-party requests occur.
- [ ] Click **Download & decrypt**: confirm decrypted file SHA-256 matches
      the original and the UI confirms `"This link is now dead."`
- [ ] Switch Tor Browser to **Safer** or **Safest** and reload: confirm the
      startup notice explains that Tor Browser Standard is required.
