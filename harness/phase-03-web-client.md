# Phase 03 — Web client

## Task: Implement the NullDrop web client (MVP)

### Read first
- `AGENTS.md`
- `docs/FORMAT.md`
- `docs/API.md`
- `docs/THREAT_MODEL.md`
- `docs/ABUSE.md`
- `crates/crypto` public API docs

### Instructions
1. **Build & stack:** Vanilla TypeScript + WebCrypto + WASM, no
   framework runtime, no runtime npm dependencies, no CDN, no
   analytics. Build WASM with
   `wasm-pack build crates/crypto --target web --features wasm`
   (generated `pkg/` is not committed). Output static site to
   `web/dist`.
2. **Key handling:**
   - Parse and validate the 32-byte base64url DEK from the URL fragment
     (`https://<host>/d/<id>#<base64url-key>`) immediately on load.
   - Strip the fragment from the address bar via
     `history.replaceState(null, "", location.pathname)` before any
     network call; zeroize the JS key buffer after WASM initialization.
   - The fragment is never included in any HTTP request. Reload without
     a fragment shows "missing decryption key" and makes no request.
   - The receiver DOM never displays the key or full link; the sender
     UI displays the share URL and a QR code (vendored MIT Nayuki
     `qrcodegen` core in `web/vendor/qrcodegen/`, rendered as inline
     SVG, no `<canvas>`).
   - Enforce `Referrer-Policy: no-referrer` (meta tag and HTTP header).
3. **Sender upload:**
   - Generate the 32-byte key in the browser; use the WASM
     `StreamSealer` (thin adapter over a pure-Rust incremental API in
     `crates/crypto`, cross-checked byte-for-byte against `seal_stream`
     and KAT vectors; do not reimplement AEAD in JavaScript).
   - Chunk `0` = `40-byte preamble || frame_0`; subsequent chunks =
     `frame_i`. Upload via sequential `PUT /v1/drops/:id/chunks/:index`,
     one chunk in flight at a time, with `?final=true` on the last
     chunk. An empty file produces one final chunk.
   - Solve the PoW challenge in a same-origin Web Worker (separate
     worker file, not `blob:`) using vendored pure-TS SHA-256.
     Auto-retry once on `POW_EXPIRED` or `POW_INVALID`.
   - Progress bar = `acknowledged_wire_bytes / total_wire_bytes` from
     the sealer, updated only on `PUT` `200 OK`.
   - Retry transient network errors, `5xx`, and `429` (respecting
     `Retry-After`) up to 3 times with backoff. Abort cleanly on
     `409 CHUNK_OUT_OF_ORDER`, `409 DROP_FINALIZED`, or `413`.
   - Provide a Cancel button that calls `DELETE /v1/drops/:id`
     best-effort. Warn the user to keep the tab open during upload.
4. **Receiver download:**
   - Require an explicit "Download & decrypt" click before calling
     `POST /v1/drops/:id/claim` (never auto-claim on page load).
   - Use `chunk_count`, `expires_at`, and `total_ciphertext_bytes` from
     the claim response.
   - `GET` chunk `0`, split and validate the 40-byte preamble with the
     WASM `StreamOpener`, decrypt `frame_0`, then `GET` chunks
     `1..chunk_count-1` in order.
   - Decrypt each chunk immediately and discard the ciphertext; collect
     verified plaintext slices in memory (bounded by relay max 100 MiB).
   - Trigger `Blob` + `<a download>` only after the final chunk's AEAD
     tag and `original_len` check succeed, then revoke the object URL.
   - Default download filename: `nulldrop-<first 8 chars of drop_id>.bin`
     (editable locally, never sent to the relay).
   - After save, call `DELETE /v1/drops/:id` and show
     "This link is now dead" on `200` or `404`; if `DELETE` fails,
     warn that the link expires at `expires_at`.
   - Retry transient `GET` failures up to 3 times while
     `now < expires_at`. Warn the user not to reload after claiming.
5. **Error UX mapping (exact):**
   - Missing or malformed fragment -> local error before any network
     call.
   - Receive `410 DROP_GONE` and `404 DROP_NOT_FOUND` -> "Link expired".
   - Receive `409 DROP_NOT_READY` -> "Upload is still in progress".
   - `400 POW_EXPIRED` / `POW_INVALID` -> one auto-retry, then error.
   - `429 RATE_LIMITED` -> `Retry-After` countdown.
   - `413 CHUNK_TOO_LARGE` / `413 DROP_TOO_LARGE` -> size limit error.
   - `409 DROP_FINALIZED` / `409 CHUNK_OUT_OF_ORDER` ->
     "Upload interrupted. Start a new drop."
   - `404 CHUNK_NOT_FOUND` / `500 INTERNAL_ERROR` ->
     "Relay error. Try again."
   - Any WASM `FormatError` -> generic non-oracle
     "Decryption failed: invalid key or corrupted file."
6. **Build & Docker:**
   - `web/package.json` scripts: `typecheck`, `build` (outputs
     `web/dist`), `test` (`node --test`), `test:e2e` (Playwright).
   - Multi-stage `Dockerfile` adds pinned `wasm-pack` + pinned Node 22
     LTS build stages; runtime copies `web/dist` to `/srv/web`;
     `docker-compose.yml` sets `NULLDROP_WEB_DIR=/srv/web` while
     keeping `read_only: true` compatible.
   - Implement optional static web serving (`NULLDROP_WEB_DIR` via
     `tower-http` `ServeDir`) and optional CORS
     (`NULLDROP_CORS_ORIGIN`) in `crates/relay` per `docs/API.md §6`.

### Constraints
- Zero `localStorage`, `sessionStorage`, `IndexedDB`, or cookies; no
  service worker.
- No console logging of keys, URL fragments, full URLs, or plaintext.
- No `<canvas>`, no `SharedArrayBuffer`, no `showSaveFilePicker`.
- No analytics, no telemetry, no error reporting, no CDN fonts or
  scripts.
- Include the concise A3 threat-model disclosure in the UI footer
  (global passive observer can correlate traffic; Tor raises the cost,
  does not solve it).
- Strict CSP and security headers as specified in `docs/API.md §6.3`.
- Target Tor Browser Standard (JavaScript + WebAssembly enabled).
  Detect missing `WebAssembly` or `crypto.subtle` on startup and show a
  clear notice that Tor Browser Standard is required. Document a manual
  Tor Browser verification checklist in `web/README.md`.

### Out of scope
- Cross-reload upload/download resume (Phase 04 CLI).
- Tor transport and post-quantum crypto (Phase 05).
- Mobile apps, group transfers, accounts/payments (Phase 05–06).
- Service worker / offline support.
- Filename inside the encrypted stream (v2+).
- I2P transport (not planned).
- WebCrypto AEAD fallback for Tor Browser Safer/Safest levels.

### Done means
- [ ] Unit tests (`cd web && npm run test`, `node --test`): fragment
      strip; URL builder never emits the fragment; PoW leading-zero
      check (known vector, difficulty 16).
- [ ] Rust crypto cross-check tests: `StreamSealer` / `StreamOpener`
      match `seal_stream` / `open_stream` and KAT vectors byte-for-byte.
- [ ] Playwright headless Chromium e2e (`cd web && npm run test:e2e`)
      spawning the compiled relay binary with a temp data dir and
      dynamically chosen free port (`NULLDROP_POW_DIFFICULTY=8`,
      `NULLDROP_GRACE_SECS=2`, `NULLDROP_SWEEP_INTERVAL_SECS=1`, high
      adaptive threshold):
      - 10 MB upload -> receive -> byte-identical SHA-256 match.
      - Second visit after `DELETE` shows "Link expired" (real `404`).
      - Route-intercepted `410` on claim shows "Link expired" (no
        wall-clock sleep).
      - `page.on('request')` + `requestfailed` asserts no request URL,
        header, or body contains the key in base64url, hex, or raw
        base64 form (both upload and receive flows).
      - After receiver load, `location.hash` is empty; `localStorage`
        and `document.cookie` are empty; CSP and `Referrer-Policy`
        headers are present.
- [ ] Docker Compose smoke check: relay serves web at `/` with
      `NULLDROP_WEB_DIR=/srv/web` and `curl` succeeds against `/` and
      `/d/<id>`.
