# Phase 03 — Web client

## Task: Implement the NullDrop web client (MVP)

### Read first
- AGENTS.md
- docs/FORMAT.md
- crates/crypto public API docs

### Instruction
1. Key is generated in the browser and placed ONLY in the URL fragment:
   https://host/d/<id>#<base64url-key>. The fragment is never included
   in HTTP requests.
2. Use the WASM crypto module for sealing/opening. Do not reimplement
   AEAD in JavaScript.
3. Upload: read file in 64 KiB slices, seal each slice, PUT to chunk
   endpoint, progress bar driven by bytes acknowledged.
4. Receive: GET header first, validate it, then GET chunks in order and
   open them. Never buffer the whole ciphertext in memory.
5. After the final chunk is written, POST the claim-complete signal.
   Show a clear "this link is now dead" confirmation.
6. QR code encodes the full fragment URL. Local QR library only,
   no remote image service.

### Constraints
- No framework runtime. Vanilla TS + WebCrypto + WASM only.
- No analytics, no error reporting, no CDN fonts.
- Must work in Tor Browser with JavaScript enabled. Document that.

### Done means
- [ ] Headless Chromium e2e: send 10 MB, receive 10 MB, SHA-256 match.
- [ ] Second visit to receive URL shows "link expired".
- [ ] DevTools network tab shows zero requests containing the key.
