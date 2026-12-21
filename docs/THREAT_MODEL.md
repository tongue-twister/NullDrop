# NullDrop — Threat Model (normative)

> Boundary file: do not modify without human approval (see AGENTS.md).

## 1. Adversaries
- **A1 — Passive network observer.** Sees ciphertext and traffic shape. Mitigation: E2EE, padding, optional Tor.
- **A2 — Malicious or compromised relay.** Sees stored ciphertext, drop IDs, sizes, timestamps, claim counts, and peer addresses. Mitigation: key lives in URL fragment only, blind storage, deletion after claim. Deletion is unlink-based; SSD wear-leveling and copy-on-write filesystem remnants are outside the relay's threat model boundary (A2 does not cover physical media recovery).
- **A3 — Global passive observer.** Can correlate traffic at both endpoints. Mitigation: Tor raises the cost. **This is acknowledged, not solved.** Say so in every UI and doc.

## 2. What the relay may see
Drop ID (random), approximate file size (after padding), upload and download timestamps, claim count, peer address or Tor exit node.

## 3. What the relay must never see
File content, file name, encryption key, sender identity, receiver identity, plaintext length beyond the padding bucket.

## 4. Web client
- State lives in browser JS/WASM memory only: zero `localStorage`, `sessionStorage`, `IndexedDB`, or cookies; no service worker; no console logging of keys, URL fragments, or plaintext; no analytics or telemetry.
- The receiver strips the URL fragment immediately on load (`history.replaceState`) and never displays the key or full link in the DOM.
- `POST /v1/drops/:id/claim` happens only on an explicit user click ("Download & decrypt"), never on page load, so link-preview bots and prefetchers cannot burn a one-time drop.
- The web UI footer MUST include a concise A3 disclosure: a global passive observer can correlate traffic; Tor raises the cost, it does not solve it.
- The target environment is Tor Browser Standard (JavaScript + WebAssembly). There is no WebCrypto AEAD fallback; Safer and Safest security levels are unsupported and display a clear startup notice.
- The v1 encrypted stream contains no filename; any default download filename is a local receiver-side convention and is never sent to the relay.

## 5. Out of scope for MVP
Tor transport, post-quantum crypto, mobile apps, group transfers, payments. All of these are phase 05+.
