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

## 5. CLI client
- Upload resume state transiently stores the DEK in an owner-only (`0600`) JSON file inside an owner-only (`0700`) state directory; it is unlinked immediately on final chunk `200 OK`, cancel, expiry, or unrecoverable error. `--no-resume` disables it. Threat-model note: the sender already has the plaintext file on the same disk; the relay remains blind; multi-user systems rely on OS permissions; if disk at rest is untrusted, use `--no-resume`.
- Download resume state NEVER contains the DEK (the DEK is supplied again via the URL on re-run). Receive state stores only non-secret metadata (`host`, `drop_id_hash`, `expires_at`, `chunk_count`, `total_ciphertext_bytes`, `next_chunk_index`, `preamble_hex`, `declared_len`, `emitted_file_bytes`, `total_decrypted_bytes`, `part_path`, `target_path`).
- The CLI passes the URL fragment only through the local URL parser; it never builds request URLs with fragments. `receive` accepts the URL from stdin or a TTY prompt; argv exposure (shell history / `ps`) is documented.
- No `--verbose` flag in Phase 04 MVP; error messages never echo the fragment or full URL with fragment (except intentional sender share URL output and QR).
- Partial decrypted output is written only to an owner-only (`0600`) `<target>.nulldrop.part` temp file in the target directory; on any `FormatError`, the `.part` file and resume state are unlinked immediately so unauthenticated plaintext is never left at the target path. On success, `sync_all` + atomic rename; an existing target is refused unless `--force` is passed.
- Cleartext `http://` to non-loopback hosts prints a clear warning; loopback (`127.0.0.1`, `localhost`, `::1`, `[::1]`) is exempt.
- Phase 04 has NO Tor/SOCKS proxy support (Phase 05), and the CLI does NOT read `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` environment variables.
- `--help` includes a concise A3 reminder: global passive traffic correlation is acknowledged; Tor raises the cost, it does not solve it.

## 6. Out of scope for MVP
Tor transport, post-quantum crypto, mobile apps, group transfers, payments. All of these are phase 05+.
