# NullDrop — Threat Model (normative)

> Boundary file: do not modify without human approval (see AGENTS.md).

## 1. Adversaries
- **A1 — Passive network observer.** Sees ciphertext and traffic shape. Mitigation: E2EE, padding, optional Tor.
- **A2 — Malicious or compromised relay.** Sees stored ciphertext, drop IDs, sizes, timestamps, claim counts, and peer addresses. Mitigation: key lives in URL fragment only, blind storage, deletion after claim. Deletion is unlink-based; SSD wear-leveling and copy-on-write filesystem remnants are outside the relay's threat model boundary (A2 does not cover physical media recovery).
- **A3 — Global passive observer.** Can correlate traffic at both endpoints. Mitigation: Tor raises the cost. **This is acknowledged, not solved.** Say so in every UI and doc.

### 1.5 Paid tier (hosted relay) — A4
- **A4 — License issuer / hosted relay operator.** Issues single-use Ed25519-signed licenses and operates a hosted relay (e.g. `nulldrop.com`).
  - **What A4 sees:** The opaque 16-byte random license `id` (hashed as `SHA-256("nulldrop/v1/license-id" || id_bytes)` in `used_licenses`), drop metadata identical to A2 (hashed drop ID, padded size, timestamps, claim count, peer address), and — via any out-of-band or future (v1.8.0) payment channel — buyer identity associated with a specific license issuance.
  - **What A4 must never see:** File content, file name, or DEK (unchanged from A2).
  - **Unlinkability:** Because each license is single-use (`max_uses = 1`) with an independent 16-byte random `id`, drops created from two separate purchases are not linkable to each other or to the same payer on the relay.
  - **Blind-signed fungible quota credits (`ndc1.`, v2.7.0+):** To let buyers spend purchased capacity across multiple independent drops without creating linkable accounts, NullDrop supports RFC 9474 `RSABSSA-SHA384-PSS-Randomized` (RSA-2048, `e = 65537`, `sLen = 48`) 1 GiB quota credits (`ndc1.<YYYY-MM>.<b64url(64B prepared_msg)>.<b64url(256B sig)>`).
    - **A4 unlinkability:** During minting (`POST /buy/orders/:id/mint`), the vending daemon signs only client-blinded messages and never sees the final `prepared_msg` or unblinded signature. At redemption (`POST /v1/drops` and `POST /v1/drops/:id/credits`), the relay verifies RSA-PSS signatures via `ring` and records only `SHA-256("nulldrop/v1/credit-nullifier\0" || kid || "\0" || prepared_msg)` in `used_credits` (with **no `drop_db_key` column**). The ephemeral `drop_credit_acks` table used for lost-ACK idempotency is purged immediately on drop finalization (`?final=true`) or `DELETE`. Even a colluding vending + relay operator cannot link a payment invoice to a drop or cryptographically link two drops funded from the same credit pack.
    - **Clearnet IP caveat under A2:** Cryptographic unlinkability does not hide network metadata. A malicious or compromised relay (A2) can still correlate clearnet IP addresses across drops uploaded from the same connection; users requiring network-level unlinkability MUST use Tor with fresh circuits per drop.
    - **Monthly epoch `k`-anonymity set:** All credit packs minted in calendar month `YYYY-MM` share one monthly RSA-2048 epoch key (valid 90 days from month start). The anonymity set for a credit is the set of buyers minting credits under that monthly epoch key; low-volume relays have a correspondingly smaller `k`-anonymity set.
    - **Key-tagging auditability (RFC 9576 §5.1):** Both vending (`GET /buy/epochs`) and the relay (`GET /v1/credits/epochs`) publicly expose active monthly epoch keys (`kid`, `spki_sha256`, `expires_at`), and the relay pins each `kid` in SQLite (refusing silent overwrites), allowing clients and auditors to detect targeted per-buyer key-tagging.
  - **On-relay signing key (optional):** For hosted relay operators, the license signing key MAY be stored on the relay host at `{data_dir}/privkey.pem` (`0600`) for convenient keygen/issue via the admin panel. Self-hosters are recommended to keep it offline. The threat model is unchanged: file content, filename, and DEK remain invisible; A4 sees the same drop metadata as before.
  - **Admin panel scope:** Admin panel access (bearer token or loopback) does not reveal file content or DEK — it can only see drop metadata (`db_key` hash, state, sizes, timestamps) which the operator already has via direct SQLite access.

### 1.6 Password-protected links (v1.9.0+)
Optional client-side password layer wraps the 32-byte DEK with a key and nonce derived from a user-chosen password via Argon2id (`m = 64 MiB`, `t = 3`, `p = 4`, 44-byte output) and AES-256-GCM. The 16-byte random salt and 48-byte wrapped DEK live in the URL fragment (`#p1.<salt>.<wrapped_dek>`); the relay never sees the fragment or password.
- **A1 / A2 / A3 / A4 unchanged:** The password layer is strictly client-side; the wire format and relay are unchanged.
- **Attacker with URL fragment but NOT password:** Cannot unwrap the DEK and therefore cannot decrypt the file. Offline brute-force cost is bounded by Argon2id (`m = 64 MiB`, `t = 3`, `p = 4`; ~1000 guesses/sec on a fast GPU farm). A 12+ character high-entropy passphrase resists offline cracking.
- **Attacker with BOTH URL fragment AND password:** Can unwrap the DEK and decrypt the file (same as the unprotected case). The password acts as a second factor if the URL leaks.
- **Unwrap before claim:** Receivers unwrap the DEK locally before calling `POST /v1/drops/:id/claim`. A wrong password returns a generic `"invalid password or corrupted link"` error (no oracle) and does not burn the one-time drop.
- **Filename secrecy (v2.0.0+):** Wire format v2 moves the filename and optional MIME type inside the AEAD-encrypted stream and omits `&n=` from the URL fragment. This closes the v1 `&n=` filename-in-URL-fragment leak: anyone holding a password-protected `#p1.` link without the password can no longer learn the filename. For legacy v1 links (`--wire-format v1`), `&n=` remains unencrypted in the fragment (use `--no-name-in-url` if filename secrecy is needed on v1).
- **Encrypted metadata parsing (v2.0.0+):** After AEAD authentication succeeds, the decrypted metadata JSON is still untrusted sender-controlled input. Mitigations: hard 4 KiB (`4096` byte) cap and UTF-8 validation in `nulldrop-crypto`, strict JSON parsing in CLI (`serde_json`) and Web (`JSON.parse`), and mandatory `sanitize_filename` (basename extraction, control-character stripping, traversal/`..` rejection, Windows reserved-name rejection, 100-byte UTF-8 cap) before display or disk write.
- **No persistence or logging:** The password is never sent to the relay, never logged, never stored in browser storage, and never persisted in CLI state files. On resumed CLI uploads, the user must re-supply the password on the completing invocation (a fresh salt is generated, so the `#p1.` fragment may differ from an earlier partial run).

### Post-quantum security of file content
NullDrop v1 encrypts file content with AES-256-GCM keyed by a 32-byte random DEK delivered out-of-band via the URL fragment. Under Grover's algorithm a 256-bit symmetric key retains about 128 bits of security, which is PQ-safe for the file content under the current threat model. There is no key-exchange handshake in v1; PQXDH and ML-KEM-768 from Signal-style messaging protocols do not apply to a one-shot symmetric drop. If a future version adds receiver-addressed drops or interactive key exchange, that is a v2 wire-format change and out of scope for the v1 MVP. PQ crypto is therefore deferred out of Phase 05.

## 2. What the relay may see
Drop ID (random), approximate file size (after padding), upload and download timestamps, claim count, peer address or Tor exit node.

## 3. What the relay must never see
File content, file name, encryption key, sender identity, receiver identity, plaintext length beyond the padding bucket.

## 4. Web client
- State lives in browser JS/WASM memory only: zero `localStorage`, `sessionStorage`, `IndexedDB`, or cookies; no service worker; no console logging of keys, URL fragments, or plaintext; no analytics or telemetry.
- The receiver strips the URL fragment immediately on load (`history.replaceState`) and never displays the key or full link in the DOM.
- `POST /v1/drops/:id/claim` happens only on an explicit user click ("Download & decrypt"), never on page load, so link-preview bots and prefetchers cannot burn a one-time drop.
- The web UI footer MUST include a concise A3 disclosure: a global passive observer can correlate traffic; Tor raises the cost, it does not solve it.
- The target environment is Tor Browser Standard (JavaScript + WebAssembly). There is no WebCrypto AEAD fallback; Safer and Safest security levels are unsupported and display a clear startup notice. Tor routing for the web client is provided by Tor Browser itself; the web client makes no transport changes for Tor mode.
- Wire format v2 (v2.0.0+) encrypts the filename and optional MIME type inside the AEAD stream and omits `&n=` from the URL fragment. Legacy v1 streams contain no filename and may carry `&n=<base64url(filename)>` in the URL fragment (received for backward compatibility). In both versions, the relay never sees the filename, and receivers sanitize the decoded filename before display or save, falling back to `nulldrop-<first 8 chars of drop_id>.bin`.
- If the web client is served from a non-loopback hostname that is not `.onion`, a banner warns the user that the relay can see their IP address.
- For v1 downloads on browsers supporting the File System Access API (Chrome/Edge), decrypted chunks stream directly to the chosen file handle and are aborted on any authentication error so unauthenticated plaintext is never finalized. For v2 downloads, the filename is unknown until chunk 0 is decrypted (after claiming), so the web client uses Blob download (`a.download` set to the sanitized metadata filename); very large files (>1 GiB) should use the CLI. SHA-256 verification streams in WASM with O(chunk) memory.

## 5. CLI client
- Upload resume state transiently stores the DEK in an owner-only (`0600`) JSON file inside an owner-only (`0700`) state directory; it is unlinked immediately on final chunk `200 OK`, cancel, expiry, or unrecoverable error. `--no-resume` disables it. Threat-model note: the sender already has the plaintext file on the same disk; the relay remains blind; multi-user systems rely on OS permissions; if disk at rest is untrusted, use `--no-resume`.
- Download resume state NEVER contains the DEK (the DEK is supplied again via the URL on re-run). Receive state stores only non-secret metadata (`host`, `drop_id_hash`, `expires_at`, `chunk_count`, `total_ciphertext_bytes`, `next_chunk_index`, `preamble_hex`, `declared_len`, `emitted_file_bytes`, `total_decrypted_bytes`, `part_path`, `target_path`).
- The CLI passes the URL fragment only through the local URL parser; it never builds request URLs with fragments. `receive` accepts the URL from stdin or a TTY prompt; argv exposure (shell history / `ps`) is documented.
- No `--verbose` flag in Phase 04 MVP; error messages never echo the fragment or full URL with fragment (except intentional sender share URL output and QR).
- Partial decrypted output is written only to an owner-only (`0600`) `<target>.nulldrop.part` temp file in the target directory; on any `FormatError`, the `.part` file and resume state are unlinked immediately so unauthenticated plaintext is never left at the target path. On success, `sync_all` + atomic rename; an existing target is refused unless `--force` is passed.
- Cleartext `http://` to non-loopback hosts prints a clear warning; loopback (`127.0.0.1`, `localhost`, `::1`, `[::1]`) is exempt.
- Phase 05 adds opt-in Tor support in the CLI via `--tor` / `--tor-proxy` / `NULLDROP_TOR_PROXY` (SOCKS5h); ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` remain ignored; Tor mode is fail-closed. `.onion` URLs are rejected unless Tor mode is active.
- The CLI auto-detects a Tor SOCKS proxy on `127.0.0.1:9050` or `127.0.0.1:9150` for non-loopback hosts and routes through it when found. If no Tor is available it prints a warning unless `--no-tor` is passed.
- Sliding grace renewal on `GET` chunk extends a claimed drop only while the winning claimant is actively downloading, capped by `NULLDROP_MAX_CLAIM_SECS` (default 24h), and never allows a second claim.
- `--help` includes a concise A3 reminder: global passive traffic correlation is acknowledged; Tor raises the cost, it does not solve it.
- `--license @file` avoids argv exposure of the license blob; passing `--license` directly in argv is documented as user responsibility (shell history / `ps`).

## 6. Out of scope for MVP
- Post-quantum crypto (deferred per the note above; v1 file content is already PQ-safe), addressed ML-KEM-768 drops (v2 wire format), mobile apps, group transfers.
- Payment processing, accounts, subscriptions, and paywalls (deferred to v1.8.0+). Self-hosted relays remain license-free and free to use; optional donations are out-of-band and have no runtime impact.
