# NullDrop — Prompt Library

Canonical copies also live in `harness/`. Keep both in sync.

## 10.1 Phase 01 — Crypto core

```markdown
## Task: Implement the NullDrop crypto core (MVP)

### Read first
- AGENTS.md
- docs/FORMAT.md (normative wire format, all sections)
- docs/THREAT_MODEL.md (adversaries A1–A3)

### Instruction
1. Implement crates/crypto with these public items:
   - generate_file_key() -> [u8; 32]
   - seal_stream(key, reader, writer) -> Result<StreamHeader>
   - open_stream(key, header, reader, writer) -> Result<()>
2. Follow docs/FORMAT.md exactly:
   - 40-byte preamble at stream offset 0..40.
   - Chunk frames: AES-256-GCM, 64 KiB plaintext chunks, 96-bit nonce,
     128-bit tag. Preamble is AAD to every chunk.
   - StreamKey = HKDF-SHA256(DEK, salt, "nulldrop/v1/segment").
   - Nonce = nonce_prefix(7) || uint32_be(index) || final_flag(1).
     nonce_prefix is at stream bytes 32..39.
   - Padding inside last chunk plaintext:
     tail_bytes || 0x00*pad_len || uint16_be(len(tail_bytes)),
     pad_len chosen so total ciphertext length lands on the next
     PURB bucket (docs/FORMAT.md §7).
3. Implement header validation per docs/FORMAT.md §2, with the six
   distinct error codes listed there.
4. Implement next_purb_bucket per docs/FORMAT.md §7.

### Constraints
- The dependency allowlist in docs/FORMAT.md §9 is normative.
  Any addition requires a human-approved edit to that section, a
  Cargo.lock review, and a cargo audit --deny warnings pass.
- No I/O types in the public API; take Read/Write generics.
- Do not implement PQ crypto in this phase.
- Every function must be deterministic given key, salt, and input.

### Done means
- [ ] Known-answer test vectors under tests/vectors/.
- [ ] Negative tests: wrong key, truncated stream, reordered chunk,
      duplicated chunk, extended stream with valid prefix.
- [ ] Header validation tests: non-zero reserved, non-zero reserved2,
      and all-zero nonce_prefix each fail with the specific error code.
- [ ] Padding round-trip for lengths
      {0, 1, 65534, 65535, 65536, 65537, 131072, 131073}:
      sealed total length equals next_purb_bucket(needed), and
      open_stream returns byte-identical plaintext.
- [ ] cargo test -p nulldrop-crypto green.
- [ ] cargo test -p nulldrop-crypto --features wasm green.
- [ ] cargo clippy -p nulldrop-crypto -- -D warnings clean.
- [ ] cargo audit --deny warnings clean.
```

## 10.2 Phase 02 — Relay MVP

```markdown
## Task: Implement the blind relay MVP

### Read first
- AGENTS.md
- docs/API.md
- docs/THREAT_MODEL.md §relay

### Instruction
1. Implement the drop state machine:
   created -> claimed -> grace (<= 5 min) -> deleted.
   Any transition to deleted removes ciphertext from disk within
   the same request, not on a later GC pass.
2. Endpoints:
   - POST /v1/drops               -> {drop_id, upload_url}
   - PUT  /v1/drops/:id/chunks/:index  (append-only, contiguous)
   - POST /v1/drops/:id/claim     -> {download_url, expires_at}
   - GET  /v1/drops/:id/chunks/:index
   - DELETE /v1/drops/:id
3. drop_id = 128-bit OS CSPRNG, URL-safe. Constant-time comparison.
4. Rate limit: per-source token bucket, 10/min, 100/h. Document the
   Tor caveat in docs/ABUSE.md.
5. Proof-of-work gate on POST /v1/drops: difficulty 16 leading zero
   bits, challenge bound to a short-lived server nonce. Adaptive
   difficulty under load. This is the primary abuse lever behind Tor.
6. Never write chunk bytes to any log target. Log only: event type,
   hash of drop_id, byte count, timestamp.

### Constraints
- SQLite only; no Redis. One file + one binary.
- No admin UI. Admin is `relay admin` subcommand.
- No sender authentication. There are no accounts.

### Done means
- [ ] curl transcript in docs/API.md reproduces every endpoint.
- [ ] Integration test: upload -> claim -> download -> second claim 410.
- [ ] Integration test: grace expiry deletes row and file.
- [ ] cargo test -p nulldrop-relay green.
```

## 10.3 Phase 03 — Web client

```markdown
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
```

## 10.4 Phase 04 — CLI client

```markdown
## Task: Implement the NullDrop CLI client (MVP)

### Read first
- AGENTS.md
- docs/API.md
- crates/crypto public API docs

### Instruction
1. Commands:
   - `nulldrop send <file>` -> prints fragment URL + QR in terminal
   - `nulldrop receive <url>` -> decrypts to <name> in cwd
   - `nulldrop cancel <drop_id>` -> DELETE
2. Resume support: if upload or download is interrupted, re-running the
   same command resumes from the last acknowledged chunk.
3. Progress bar on stderr; machine-readable output on stdout behind
   `--json` for scripting.
4. Key parsing: the fragment is stripped before any HTTP request is
   built. Add a unit test that asserts this.

### Constraints
- Single static binary.
- No config file required. Environment variables for host override only.
- No telemetry.

### Done means
- [ ] Round-trip of 100 MB between two CLI invocations, SHA-256 match.
- [ ] Interrupt at 50% and resume, final file SHA-256 match.
- [ ] Unit test: URL builder never emits the fragment.
```

## 10.5 Review prompt — Security review of any phase

```markdown
## Task: Security review — <phase name>

### Context
- Code under review: <paths>
- Normative docs: docs/THREAT_MODEL.md, docs/FORMAT.md, docs/API.md
- Adversaries: A1 passive network, A2 malicious relay, A3 global passive
  observer (traffic correlation acknowledged, not solved).

### Instruction
Produce findings ordered by severity (critical / high / medium / low).
For each: file, line, what is wrong, smallest fix. Check specifically:
1. Key material never leaves the fragment or client memory.
2. Relay logs contain no content, key, or raw drop ID.
3. Nonce construction: prefix freshness, index monotonicity, final flag,
   rejection of reorder / truncate / extend / duplicate.
4. Claim state machine cannot be raced to double download.
5. Grace-period deletion actually removes bytes from disk.
6. Rate-limit and PoW cannot be bypassed via chunk-level requests.
7. Padding does not leak plaintext length beyond the PURB bucket.

### Constraints
- Do not modify code. Report only.
- If a finding is out of scope for MVP, say so and reference its phase.

### Output
A markdown table of findings, then one of: SHIP / SHIP WITH FIXES /
DO NOT SHIP, with a one-paragraph justification.
```
