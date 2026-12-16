# Phase 02 — Relay MVP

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
