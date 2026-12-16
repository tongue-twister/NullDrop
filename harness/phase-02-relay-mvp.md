# Phase 02 — Relay MVP

## Task: Implement the blind relay MVP

### Read first
- AGENTS.md
- docs/API.md (normative)
- docs/ABUSE.md (normative)
- docs/FORMAT.md §9.2 (relay dependency allowlist)
- docs/THREAT_MODEL.md §2–§3

### Instruction
1. Implement the drop state machine per `docs/API.md §2`:
   `uploading -> ready -> claimed -> deleted`.
   - `claimed` carries `expires_at = claimed_at + min(NULLDROP_GRACE_SECS, 300)`
     (refuse to start if `NULLDROP_GRACE_SECS > 300`).
   - Atomic claim transition:
     `UPDATE drops SET state='claimed', claimed_at=?, expires_at=? WHERE db_key=? AND state='ready'`.
     Winner gets `200`; concurrent loser or subsequent claim while row
     exists gets `410 DROP_GONE`.
   - Deletion removes `drops` row, `chunks` rows, and unlinks
     `<data_dir>/drops/<db_key_hex>` synchronously within the request for
     `DELETE` or expired access, PLUS a background sweeper calling
     `sweep_expired(now)` every `NULLDROP_SWEEP_INTERVAL_SECS` (default 10).
   - No tombstones: after deletion, requests return `404 DROP_NOT_FOUND`.
2. Endpoints per `docs/API.md §3`:
   - `POST /v1/pow/challenge` -> `{ nonce, difficulty, expires_at }`
   - `POST /v1/drops` -> `{ drop_id, upload_url }`
   - `PUT  /v1/drops/:id/chunks/:index` (`?final=true` transitions `uploading -> ready`; contiguous, `1..=65592` bytes, raw `application/octet-stream`, cumulative `<= NULLDROP_MAX_DROP_BYTES`)
   - `POST /v1/drops/:id/claim` -> `{ download_url, expires_at, chunk_count, total_ciphertext_bytes }`
   - `GET  /v1/drops/:id/chunks/:index` (raw `application/octet-stream`, repeatable while `claimed` and unexpired)
   - `DELETE /v1/drops/:id` -> `{ deleted: true }`
3. Storage and drop IDs per `docs/API.md §1.2` and `§2.3`:
   - `drop_id` = 16 random bytes (OS CSPRNG), unpadded base64url; decode
     and validate exact 16-byte length on every request.
   - `db_key = hex(SHA-256("nulldrop/v1/drop-id" || drop_id_bytes))`,
     compared with `subtle::ConstantTimeEq`.
   - `log_hash = hex(SHA-256("nulldrop/v1/log-id" || drop_id_bytes))[0..16]`.
   - One opaque file per drop `<data_dir>/drops/<db_key_hex>`, SQLite
     `chunks` table `(db_key, idx, offset, len)`, `PRAGMA temp_store=MEMORY`
     and WAL mode on `<data_dir>`.
4. Rate limits per `docs/ABUSE.md §2`:
   - Control bucket (10/60s, 100/3600s) on `POST /v1/drops`,
     `POST /v1/drops/:id/claim`, `DELETE /v1/drops/:id`.
   - Challenge bucket (20/60s, 200/3600s) on `POST /v1/pow/challenge`.
   - Exclude chunk `PUT`/`GET`. Keyed in memory by
     `SHA-256(ephemeral_process_key || peer_ip_bytes)` with idle eviction.
   - `429 RATE_LIMITED` with `Retry-After` (ceil seconds).
   - Default socket peer IP; `NULLDROP_TRUST_PROXY=true` opt-in only.
5. Proof-of-work gate per `docs/ABUSE.md §3`:
   - Stored in SQLite `pow_challenges` (120s TTL), verified against the
     challenge's stored difficulty, burned atomically in the drop-creation
     transaction.
   - Adaptive difficulty over sliding 60s window of created drops
     (defaults: base 16, threshold 30, max 24).
6. Clock abstraction:
   - Define a `Clock` trait with `SystemClock` and `FakeClock`; `AppState`
     holds `Arc<dyn Clock>`.
7. CLI subcommands:
   - `relay serve` (default), `relay admin stats`, `relay admin gc`.
8. Logging:
   - Never write chunk bytes, keys, or raw `drop_id` to any log target.
     Log only event type, `log_hash`, byte count, and timestamp.
9. Docker:
   - Multi-stage `Dockerfile` compatible with `docker-compose.yml`
     (`read_only: true`, rw `/data` volume).

### Constraints
- The dependency allowlist in `docs/FORMAT.md §9.2` is normative. Any
  addition requires a human-approved edit to that section, a `Cargo.lock`
  review, and a `cargo audit --deny warnings` pass.
- SQLite only; no Redis. One file + one binary.
- Plain HTTP behind upstream TLS.
- No admin UI. Admin is `relay admin` subcommand.
- No sender authentication. There are no accounts.
- Out of scope for Phase 02: CORS (deferred to Phase 03), Tor, PQ crypto,
  web client, CLI client.

### Done means
- [ ] `docs/API.md §5` curl transcript verified against a running relay
      and verified outputs pasted into `docs/API.md`.
- [ ] Deterministic integration tests using temp SQLite + temp dir +
      `FakeClock` + explicit `sweep_expired(now)` (no sleeps):
      - upload (`uploading -> ready`) -> claim -> repeatable download ->
        second claim `410 DROP_GONE`.
      - concurrent claim race: exactly one `200`, all others `410 DROP_GONE`.
      - grace expiry deletes DB rows and unlinks file; subsequent access `404`.
      - unclaimed TTL expiry deletes DB rows and unlinks file.
      - `DELETE` deletes DB rows and unlinks file immediately.
      - PoW valid, invalid (`400 POW_INVALID`), expired/reused (`400 POW_EXPIRED`),
        and adaptive difficulty progression.
      - rate limit control & challenge buckets (`429 RATE_LIMITED` + `Retry-After`).
      - chunk contiguity (`409 CHUNK_OUT_OF_ORDER`), finalized upload (`409 DROP_FINALIZED`),
        chunk size (`413 CHUNK_TOO_LARGE`), drop size (`413 DROP_TOO_LARGE`),
        out-of-range GET (`404 CHUNK_NOT_FOUND`).
- [ ] `cargo test -p nulldrop-relay` green.
- [ ] `cargo clippy -p nulldrop-relay -- -D warnings` clean.
- [ ] `cargo audit --deny warnings` clean.
