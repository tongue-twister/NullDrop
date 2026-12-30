# NullDrop — Abuse Controls (normative)

NullDrop has no accounts and no sender authentication. Abuse controls
therefore rely on cost-imposition, not identity. This document describes
the controls on the relay and, honestly, where they are weak.

## 1. Unguessable drop IDs
- `drop_id` is 128 bits (16 bytes) from the OS CSPRNG, encoded as unpadded
  base64url (22 characters).
- The relay never stores or logs raw `drop_id` values:
  - Storage key / filename: `db_key = hex(SHA-256("nulldrop/v1/drop-id" || drop_id_bytes))`.
  - Log identifier: `log_hash = hex(SHA-256("nulldrop/v1/log-id" || drop_id_bytes))[0..16]`.
- Lookups validate that `drop_id` decodes to exactly 16 bytes and use
  constant-time comparison (`subtle::ConstantTimeEq`).
- Enumeration is infeasible: $2^{128}$ IDs.

## 2. Per-source token buckets
Two independent bucket pairs are tracked per peer IP in memory:

- **Control bucket:** burst `10` / `10 per 60s` and burst `100` /
  `100 per 3600s`, shared across:
  - `POST /v1/drops`
  - `POST /v1/drops/:id/claim`
  - `DELETE /v1/drops/:id`
- **Challenge bucket:** burst `20` / `20 per 60s` and burst `200` /
  `200 per 3600s`, applied to:
  - `POST /v1/pow/challenge`
- **Excluded:** `PUT /v1/drops/:id/chunks/:index`,
  `GET /v1/drops/:id/chunks/:index`, and `OPTIONS` preflight requests
  are excluded from IP rate limits; chunk endpoints are bounded by drop
  state, contiguity, and `NULLDROP_MAX_DROP_BYTES`. `OPTIONS` preflight
  requests are also excluded from PoW.

Implementation rules:
- Bucket key: `SHA-256(ephemeral_process_key || peer_ip_bytes)` in memory
  only, with idle eviction. Peer IPs are never written to disk or logs.
- Peer IP defaults to the TCP socket peer address. `NULLDROP_TRUST_PROXY=true`
  is opt-in only and MUST only be enabled behind a trusted reverse proxy
  that overwrites `X-Forwarded-For`.
- Exceeding a bucket returns `429 Too Many Requests` with error code
  `RATE_LIMITED` and a `Retry-After` header (ceiling seconds).

### Tor caveat
Behind Tor (or any shared NAT / VPN / CGNAT), the peer address is a Tor exit
node or a shared address. This means:
- Many honest users share one bucket -> **false positives** (legitimate users
  throttled).
- An attacker can rotate circuits to obtain new exits -> **false negatives**
  (limits trivially bypassed).
- For an onion-service deployment, every request appears to come from
  localhost; IP-based limiting is **meaningless**.

The token bucket is therefore a weak, best-effort control. It is
documented as such and must not be relied upon. The primary lever is PoW.

When the relay is deployed as an `.onion` hidden service, all requests
arrive from `127.0.0.1` (the local Tor sidecar). Per-IP buckets collapse
to a single shared bucket, which would self-DoS legitimate users under
light load. For `.onion` deployments, set
`NULLDROP_DISABLE_IP_RATE_LIMIT=true` to disable IP-based limiting; PoW
(with adaptive difficulty) remains the primary abuse lever.

## 3. Proof-of-work gate (primary control)
`POST /v1/drops` requires a single-use proof-of-work solution.

1. Client calls `POST /v1/pow/challenge`. The relay generates a 32-byte
   random server nonce (returned as 64 lowercase hex characters), records
   `(nonce, difficulty, expires_at)` in SQLite `pow_challenges` with a
   `120s` TTL (configurable), and returns `{ nonce, difficulty, expires_at }`.
2. Client finds a `u64` counter such that
   `SHA-256(raw_nonce_bytes(32) || uint64_be(counter))` has at least
   `difficulty` leading zero bits (MSB-first).
3. Client submits `{ "pow": { "nonce": "<hex>", "counter": <u64> } }` to
   `POST /v1/drops`.
4. The relay verifies the solution against the challenge's **stored**
   `difficulty` (not the current adaptive difficulty) and burns the
   challenge atomically in the same SQLite transaction that inserts the
   drop. Expired challenges are swept.

- Malformed or invalid solution -> `400 POW_INVALID`.
- Unknown, expired, or already-used challenge -> `400 POW_EXPIRED`.
- Binding to a single-use server nonce prevents precomputation and replay.
- PoW works identically over Tor because it costs compute, not identity.
- In the web client, PoW is solved in a same-origin Web Worker using a
  vendored pure-TypeScript SHA-256 implementation; the algorithm is
  unchanged (`SHA-256(raw_nonce_bytes(32) || uint64_be(counter))`,
  MSB-first leading zero bits).

### Adaptive difficulty
The relay tracks a sliding 60-second window of created drops (`window_count`):

```text
difficulty = min(
    NULLDROP_POW_MAX_DIFFICULTY,
    NULLDROP_POW_DIFFICULTY + floor(window_count / NULLDROP_POW_ADAPTIVE_THRESHOLD)
)
```

Defaults: `NULLDROP_POW_DIFFICULTY = 16`,
`NULLDROP_POW_ADAPTIVE_THRESHOLD = 30`, `NULLDROP_POW_MAX_DIFFICULTY = 24`.
Already-issued challenges retain the difficulty stored when they were issued.

## 4. Storage limits and TTLs
- Per-chunk limit: `1..=65592` bytes (`413 CHUNK_TOO_LARGE` if `0` or `> 65592`).
- Per-drop chunk count cap: `NULLDROP_MAX_DROP_BYTES / 65536 + 4` chunks
  (`413 CHUNK_TOO_LARGE`), preventing tiny-chunk SQLite row flooding.
- Per-drop cumulative stored ciphertext limit: `NULLDROP_MAX_DROP_BYTES`
  (default `104857600`, 100 MiB; `413 DROP_TOO_LARGE`). Advertised in
  `POST /v1/pow/challenge` so clients can fail fast before uploading.
- Relay-wide total disk cap: `NULLDROP_MAX_TOTAL_BYTES` (default
  `10737418240`, 10 GiB; `0` disables the cap; `507 STORAGE_FULL`).
- Upload idle TTL (`uploading`): `NULLDROP_UPLOAD_IDLE_SECS` (default
  `14400`, 4 hours), refreshed on each chunk `PUT` up to
  `created_at + NULLDROP_MAX_CLAIM_SECS`.
- Ready TTL (`ready`): `NULLDROP_UNCLAIMED_TTL_SECS` (default `172800`, 48 hours)
  from upload finalization.
- Claimed grace period: `min(NULLDROP_GRACE_SECS, 300)` (default `300`, 5
  minutes; relay refuses to start if `NULLDROP_GRACE_SECS > 300`). Each
  successful `GET` chunk renews `expires_at` by `grace_secs` up to a hard cap
  of `claimed_at + NULLDROP_MAX_CLAIM_SECS` (default `86400`, 24 hours; hard
  cap `604800`, 7 days) so large downloads over slow links (including Tor)
  can finish without losing one-time claim semantics.
- Expired drops are deleted synchronously on request and periodically by
  `sweep_expired(now)` every `NULLDROP_SWEEP_INTERVAL_SECS` (default `10`).

## 5. What these controls do not do
- They do not identify abusers. There is no identity to identify.
- They do not inspect content. The relay cannot read content (by design).
- They do not defend against a well-resourced attacker willing to pay the
  PoW cost; they only make abuse proportionally expensive.
