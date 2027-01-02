# NullDrop — Relay API v1 (normative)

Version: 1
Status: normative. Changes require a human-approved edit to this file
and a security review pass.

The relay serves plain HTTP behind an upstream TLS terminator. Optional
static web client serving and CORS are specified in §6.

---

## 1. Conventions

### 1.1 Envelope
All JSON responses (success and error) use the envelope:

```json
{
  "data": { ... },
  "error": null,
  "meta": {}
}
```

On error:

```json
{
  "data": null,
  "error": { "code": "<ERROR_CODE>", "message": "<human-readable detail>" },
  "meta": {}
}
```

- All URLs returned in `data` are relative paths (e.g. `/v1/drops/<id>`).
- All timestamps in JSON are RFC 3339 UTC strings (e.g. `2026-12-16T12:00:00Z`).
  Internal storage and comparisons use Unix epoch seconds.
- `PUT /v1/drops/:id/chunks/:index` accepts a raw `application/octet-stream`
  body and returns the JSON envelope.
- `GET /v1/drops/:id/chunks/:index` returns `200 OK` with raw
  `application/octet-stream` body on success, and the JSON envelope on any
  error.

### 1.2 Drop IDs, storage keys, and logging
- `drop_id` is 16 random bytes (128 bits) from the OS CSPRNG, encoded as
  unpadded base64url (22 ASCII characters).
- Every request with `:id` MUST decode `:id` and validate that it is
  exactly 16 bytes; otherwise return `400 BAD_REQUEST`.
- Storage primary key and filename:
  `db_key = hex(SHA-256("nulldrop/v1/drop-id" || drop_id_bytes))` (64
  lowercase hex characters). Comparisons use `subtle::ConstantTimeEq`.
- Log identifier:
  `log_hash = hex(SHA-256("nulldrop/v1/log-id" || drop_id_bytes))[0..16]`
  (first 16 lowercase hex characters).
- The raw `drop_id` MUST NEVER be persisted to SQLite, used as a filename,
  or written to any log target.
- Logging rules: log ONLY event type, `log_hash`, byte count, and
  timestamp. Never log chunk bytes, keys, or raw drop IDs.

### 1.3 Error codes and HTTP status mapping

| HTTP | Code | Meaning |
|---|---|---|
| `400` | `BAD_REQUEST` | Malformed request, invalid `drop_id`, or invalid JSON/query |
| `400` | `POW_INVALID` | PoW solution malformed or does not meet challenge difficulty |
| `400` | `POW_EXPIRED` | PoW challenge unknown, expired, or already used |
| `400` | `ADMIN_NO_PRIVKEY` | Admin license issuance requested but `{data_dir}/privkey.pem` is missing |
| `400` | `ADMIN_INVALID_CONFIG` | Invalid admin configuration update (e.g. `require_license=true` without pubkey, or TTL out of range) |
| `401` | `LICENSE_REQUIRED` | Relay requires a license (`NULLDROP_REQUIRE_LICENSE=true`) and none was provided |
| `401` | `ADMIN_AUTH_REQUIRED` | Missing or invalid `Authorization: Bearer` token for `/admin/*` |
| `403` | `ADMIN_ORIGIN_MISMATCH` | `Origin` header host[:port] does not match `Host` header on `/admin/*` |
| `403` | `LICENSE_INVALID` | License signature invalid, blob malformed, or relay has no license pubkey configured |
| `403` | `LICENSE_EXPIRED` | License `expires_at` is in the past |
| `403` | `LICENSE_NOT_YET_VALID` | License `not_before` is in the future |
| `403` | `LICENSE_USED` | License `id` has already been redeemed |
| `400` | `EPOCH_UNKNOWN` | Credit references an epoch `kid` not yet pinned on the relay and no valid `epoch_cert` was provided |
| `400` | `CREDIT_LIMIT_EXCEEDED` | Attaching credits would exceed `NULLDROP_LICENSED_MAX_DROP_BYTES` |
| `403` | `EPOCH_CERT_INVALID` | `EpochKeyCert` signature, DER SPKI (exact RSA-2048, `e = 65537`), `kid`, expiry, or pinned key check failed |
| `403` | `CREDIT_INVALID` | Credit token malformed, RSA-PSS-SHA384 signature invalid, or relay has no license pubkey configured |
| `403` | `CREDIT_EXPIRED` | Credit epoch (`start_of_month(kid) + 90d`) has expired |
| `403` | `CREDIT_USED` | Credit nullifier has already been spent |
| `404` | `DROP_NOT_FOUND` | Drop does not exist (including after row deletion; no tombstones) |
| `404` | `CHUNK_NOT_FOUND` | Chunk index `>= chunk_count` |
| `409` | `DROP_NOT_READY` | `POST /claim` attempted while drop is not in `ready` state (e.g. `uploading`) |
| `409` | `DROP_FINALIZED` | `PUT` chunk attempted after drop is `ready` or `claimed` |
| `409` | `CHUNK_OUT_OF_ORDER` | `PUT` chunk `index != current chunk_count` (error object includes `"expected_index": <u32>`) |
| `410` | `DROP_GONE` | Drop already `claimed` (concurrent claim loser or subsequent claim while row exists) |
| `413` | `CHUNK_TOO_LARGE` | Chunk body is `0` bytes, `> 65592` bytes, or exceeds per-drop chunk count cap |
| `413` | `DROP_TOO_LARGE` | Cumulative stored ciphertext bytes would exceed `NULLDROP_MAX_DROP_BYTES` |
| `429` | `RATE_LIMITED` | Rate limit exceeded; response includes `Retry-After` header (ceil seconds) |
| `500` | `INTERNAL_ERROR` | Unexpected server/storage error |
| `507` | `STORAGE_FULL` | Relay-wide stored bytes would exceed `NULLDROP_MAX_TOTAL_BYTES` |

---

## 2. State machine and storage

### 2.1 States
`uploading -> ready -> claimed -> deleted`

- **`uploading`**: Created by `POST /v1/drops` with initial
  `expires_at = now + NULLDROP_UPLOAD_IDLE_SECS` (default `14400`, 4 hours).
  Accepts contiguous `PUT` chunks starting at index `0`. Each non-final `PUT`
  refreshes `expires_at = min(now + NULLDROP_UPLOAD_IDLE_SECS, created_at + NULLDROP_MAX_CLAIM_SECS)`.
- **`ready`**: Entered when a `PUT` chunk carries `?final=true` (requires
  `chunk_count >= 1` including that chunk), resetting
  `expires_at = now + drop.unclaimed_ttl_secs` (default `172800`, 48 hours for
  unlicensed drops; up to `min(requested_ttl, license.max_ttl_secs, NULLDROP_LICENSED_MAX_TTL_SECS)`
  for licensed drops).
  Further `PUT` requests return `409 DROP_FINALIZED`.
- **`claimed`**: Entered atomically from `ready` via `POST /v1/drops/:id/claim`:
  ```sql
  UPDATE drops
     SET state = 'claimed', claimed_at = ?, expires_at = ?
   WHERE db_key = ? AND state = 'ready'
  ```
  where `expires_at = claimed_at + min(NULLDROP_GRACE_SECS, 300)`.
  - The single winning caller receives `200 OK`.
  - Any concurrent loser or subsequent `POST /claim` while the row exists
    in `claimed` receives `410 DROP_GONE`.
  - While `state == 'claimed'` and `now < expires_at`, `GET` chunk
    requests are repeatable (supports download resume) and renew the sliding
    grace window: `expires_at = max(expires_at, min(now + grace_secs, claimed_at + NULLDROP_MAX_CLAIM_SECS))`.
    The updated deadline is returned in the `X-Drop-Expires-At` RFC 3339 header.
    Reading the last chunk does NOT delete the drop.
- **`deleted`**: No tombstone row is retained. Once deleted, subsequent
  requests for that `drop_id` return `404 DROP_NOT_FOUND`.

### 2.2 Deletion semantics
- `DELETE /v1/drops/:id` is allowed in `uploading`, `ready`, and `claimed`.
  It deletes the `drops` row, its `chunks` rows, and unlinks
  `<data_dir>/drops/<db_key_hex>` synchronously within the same request.
- Any request touching an expired drop (`claimed` with `now >= expires_at`,
  or `uploading`/`ready` older than `NULLDROP_UNCLAIMED_TTL_SECS`) deletes
  the rows and unlinks the file synchronously within that request before
  returning `404 DROP_NOT_FOUND`.
- A background sweeper also runs `sweep_expired(now)` every
  `NULLDROP_SWEEP_INTERVAL_SECS` (default `10`).

### 2.3 Storage layout
- SQLite database on `<data_dir>` with `PRAGMA temp_store = MEMORY;`,
  `PRAGMA synchronous = NORMAL;`, and WAL mode enabled.
- Chunk bytes are stored in one opaque file per drop:
  `<data_dir>/drops/<db_key_hex>`.
- The `chunks` table records `(db_key, idx, offset, len)` metadata.
- Client convention: chunk `0` bytes = `40-byte preamble || frame_0`,
  chunks `1..` = `frame_i`. The relay treats all chunk bytes as opaque and
  never parses or inspects them.
- Allowed chunk size per `PUT`: `1..=65592` bytes (`40 + 65536 + 16`).
  `0` bytes or `> 65592` bytes returns `413 CHUNK_TOO_LARGE`.
- Per-drop chunk count cap: `max_drop_bytes / 65536 + 4` chunks; exceeding it
  returns `413 CHUNK_TOO_LARGE`.
- Relay-wide disk cap: when `NULLDROP_MAX_TOTAL_BYTES > 0`, any `PUT` that
  would push total stored bytes across all drops over the cap returns
  `507 STORAGE_FULL`.
- Batch capability: `POST /v1/drops` and `POST /v1/drops/:id/claim`
  advertise `max_batch_chunks` (configured via `NULLDROP_MAX_BATCH_CHUNKS`,
  default `64`, range `1..=256`). When `max_batch_chunks == 1` (or omitted
  by an older v1.6.0 relay), clients MUST use the single-chunk endpoints
  rather than batch endpoints.

---

## 3. Endpoints

| Method | Path | Rate-limit bucket | Purpose |
|---|---|---|---|
| `GET` | `/v1/status` | `Control` | Public zero-PII relay status (version, uptime, active monthly epoch SPKI fingerprints) |
| `GET` | `/v1/capabilities` | None | Advertise relay license/credit support and tier limits |
| `GET` | `/v1/credits/epochs` | None | Public list of pinned monthly RSA-2048 epoch keys (RFC 9576 §5.1) |
| `POST` | `/v1/pow/challenge` | Challenge | Issue single-use PoW challenge |
| `POST` | `/v1/drops` | Control | Verify/burn PoW (and optional license or blind credits) and create drop (`uploading`) |
| `POST` | `/v1/drops/:id/credits` | Credits | Attach additional blind credits to an `uploading` credit-funded drop (idempotent) |
| `PUT` | `/v1/drops/:id/chunks/:index` | None | Append contiguous chunk (`?final=true` -> `ready`) |
| `PUT` | `/v1/drops/:id/chunks` | None | Append contiguous chunk batch (`?start=N&count=M[&final=true]`) |
| `POST` | `/v1/drops/:id/claim` | Control | Atomically transition `ready -> claimed` |
| `GET` | `/v1/drops/:id/chunks/:index` | None | Download chunk while `claimed` and unexpired |
| `GET` | `/v1/drops/:id/chunks` | None | Download chunk batch (`?start=N&count=M`) while `claimed` and unexpired |
| `DELETE` | `/v1/drops/:id` | Control | Immediately delete drop and file |

### 3.1 `POST /v1/pow/challenge`
Issues a short-lived, single-use proof-of-work challenge stored in SQLite
`pow_challenges`.

- Response `200 OK`:
  ```json
  {
    "data": {
      "nonce": "<64-char lowercase hex (32 random bytes)>",
      "difficulty": 16,
      "expires_at": "2026-12-16T12:02:00Z",
      "max_drop_bytes": 104857600
    },
    "error": null,
    "meta": {}
  }
  ```
- Challenge TTL: `120` seconds (configurable).
- Hash rule: `SHA-256(raw_nonce_bytes(32) || uint64_be(counter))` must have
  at least `difficulty` leading zero bits (MSB-first).
- Adaptive difficulty (see `docs/ABUSE.md`): computed from the sliding 60s
  window of created drops:
  `difficulty = min(NULLDROP_POW_MAX_DIFFICULTY, NULLDROP_POW_DIFFICULTY + floor(window_count / NULLDROP_POW_ADAPTIVE_THRESHOLD))`.

### 3.1.4 `GET /v1/status`

Public, unauthenticated, zero-PII relay transparency endpoint (rate-limited under the `Control` bucket). Returns relay version, uptime, whether blind credits are enabled, and the list of active (unexpired) pinned monthly RSA-2048 epoch keys with their canonical 294-byte SPKI DER `SHA-256` hex fingerprints (`RFC 9576 §5.1`).

Response `200 OK`:

```json
{
  "data": {
    "version": "2.9.0",
    "uptime_secs": 3600,
    "credits_enabled": true,
    "active_epochs": [
      {
        "kid": "2027-01",
        "spki_sha256": "<64 lowercase hex chars>",
        "expires_at": "2027-04-01T00:00:00Z"
      }
    ]
  },
  "error": null,
  "meta": {}
}
```

Never exposes operational or private admin fields (active drop counts, total stored bytes, IPs, DB paths, or admin configuration).

### 3.1.5 `GET /v1/capabilities`
Returns public, read-only relay capabilities and limits. No authentication and
no rate limiting.

- Response `200 OK`:
  ```json
  {
    "data": {
      "require_license": false,
      "free_max_ttl_secs": 172800,
      "licensed_max_ttl_secs": 7776000,
      "max_drop_bytes": 104857600,
      "max_total_bytes": 10737418240,
      "max_batch_chunks": 64,
      "admin_enabled": true,
      "admin_auth_required": false,
      "payment_enabled": false,
      "credits_enabled": false,
      "credit_unit_bytes": 268435456,
      "max_credits_per_drop": 800,
      "credit_ttl_long_multiplier": 2
    },
    "error": null,
    "meta": {}
  }
  ```
  `admin_enabled` is computed per-request (`true` when `NULLDROP_ADMIN_TOKEN` is
  set, or when the request arrives from loopback with `NULLDROP_TRUST_PROXY=false`
  and no proxy headers; `false` behind a proxy without a token).
  `admin_auth_required` is `true` when `NULLDROP_ADMIN_TOKEN` is set.
  `payment_enabled` is `true` only when BOTH `NULLDROP_LICENSE_PUBKEY` and
  `NULLDROP_PAYMENT_URL` are configured; when `true`, `payment_url` is also
  included (omitted when `payment_enabled` is `false`).
  `credits_enabled` is `true` when `NULLDROP_LICENSE_PUBKEY` is configured.
  `credit_unit_bytes` is `268435456` (256 MiB = 0.25 GiB).
  `credit_ttl_long_multiplier` is `2` (`<= 30d` retention costs 1 credit / 256 MiB;
  `31–90d` costs 2 credits / 256 MiB). Default vending packs: Plus (`20` credits,
  5 GiB, €1), Pro (`100` credits, 25 GiB, €3), Vault (`400` credits, 100 GiB, €10),
  Enterprise (`1200` credits, 300 GiB, €30).

### 3.2 `POST /v1/drops`
Creates a new drop in state `uploading`.

- Request body:
  ```json
  {
    "pow": {
      "nonce": "<64-char hex>",
      "counter": 12345
    },
    "ttl_secs": 2592000,
    "license": "ndl1.<payload_b64>.<sig_b64>",
    "credits": ["ndc1.<YYYY-MM>.<prepared_msg_b64>.<sig_b64>"],
    "epoch_cert": "ndec1.<payload_b64>.<sig_b64>"
  }
  ```
  `ttl_secs`, `license`, `credits`, and `epoch_cert` are optional.
  `license` and `credits` are mutually exclusive; supplying both returns
  `400 BAD_REQUEST`.
  - When `credits` is present (`1..=64` tokens):
    - `ttl_multiplier = 2` if effective `ttl_secs > 2592000` (30 days), else `1`.
    - Requires `credits.len() >= ttl_multiplier` (else `400 BAD_REQUEST`).
    - All `EpochKeyCert` Ed25519 signatures and `ndc1.` RSA-PSS-SHA384
      signatures are verified **before** any DB write.
    - Atomically burns PoW + credit nullifiers (`used_credits`, no `drop_db_key`),
      records ephemeral `drop_credit_acks(db_key, nullifier)`, and sets
      `auth_mode = 'credits'`, `credits_attached = credits.len()`,
      `ttl_multiplier`, and
      `max_drop_bytes = exact_purb_wire_v2((credits_attached / ttl_multiplier) * 256 MiB, 4096)`.
  - When `license` is present, the relay verifies the Ed25519 signature before
    base64url-decoding or parsing the payload JSON (see §7). Effective per-drop
    `max_drop_bytes = payload.max_drop_bytes`, and effective
    `unclaimed_ttl_secs = min(ttl_secs.unwrap_or(payload.max_ttl_secs), min(payload.max_ttl_secs, NULLDROP_LICENSED_MAX_TTL_SECS))`.
  - When `license` is absent and `NULLDROP_REQUIRE_LICENSE=true`, returns
    `401 LICENSE_REQUIRED`.
  - When `license` is absent and `NULLDROP_REQUIRE_LICENSE=false`, the drop uses
    the free tier: `max_drop_bytes = NULLDROP_MAX_DROP_BYTES` and
    `unclaimed_ttl_secs = min(ttl_secs.unwrap_or(NULLDROP_UNCLAIMED_TTL_SECS), NULLDROP_UNCLAIMED_TTL_SECS)`.
  - Both `max_drop_bytes` and `unclaimed_ttl_secs` are persisted on the drop row
    at creation time and govern subsequent chunk `PUT`s and finalization.
- Verification uses the challenge's stored `difficulty` (not the current
  adaptive difficulty). The challenge (and license, if present) is burned
  atomically in the same SQLite transaction that inserts the drop.
- Errors: `400 POW_INVALID`, `400 POW_EXPIRED`, `401 LICENSE_REQUIRED`,
  `403 LICENSE_INVALID`, `403 LICENSE_EXPIRED`, `403 LICENSE_NOT_YET_VALID`,
  `403 LICENSE_USED`, `429 RATE_LIMITED`.
- Response `200 OK`:
  ```json
  {
    "data": {
      "drop_id": "<22-char base64url>",
      "upload_url": "/v1/drops/<drop_id>",
      "expires_at": "2026-12-18T12:00:00Z",
      "max_batch_chunks": 64,
      "licensed": true,
      "tier": "pro"
    },
    "error": null,
    "meta": {}
  }
  ```
  `tier` is omitted when `licensed` is `false`.

### 3.3 `PUT /v1/drops/:id/chunks/:index`
Appends an opaque chunk to a drop in state `uploading`.

- Query parameter: optional `?final=true` transitions `uploading -> ready`
  after storing the chunk (requires `chunk_count >= 1`).
- Request body: raw `application/octet-stream`, `1..=65592` bytes.
- Contiguity: `:index` MUST equal the drop's current `chunk_count` (0-based);
  otherwise `409 CHUNK_OUT_OF_ORDER` with `"expected_index": <chunk_count>` in
  the error object.
- Size limits:
  - Body `0` bytes, `> 65592` bytes, or chunk count cap exceeded -> `413 CHUNK_TOO_LARGE`.
  - Cumulative stored bytes `> NULLDROP_MAX_DROP_BYTES` -> `413 DROP_TOO_LARGE`.
  - Relay-wide stored bytes `> NULLDROP_MAX_TOTAL_BYTES` (when `> 0`) -> `507 STORAGE_FULL`.
- State checks:
  - Missing or expired drop -> `404 DROP_NOT_FOUND`.
  - Drop in `ready` or `claimed` -> `409 DROP_FINALIZED` (includes `X-Drop-Expires-At` header).
- Response `200 OK`:
  ```json
  {
    "data": {
      "index": 0,
      "bytes": 65592,
      "finalized": false
    },
    "error": null,
    "meta": {}
  }
  ```

### 3.4 `POST /v1/drops/:id/claim`
Atomically transitions `ready -> claimed`.

- State checks:
  - Missing or expired drop -> `404 DROP_NOT_FOUND`.
  - Drop in `uploading` -> `409 DROP_NOT_READY`.
  - Drop already in `claimed` (or concurrent race loser) -> `410 DROP_GONE`.
- Response `200 OK`:
  ```json
  {
    "data": {
      "download_url": "/v1/drops/<drop_id>/chunks",
      "expires_at": "2026-12-16T12:05:00Z",
      "chunk_count": 2,
      "total_ciphertext_bytes": 66048,
      "max_batch_chunks": 64
    },
    "error": null,
    "meta": {}
  }
  ```

### 3.5 `GET /v1/drops/:id/chunks/:index`
Downloads one opaque chunk while the drop is `claimed` and unexpired.

- State checks:
  - Missing or expired drop -> `404 DROP_NOT_FOUND`.
  - Drop not in `claimed` -> `409 DROP_NOT_READY`.
  - `:index >= chunk_count` -> `404 CHUNK_NOT_FOUND`.
- Response `200 OK`: `Content-Type: application/octet-stream` with raw
  chunk bytes and `X-Drop-Expires-At: <RFC3339>` reflecting the renewed
  sliding grace deadline (capped at `claimed_at + NULLDROP_MAX_CLAIM_SECS`).
  Repeatable until `expires_at`.

### 3.6 `DELETE /v1/drops/:id`
Deletes a drop in `uploading`, `ready`, or `claimed` immediately.

- Missing or expired drop -> `404 DROP_NOT_FOUND`.
- Deletes DB rows and unlinks `<data_dir>/drops/<db_key_hex>` in-request.
- Response `200 OK`:
  ```json
  {
    "data": {
      "deleted": true
    },
    "error": null,
    "meta": {}
  }
  ```

### 3.7 Batch endpoints (v1.6.5+)

Senders and receivers MAY use batch endpoints when the relay advertises
`max_batch_chunks > 1` in `POST /v1/drops` (sender) or
`POST /v1/drops/:id/claim` (receiver).

- `PUT /v1/drops/:id/chunks?start=N&count=M[&final=true]`
  - Request body: `application/octet-stream`, `[u32_be(len)][bytes] × M`.
    Each `len_i` MUST be in `1..=65592`. Body length MUST equal
    `sum(4 + len_i)`.
  - Query params: `start` (`u32`, required), `count` (`u32`, required,
    `1..=max_batch_chunks`), `final` (`bool`, optional, default `false`).
  - Contiguity: `start` MUST equal `current_chunk_count` (same rule as
    single-chunk `PUT`). On mismatch: `409 CHUNK_OUT_OF_ORDER` with
    `expected_index`.
  - Response `200 OK`:
    ```json
    {
      "data": {
        "start": 0,
        "count": 4,
        "bytes": 262248,
        "finalized": false
      },
      "error": null,
      "meta": {}
    }
    ```
  - If `final=true`: response includes `X-Drop-Expires-At` header.
  - `409 DROP_FINALIZED` response includes `X-Drop-Expires-At` header
    (helps clients recover from a lost ack on the final batch).

- `GET /v1/drops/:id/chunks?start=N&count=M`
  - Query params: `start` (`u32`, required), `count` (`u32`, required,
    `1..=max_batch_chunks`).
  - Response `200 OK`: `Content-Type: application/octet-stream`, body =
    `[u32_be(len)][bytes] × actual_count` where
    `actual_count = min(count, chunk_count - start)`.
  - Response includes `X-Drop-Expires-At` header (renewed sliding grace).

- Error responses (batch endpoints):
  - `start` or `count` missing/invalid -> `400 BAD_REQUEST`
  - `count == 0` or `count > max_batch_chunks` -> `400 BAD_REQUEST`
  - Body length mismatch -> `400 BAD_REQUEST`
  - Any `len_i` out of `1..=65592` -> `413 CHUNK_TOO_LARGE`
  - `start != current_chunk_count` -> `409 CHUNK_OUT_OF_ORDER`
  - Batch bytes + current total `> max_drop_bytes` -> `413 DROP_TOO_LARGE`
  - Batch bytes + relay-wide total `> max_total_bytes` -> `507 STORAGE_FULL`
  - `start >= chunk_count` on `GET` -> `404 CHUNK_NOT_FOUND`

- Rate limiting: batch endpoints follow the single-chunk rule — not rate
  limited. PoW is on `POST /v1/drops` only (unchanged).

---

## 4. Configuration and CLI

### 4.1 Environment variables
| Variable | Default | Notes |
|---|---|---|
| `NULLDROP_BIND` | `127.0.0.1:8080` | Bind address |
| `NULLDROP_DATA_DIR` | `./data` | SQLite DB and `drops/` directory |
| `NULLDROP_GRACE_SECS` | `300` | Startup error if `> 300`; sliding grace extension per `GET` chunk |
| `NULLDROP_MAX_CLAIM_SECS` | `86400` | Hard cap on sliding claim lifetime from `claimed_at` (1..=604800, 7d max) |
| `NULLDROP_UPLOAD_IDLE_SECS` | `14400` | Idle TTL (4h) for `uploading` drops between chunk `PUT`s |
| `NULLDROP_UNCLAIMED_TTL_SECS` | `172800` | TTL for `ready` drops after finalization (48h) |
| `NULLDROP_MAX_DROP_BYTES` | `104857600` | Max cumulative stored ciphertext bytes per drop (100 MiB) |
| `NULLDROP_MAX_TOTAL_BYTES` | `10737418240` | Max total stored ciphertext bytes across all drops (10 GiB; `0` = unlimited) |
| `NULLDROP_MAX_BATCH_CHUNKS` | `64` | Max chunks per batch `PUT`/`GET` request (`1..=256`; `1` = single-chunk only) |
| `NULLDROP_POW_DIFFICULTY` | `16` | Base PoW leading zero bits |
| `NULLDROP_POW_ADAPTIVE_THRESHOLD` | `30` | Created drops per 60s window per +1 bit |
| `NULLDROP_POW_MAX_DIFFICULTY` | `24` | Upper cap on adaptive difficulty |
| `NULLDROP_SWEEP_INTERVAL_SECS` | `10` | Background expiry sweep interval |
| `NULLDROP_TRUST_PROXY` | `false` | Opt-in only behind a proxy that overwrites `X-Forwarded-For` |
| `NULLDROP_WEB_DIR` | *(unset)* | Optional directory for static web client serving (disabled when unset; see §6) |
| `NULLDROP_CORS_ORIGIN` | *(empty)* | Optional comma-separated exact CORS origin allowlist (same-origin only when empty; see §6) |
| `NULLDROP_DISABLE_IP_RATE_LIMIT` | `false` | When `true`, bypass the Control and Challenge per-IP token buckets. PoW remains mandatory (challenge required, adaptive difficulty applies) and startup validation is unchanged (does not relax PoW difficulty or any other validation). Intended for `.onion` deployments where every request arrives from the local Tor sidecar (`127.0.0.1`) and per-IP limiting is meaningless. |
| `NULLDROP_LICENSE_PUBKEY` | *(unset)* | Optional Ed25519 public key for verifying paid-tier licenses: unpadded base64url of 32 raw bytes (43 chars) OR `@/path/to/file` (base64url text or PEM SPKI block) |
| `NULLDROP_REQUIRE_LICENSE` | `false` | When `true`, `POST /v1/drops` without a valid license returns `401 LICENSE_REQUIRED`. Startup fails if `true` without `NULLDROP_LICENSE_PUBKEY`. |
| `NULLDROP_LICENSED_MAX_TTL_SECS` | `7776000` | Hard upper cap on unclaimed TTL for licensed drops (90 days; range `1..=31536000`, 365 days max) |
| `NULLDROP_PAYMENT_URL` | *(unset)* | Optional payment / license vending endpoint advertised in `/v1/capabilities` when `NULLDROP_LICENSE_PUBKEY` is also set (e.g. `/buy` for same-origin `nulldrop vending serve` behind a reverse proxy, or an `https://` URL). Rejects `//`, `..`, `?`, `#`, `\`, `javascript:`, `data:`, and non-loopback `http://`. |

### 4.2 Relay CLI subcommands
- `relay serve` (default when no subcommand is given)
- `relay admin stats` — prints aggregate counts (never raw drop IDs or content)
- `relay admin gc` — runs an immediate `sweep_expired(now)` pass

---

## 5. curl transcript

Reproducible end-to-end sequence against `http://127.0.0.1:8080`:

```sh
# 1. Request a PoW challenge
CHALLENGE=$(curl -sS -X POST http://127.0.0.1:8080/v1/pow/challenge)
echo "$CHALLENGE"

# 2. Solve PoW (SHA-256(nonce_bytes || uint64_be(counter)), MSB-first leading zero bits)
POW_BODY=$(python3 -c '
import hashlib, json, struct, sys
d = json.loads(sys.argv[1])["data"]
nonce = bytes.fromhex(d["nonce"])
diff = d["difficulty"]
c = 0
while True:
    h = int.from_bytes(hashlib.sha256(nonce + struct.pack(">Q", c)).digest(), "big")
    if h >> (256 - diff) == 0:
        print(json.dumps({"pow": {"nonce": d["nonce"], "counter": c}}))
        break
    c += 1
' "$CHALLENGE")

# 3. Create drop (state = uploading)
CREATE=$(curl -sS -X POST http://127.0.0.1:8080/v1/drops \
  -H 'Content-Type: application/json' -d "$POW_BODY")
echo "$CREATE"
DROP_ID=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["data"]["drop_id"])' "$CREATE")

# 4. Upload chunk 0 and finalize (state = ready)
printf 'opaque-ciphertext-chunk-0' | curl -sS -X PUT \
  "http://127.0.0.1:8080/v1/drops/${DROP_ID}/chunks/0?final=true" \
  -H 'Content-Type: application/octet-stream' --data-binary @-

# 5. Claim drop (state = claimed)
curl -sS -X POST "http://127.0.0.1:8080/v1/drops/${DROP_ID}/claim"

# 6. Second claim while claimed -> 410 DROP_GONE
curl -sS -i -X POST "http://127.0.0.1:8080/v1/drops/${DROP_ID}/claim"

# 7. Download chunk 0 (raw application/octet-stream)
curl -sS "http://127.0.0.1:8080/v1/drops/${DROP_ID}/chunks/0"

# 8. Delete drop immediately
curl -sS -X DELETE "http://127.0.0.1:8080/v1/drops/${DROP_ID}"

# 9. Subsequent access -> 404 DROP_NOT_FOUND
curl -sS -i -X POST "http://127.0.0.1:8080/v1/drops/${DROP_ID}/claim"
```

### Verified output (Phase 02 relay)

```text
# 1. POST /v1/pow/challenge
{"data":{"nonce":"254574ef8ad38d61bd10eb195800d3130c6377bcf1e48faa733bf864534ded27","difficulty":16,"expires_at":"2026-12-21T12:52:53Z"},"error":null,"meta":{}}

# 3. POST /v1/drops
{"data":{"drop_id":"UM-7wchov9wK-qOXoZ2W_A","upload_url":"/v1/drops/UM-7wchov9wK-qOXoZ2W_A"},"error":null,"meta":{}}

# 4. PUT /v1/drops/<id>/chunks/0?final=true
{"data":{"index":0,"bytes":25,"finalized":true},"error":null,"meta":{}}

# 5. POST /v1/drops/<id>/claim
{"data":{"download_url":"/v1/drops/UM-7wchov9wK-qOXoZ2W_A/chunks","expires_at":"2026-12-21T12:55:53Z","chunk_count":1,"total_ciphertext_bytes":25},"error":null,"meta":{}}

# 6. Second POST /v1/drops/<id>/claim -> 410 DROP_GONE
HTTP/1.1 410 Gone
content-type: application/json
content-length: 94
date: Mon, 21 Dec 2026 12:50:53 GMT

{"data":null,"error":{"code":"DROP_GONE","message":"drop has already been claimed"},"meta":{}}

# 7. GET /v1/drops/<id>/chunks/0
opaque-ciphertext-chunk-0

# 8. DELETE /v1/drops/<id>
{"data":{"deleted":true},"error":null,"meta":{}}

# 9. Subsequent POST /v1/drops/<id>/claim -> 404 DROP_NOT_FOUND
HTTP/1.1 404 Not Found
content-type: application/json
content-length: 84
date: Mon, 21 Dec 2026 12:50:53 GMT

{"data":null,"error":{"code":"DROP_NOT_FOUND","message":"drop not found"},"meta":{}}
```

---

## 6. Web client serving and CORS (optional)

The existing API behavior (endpoints, states, error codes, rate limits,
and PoW) is unchanged by these additions.

### 6.1 Static web client serving (`NULLDROP_WEB_DIR`)
- `NULLDROP_WEB_DIR` defaults to unset (disabled).
- When set:
  - `GET` and `HEAD` for `/` and `/d/:id` return `index.html` (SPA
    fallback).
  - `GET` and `HEAD` for `/assets/*` serve static files from the
    configured web directory.
  - No directory listing.
  - Path traversal is rejected (including percent-encoded `..` and
    double-encoded sequences).
  - Implemented via `tower-http` `ServeDir` (`fs` feature only; see
    `docs/FORMAT.md §9.2`).
  - Only `GET` and `HEAD` are permitted on web routes; other methods
    return HTTP `405` with the standard JSON error envelope using the
    existing documented `BAD_REQUEST` error code.

### 6.2 CORS (`NULLDROP_CORS_ORIGIN`)
- `NULLDROP_CORS_ORIGIN` defaults to empty (same-origin only).
- Accepts a comma-separated list of exact origin strings.
- When a request's `Origin` header matches an entry in the allowlist,
  the relay emits:
  - `Access-Control-Allow-Origin: <exact origin>`
  - `Vary: Origin`
  - `Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS`
  - `Access-Control-Allow-Headers: Content-Type`
  - `Access-Control-Expose-Headers: Retry-After, X-Drop-Expires-At`
- No credentials (`Access-Control-Allow-Credentials` is never emitted),
  and never `*`.
- CORS headers are added to all matched responses, including errors.
- If `Origin` is absent or not in the allowlist, no CORS headers are
  emitted.
- `OPTIONS` preflight requests are answered without rate limiting and
  without PoW.
- Note: CORS does not protect non-browser clients; it only permits a
  configured browser origin to call the API.

### 6.3 Security and caching headers
- Web responses MUST include:
  - `Referrer-Policy: no-referrer`
  - `X-Content-Type-Options: nosniff`
  - `X-Robots-Tag: noindex, nofollow`
  - `Cross-Origin-Opener-Policy: same-origin`
  - `Content-Security-Policy: default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; worker-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'`
  - `font-src 'self'` was added in v1.3.0 for the self-hosted Inter and JetBrains Mono fonts (`web/src/assets/fonts/`).
- `Cache-Control: no-store` MUST be set on `index.html` and all API
  responses; content-hashed static assets under `/assets/*` may be
  cached.

### 6.4 Onion-service deployments
See `docs/ABUSE.md §2` for why IP-based rate limiting collapses behind an
`.onion` service and why `NULLDROP_DISABLE_IP_RATE_LIMIT` exists.

---

## 7. Licenses (v1.7.0+)

Hosted relays MAY accept Ed25519-signed single-use licenses for paid tiers
(larger per-drop size limits and longer unclaimed retention). Self-hosted relays
remain license-free by default (`NULLDROP_REQUIRE_LICENSE=false`).

### 7.1 Blob format
```text
ndl1.<payload_b64>.<sig_b64>
```

- `payload_b64`: unpadded base64url (`URL_SAFE_NO_PAD`, `=` rejected) of compact
  UTF-8 JSON:
  ```json
  {
    "v": 1,
    "id": "<22-char unpadded base64url of 16 random bytes>",
    "tier": "pro",
    "max_ttl_secs": 7776000,
    "max_drop_bytes": 26843545600,
    "max_uses": 1,
    "not_before": "2026-12-25T00:00:00Z",
    "expires_at": "2027-01-24T00:00:00Z"
  }
  ```
- `sig_b64`: unpadded base64url (`URL_SAFE_NO_PAD`, `=` rejected) of the
  64-byte raw Ed25519 (RFC 8032) signature over:
  ```text
  b"nulldrop/v1/license\0" || b"ndl1." || payload_b64.as_bytes()
  ```

### 7.2 Verification and single-use enforcement
- **Signature-first verification**: The relay MUST split on `.`, validate the
  `ndl1` prefix and 64-byte signature, and verify the Ed25519 signature over
  `b"nulldrop/v1/license\0" || b"ndl1." || payload_b64.as_bytes()` **before**
  base64url-decoding or parsing the payload JSON. Invalid signature ->
  `403 LICENSE_INVALID` before any DB access.
- After signature verification, the relay decodes `payload_b64`, validates all
  fields (`v == 1`, `max_uses == 1`, 16-byte `id`, `max_ttl_secs >= 1`,
  `max_drop_bytes >= 1`, `not_before < expires_at`), and checks the clock
  (`now >= expires_at` -> `403 LICENSE_EXPIRED`; `now < not_before` ->
  `403 LICENSE_NOT_YET_VALID`).
- **Single-use tracking**: The relay stores redeemed licenses in
  `used_licenses(license_id_hash, used_at, expires_at, drop_db_key)` where
  `license_id_hash = hex(SHA-256("nulldrop/v1/license-id" || id_bytes))`.
  Raw license IDs are never stored in SQLite or written to logs.
- Redemption is atomic with drop creation (`INSERT OR IGNORE` inside the same
  `BEGIN IMMEDIATE` transaction as PoW burn and `INSERT INTO drops`). A
  duplicate `license_id_hash` rolls back and returns `403 LICENSE_USED`.
- `used_licenses` rows survive drop deletion (no `ON DELETE CASCADE`) and are
  pruned by `sweep_expired` only after `expires_at + 3600`.

---

## 8. Admin API (operator, v1.8.0+)

All `/admin/*` routes enforce:
- **Authentication:** `Authorization: Bearer <token>` matching
  `NULLDROP_ADMIN_TOKEN` (constant-time via `subtle::ConstantTimeEq`), **OR**
  localhost auto-allow ONLY when (`NULLDROP_ADMIN_TOKEN` is unset AND
  `NULLDROP_TRUST_PROXY=false` AND TCP peer IP is loopback AND none of
  `X-Forwarded-For`, `Forwarded`, or `X-Real-IP` headers are present). If
  `ConnectInfo` is absent, requests fail closed (`403`).
- **CSRF / Origin check:** If an `Origin` header is present, its `host[:port]`
  (ignoring scheme) MUST match the `Host` header; mismatch returns
  `403 ADMIN_ORIGIN_MISMATCH`.
- **Headers:** No CORS `Access-Control-Allow-*` headers are ever emitted on
  `/admin/*`. `Cache-Control: no-store` is set on all `/admin/*` responses.
- **Body limit:** 4 KiB (`MAX_JSON_BODY_BYTES`).
- **Logging:** Never log admin tokens, private keys, or issued license blobs.

### 8.1 `GET /admin/status`
Returns relay status, license configuration, drop counts, storage usage, and
build version:
```json
{
  "data": {
    "uptime_secs": 120,
    "port": 8080,
    "license_config": {
      "configured": true,
      "require_license": false,
      "licensed_max_ttl_secs": 7776000,
      "pubkey": "<43-char base64url or null>"
    },
    "drops": { "total": 1, "ready": 1, "claimed": 0, "uploading": 0 },
    "storage": { "used_bytes": 65592, "max_bytes": 10737418240 },
    "build": { "version": "1.8.0" }
  },
  "error": null,
  "meta": {}
}
```

### 8.2 `POST /admin/keygen`
Generates a new Ed25519 license signing keypair.
- If `{data_dir}/privkey.pem` exists, renames it to
  `{data_dir}/privkey.pem.bak-<unix_ts>` first.
- Writes new PKCS#8 PEM to `{data_dir}/privkey.pem` (`0600` on Unix).
- Persists `license_pubkey` to `{data_dir}/relay.json` (`0600` on Unix, atomic)
  and hot-reloads the in-memory `LicenseRuntimeConfig`.
- Response `200 OK`: `{"data":{"pubkey":"<43-char base64url>"},"error":null,"meta":{}}`.
- Log: `event="admin_keygen"`, `ts`, `status` (no key material).

### 8.3 `POST /admin/issue`
Issues a single-use Ed25519-signed license using `{data_dir}/privkey.pem`.
- Request body (all fields required):
  `{"tier":"pro","max_ttl_secs":7776000,"max_drop_bytes":26843545600,"valid_days":30,"max_uses":1}`
- Validation: missing `privkey.pem` -> `400 ADMIN_NO_PRIVKEY`; `max_uses != 1`
  -> `400 BAD_REQUEST`; `valid_days` outside `1..=3650` -> `400 BAD_REQUEST`;
  `max_ttl_secs > licensed_max_ttl_secs` -> `400 BAD_REQUEST`
  (`"max_ttl exceeds relay's licensed max"`).
- Response `200 OK`: `{"data":{"blob":"ndl1.<...>.<...>","payload":{...}},"error":null,"meta":{}}`.
- Log: `event="admin_issue_license"`, `ts`, `tier`, `ttl_secs`, `max_bytes`,
  `valid_days`, `status` (never blob or license ID).

### 8.4 `POST /admin/config`
Updates `{data_dir}/relay.json` and hot-reloads `LicenseRuntimeConfig`.
- Request body: `{"require_license": bool?, "licensed_max_ttl_secs": u64?}`
- Validation: `require_license=true` requires a configured `license_pubkey`
  (else `400 ADMIN_INVALID_CONFIG`); `licensed_max_ttl_secs` must be in
  `1..=31536000` (else `400 ADMIN_INVALID_CONFIG`).
- Response `200 OK`:
  `{"data":{"require_license":bool,"licensed_max_ttl_secs":u64},"error":null,"meta":{}}`.
- Log: `event="admin_config_update"`, `ts`, `fields_changed`, `status`.

### 8.5 `GET /admin/drops`
Lists stored drop metadata ordered by `expires_at DESC` (default `limit=100`,
max `1000` via `?limit=N`).
- Response `200 OK`:
  ```json
  {
    "data": {
      "drops": [
        {
          "db_key": "<64-char hex>",
          "state": "uploading|ready|claimed",
          "chunk_count": 2,
          "total_bytes": 66048,
          "expires_at": "2026-12-28T00:00:00Z",
          "claimed_at": null
        }
      ]
    },
    "error": null,
    "meta": {}
  }
  ```

### 8.6 `DELETE /admin/drops/:db_key`
Deletes a drop and its blob immediately by full 64-char hex `db_key`.
- Response `200 OK`: `{"data":{"deleted":true},"error":null,"meta":{}}`.
- Missing drop -> `404 DROP_NOT_FOUND`.
- Log: `event="admin_drop_delete"`, `ts`, `log_id` (first 16 hex of `db_key`),
  `status`.

### 8.7 `DELETE /admin/epochs/:kid`
Emergency operator reset of a pinned monthly RSA-2048 epoch key (`YYYY-MM`).
The relay NEVER silently overwrites a pinned epoch key.
- Response `200 OK`: `{"data":{"deleted":true},"error":null,"meta":{}}`.
- Missing `kid` -> `404 DROP_NOT_FOUND`.

---

## 9. Blind-Signed Quota Credits (`ndc1.`, v2.7.0+)

### 9.1 Token & Certificate Formats
- **Credit token (`ndc1.`):**
  ```text
  ndc1.<YYYY-MM>.<b64url(64B prepared_msg)>.<b64url(256B sig)>
  ```
  Unpadded base64url (`URL_SAFE_NO_PAD`). `prepared_msg` is 64 bytes
  (`msg_randomizer(32) || msg(32)`) signed with RFC 9474
  `RSABSSA-SHA384-PSS-Randomized` (RSA-2048, `e = 65537`, `sLen = 48`, strictly
  `PSS` not `PSSZero`).
- **Epoch key certificate (`EpochKeyCert`):**
  ```text
  ndec1.<payload_b64>.<sig_b64>
  ```
  `payload_b64` is unpadded base64url of compact JSON:
  ```json
  {
    "v": 1,
    "kid": "2027-01",
    "expires_at": "2027-04-01T00:00:00Z",
    "rsa_spki_b64": "<unpadded base64url of canonical 294-byte RSA-2048 SPKI DER>"
  }
  ```
  `sig_b64` is the 64-byte Ed25519 signature (`privkey.pem`) over:
  `b"nulldrop/v1/epoch-cert\0" || b"ndec1." || payload_b64.as_bytes()`.
  `expires_at` MUST equal `start_of_month_utc(kid) + 90 days` (7,776,000 s).
  The relay verifies the Ed25519 signature BEFORE decoding/parsing JSON,
  strictly parses the 294-byte SPKI DER to 270-byte PKCS#1 DER enforcing exact
  2048-bit odd modulus and `e == 65537`, and pins `(kid, pkcs1_der, spki_sha256,
  expires_at)` in SQLite `epoch_keys`.
- **Nullifier:**
  `hex(SHA-256("nulldrop/v1/credit-nullifier\0" || kid || "\0" || prepared_msg))`
  stored in `used_credits(nullifier PRIMARY KEY, used_at, expires_at)` with NO
  `drop_db_key` column.

### 9.2 Relay Credit Endpoints
- **`GET /v1/credits/epochs`**: Returns pinned epoch keys for public key-tagging
  auditability (`epochs: [{ kid, spki_sha256, expires_at }]`).
- **`POST /v1/drops/:id/credits`**: Dedicated rate-limit bucket `Credits`
  (120/min, 600/h), 48 KiB body cap, 10s read timeout (`1..=64` tokens).
  Request: `{ "credits": ["ndc1...."], "epoch_cert": "ndec1...." }`.
  Verifies all RSA-PSS signatures before any DB write; requires
  `state == 'uploading'` and `auth_mode == 'credits'`.
  If `(db_key, nullifier)` is already present in ephemeral `drop_credit_acks`,
  the credit is treated as an idempotent lost-ACK retry (`200 OK`, no double
  counting). Otherwise burns new nullifiers, inserts `drop_credit_acks`, and
  updates `credits_attached` & `max_drop_bytes` (capped at
  `NULLDROP_LICENSED_MAX_DROP_BYTES`).
  Response `200 OK`: `{ "credits_attached": N, "max_drop_bytes": B }`.
  `drop_credit_acks` rows for `db_key` are purged immediately on `?final=true`
  (`uploading -> ready`) and on `DELETE`.

### 9.3 Vending Blind-Minting Endpoints (`crates/vending`)
- **`GET /buy/epochs`**: Returns active signed `EpochKeyCert` entries
  (`Cache-Control: no-store`):
  `{ "epochs": [{ "kid", "expires_at", "rsa_spki_b64", "spki_sha256", "cert" }] }`.
- **`POST /buy/orders/:invoice_id/mint`**:
  Requires `Authorization: Bearer <claim_secret>` (verified before body read),
  640 KiB body cap (up to `1,600` blinded messages), 10s read
  timeout, rate-limited.
  Request: `{ "kid": "YYYY-MM", "blinded_messages": ["<b64url 256B>", ...] }`.
  Requires `status == 'paid'` and `blinded_messages.len() == order.units`.
  Explicitly rejects all-zero, value `1`, `>= n`, and in-batch duplicate
  `blinded_messages` before signing. Enforces atomic `blinded_req_hash`
  idempotency: identical retry returns cached `200 OK` blind signatures;
  mutated payload returns `409 ALREADY_MINTED`.
  Response `200 OK`: `{ "kid", "epoch_cert", "blind_signatures": ["<b64url 256B>", ...] }`.
