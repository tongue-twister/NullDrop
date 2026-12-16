# NullDrop — Relay API v1 (normative)

All responses are JSON: `{ "data": ..., "error": ..., "meta": ... }`.

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/drops` | Create a drop. Body includes PoW solution. Returns `{drop_id, upload_url}`. |
| `PUT` | `/v1/drops/:id/chunks/:index` | Append a chunk. Index must be contiguous. Rejects out-of-order. |
| `POST` | `/v1/drops/:id/claim` | Transition `created → claimed`. Returns `{download_url, expires_at}`. |
| `GET` | `/v1/drops/:id/chunks/:index` | Read a chunk while claimed. |
| `DELETE` | `/v1/drops/:id` | Sender-side cancel. |

## 1. State machine
`created → claimed → grace (≤ 5 min) → deleted`. Deletion removes ciphertext bytes from disk within the same request, not on a later GC pass.

## 2. Abuse controls
- `drop_id` = 128-bit OS CSPRNG, URL-safe. Constant-time comparison on lookup.
- Rate limit: per-source token bucket, 10/min, 100/h. Documented as weak behind Tor.
- Proof-of-work gate on `POST /v1/drops`: difficulty 16 leading zero bits, challenge bound to a short-lived server nonce. **This is the primary abuse lever** when IP-based limits are meaningless behind Tor.
- Adaptive difficulty under load: if drop-creation rate exceeds threshold, difficulty rises for new challenges.

See `docs/ABUSE.md` for details.

## 3. Logging rules
Log only: event type, hash of drop ID (not the ID), byte count, timestamp. Never log chunk bytes, keys, or raw drop IDs.

## 4. curl transcript
_To be added in Phase 02 (Done-means item: "curl transcript in docs/API.md reproduces every endpoint")._
