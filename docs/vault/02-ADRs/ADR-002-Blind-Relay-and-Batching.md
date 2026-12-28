---
title: ADR-002 — Blind Relay Architecture, State Machine & Batching
status: accepted
tags:
  - adr
  - relay
  - batching
  - abuse
---

# ADR-002: Blind Relay Architecture, State Machine & Batching

## Context
The relay must be trivial to self-host (single binary + single SQLite file), strictly blind to plaintext/keys/filenames, resistant to double-claim races and Tor-era abuse, and fast enough for GB-scale transfers over high-RTT links.

## Decisions

### 1. Rust + `axum` + Bundled SQLite (`v1.0.0`)
- **Choice:** `axum` 0.7 + `rusqlite` 0.44 (`bundled`, `WAL`, `PRAGMA synchronous = NORMAL`). Metadata in SQLite; ciphertext blobs stored at `{data_dir}/drops/<db_key_hex>` where `db_key = SHA-256("nulldrop/v1/drop-id" || drop_id_bytes)`. Relay has zero crypto dependencies and zero wire-format parsing.
- **Why:** Single-file storage, zero external DB daemon, immediate synchronous disk unlink on deletion, and never storing raw `drop_id` in DB or logs.
- **Rejected:** Postgres, Redis, Node.js relay, storing raw `drop_id`, parsing `NDRP` preambles on the relay.

### 2. Atomic Claim State Machine & Sliding Grace Renewal (`v1.0.0`–`v1.6.0`)
- **Choice:** `uploading -> ready -> claimed -> deleted`. `POST /v1/drops/:id/claim` runs inside `BEGIN IMMEDIATE` via `spawn_blocking` so concurrent claims cannot race. Grace window is `min(grace_secs, 300)` with sliding `expires_at` renewal on chunk `GET` capped at `claimed_at + max_claim_secs` (default 86,400s, hard cap 604,800s). Deletion unlinks blob bytes immediately within the request.
- **Why:** Prevents double downloads while allowing GB-scale downloads over slow/Tor links to finish without timing out mid-stream.
- **Rejected:** Fixed non-renewable 5-minute grace (breaks GB-scale downloads); lazy GC-only deletion; unauthenticated per-drop TTL.

### 3. Adaptive Proof-of-Work as Primary Abuse Lever (`v1.0.0`)
- **Choice:** `POST /v1/drops` requires PoW (`base = 16` leading zero bits, adaptive bump `window_count.checked_div(threshold)` up to `max = 24`) bound to a short-lived server nonce. Per-IP token bucket (`10/min`, `100/h`, bounded `MAX_BUCKETS` with idle eviction) is secondary and can be disabled via `NULLDROP_DISABLE_IP_RATE_LIMIT` for `.onion`-only relays.
- **Why:** Behind Tor, IP-based rate limits collapse or punish shared exits; PoW scales smoothly without requiring accounts or CAPTCHAs.
- **Rejected:** CAPTCHAs, accounts, IP-only rate limiting.

### 4. Batched Chunk Transfer (`v1.6.0`, Phase 08)
- **Choice:** Additive batch endpoints using 4-byte big-endian length framing `[u32_be(len)][bytes] x count`, default `max_batch_chunks = 64` (hard cap 256; Tor CLI default `8`). Clients gracefully fall back to single-chunk endpoints when `max_batch_chunks <= 1` or unsupported.
- **Why:** Cuts HTTP round-trips ~64x (1 GB over 50ms RTT drops from ~4h to ~4m) while keeping `ureq` synchronous and preserving full backward compatibility with older relays.
- **Rejected:** Raw concatenated chunk bodies (ambiguous framing); HTTP/2 multiplexing (would require `tokio` in CLI client paths); concurrent out-of-order `PUT` batches.

## Links
- Normative spec: `docs/API.md`, `docs/ABUSE.md`, `docs/HARDENING.md`
- [[01-Architecture/System-Overview|System Overview]]
- [[04-Gotchas/Engineering-Gotchas|Engineering Gotchas]]
