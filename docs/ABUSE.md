# NullDrop — Abuse Controls

NullDrop has no accounts and no sender authentication. Abuse controls
therefore rely on cost-imposition, not identity. This document describes
the controls on the relay and, honestly, where they are weak.

## 1. Unguessable drop IDs
- `drop_id` is 128 bits from the OS CSPRNG, encoded URL-safe (base64url, no padding).
- Lookups use constant-time comparison so response timing does not leak
  partial matches.
- Enumeration is infeasible: 2^128 IDs.

## 2. Per-source token bucket
- Two buckets per source: **10 requests / minute** and **100 requests / hour**.
  A request must have a token available in both.
- "Source" = peer address as seen by the relay. Stored in memory only,
  keyed by a hash, never written to disk or logs.
- Applies at minimum to `POST /v1/drops`. _(Proposed, pending human
  decision: also apply to `POST /v1/drops/:id/claim`.)_
  Chunk endpoints are bounded by the drop's own state (a chunk can only be
  written to an existing, `created` drop, contiguously) so they cannot be used
  to bypass the creation gate.

### Tor caveat
Behind Tor (or any shared NAT / VPN / CGNAT), the peer address is a Tor exit
node or a shared address. This means:
- Many honest users share one bucket → **false positives** (legitimate users
  throttled).
- An attacker can rotate circuits to obtain new exits → **false negatives**
  (limits trivially bypassed).
- For an onion-service deployment, every request appears to come from
  localhost; IP-based limiting is **meaningless**.

The token bucket is therefore a weak, best-effort control. It is
documented as such and must not be relied upon. The primary lever is PoW.

## 3. Proof-of-work gate (primary control)
`POST /v1/drops` requires a proof-of-work solution.

1. Client requests a challenge. The relay returns a short-lived server nonce
   (random, single-use, expires in a short window) and the current difficulty.
2. Client searches for a counter such that
   `SHA-256(server_nonce || counter)` has at least `difficulty` leading zero bits.
3. Client submits the solution with `POST /v1/drops`. The relay verifies it,
   checks that the server nonce is unexpired and unused, then burns the nonce.

- Default difficulty: **16 leading zero bits** (~65 536 hashes on average;
  well under a second on a laptop, measurable cost at scale).
- Binding to a server nonce prevents precomputation and replay.
- PoW works identically over Tor because it costs compute, not identity.

> The exact challenge endpoint and encoding are defined in Phase 02 and
> recorded in `docs/API.md`.

### Adaptive difficulty
If the global drop-creation rate exceeds a configured threshold, difficulty
for **newly issued** challenges increases (e.g. +1 bit per step, up to a cap)
and decays back toward the baseline when load subsides. Already-issued
challenges keep their difficulty.

## 4. Storage limits
_(Proposed, pending human decision — not yet in API.md.)_
- A drop has a maximum total size and a TTL even if never claimed; expired
  drops are deleted.
- Claimed drops are deleted at the end of the grace period (≤ 5 min), with
  ciphertext removed from disk in the same operation.

## 5. What these controls do not do
- They do not identify abusers. There is no identity to identify.
- They do not inspect content. The relay cannot read content (by design).
- They do not defend against a well-resourced attacker willing to pay the
  PoW cost; they only make abuse proportionally expensive.
