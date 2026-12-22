# NullDrop — Master Bootstrap File

> **Purpose:** Upload this single file to any coding agent (Claude Code, Codex, Cursor, Aider, etc.) as the complete starting context for the NullDrop project. It contains the product definition, the target segment, the market position, the threat model, the architecture, the wire format, the phase plan, the agent rules, and the reusable prompts. Everything below is normative unless marked "background."
>
> **How to use:** Drop this file into an empty repo as `BOOTSTRAP.md`, then say: *"Read BOOTSTRAP.md, then create the file tree in Part 12 and begin with `harness/phase-00-foundation.md`. Stop after each phase for human review."* The agent should extract the per-file sections into their real paths before writing any code.

---

## Part 1 — One-sentence product definition

**NullDrop is a one-time, end-to-end encrypted file drop where the relay never sees the plaintext, the keys, or the identities of the parties, and the file is unrecoverable from the relay after one successful claim.**

---

## Part 2 — Target segment and market position

### 2.1 Primary segment
Journalists, newsroom security editors, NGOs (human rights, anti-corruption, environmental), activists, and whistleblower-support organizations. These users have a **non-optional** need for source anonymity and metadata minimization. They currently choose between SecureDrop (too heavy: dedicated hardware, IT staff, ongoing maintenance), GlobaLeaks (still requires hosting and security upkeep), and OnionShare (no public addressing, not built for high-volume intake).

### 2.2 Secondary segment
Security-conscious developers and self-hosting sysadmins. They do not usually pay, but they distribute the product (GitHub stars, dotfiles, blog posts) and validate the CLI/API.

### 2.3 Tertiary segment
Organizations that cannot use mainstream cloud file transfer for compliance or sovereignty reasons. This is the revenue leg: self-hosted relay + support.

### 2.4 Positioning statement
> **"Wormhole-level ease + OnionShare-level anonymity + post-quantum crypto + blind relay."**

No current product offers all four at once for large files. Wormhole is the closest in UX but is not Tor-based and has no PQ crypto. OnionShare is Tor-based but not a drop model. PrivateBin and Yopass cover text secrets, not large files.

### 2.5 Validation hypotheses (to be tested before phase 05)
- **H1:** The target segment will pay for anonymity and metadata minimization even when Tor is slower.
- **H2:** A blind relay (server cannot link sender and receiver) is a differentiator worth switching tools for.
- **H3:** One-time, burn-after-read file transfer satisfies an unmet need that current tools do not cover for files.
- **H4:** A CLI-first experience drives developer adoption that feeds organizational sales.

---

## Part 3 — Threat model

### 3.1 Adversaries
- **A1 — Passive network observer.** Sees ciphertext and traffic shape. Mitigation: E2EE, padding, optional Tor.
- **A2 — Malicious or compromised relay.** Sees stored ciphertext, drop IDs, sizes, timestamps, claim counts, and peer addresses. Mitigation: key lives in URL fragment only, blind storage, deletion after claim.
- **A3 — Global passive observer.** Can correlate traffic at both endpoints. Mitigation: Tor raises the cost. **This is acknowledged, not solved.** Say so in every UI and doc.

### 3.2 What the relay may see
Drop ID (random), approximate file size (after padding), upload and download timestamps, claim count, peer address or Tor exit node.

### 3.3 What the relay must never see
File content, file name, encryption key, sender identity, receiver identity, plaintext length beyond the padding bucket.

### 3.4 Out of scope for MVP
Tor transport, post-quantum crypto, mobile apps, group transfers, payments. All of these are phase 05+.

---

## Part 4 — Wire format (`docs/FORMAT.md`)

### 4.1 Stream layout
40-byte plaintext preamble followed by chunk frames.

    offset  size  field
    0       4     magic        = "NDRP"
    4       1     version      = 0x01
    5       3     chunk_size   = 0x010000 (65536, big-endian)
    8       20    salt         (random per stream)
    28      4     reserved     = 0x00000000
    32      7     nonce_prefix (random per stream)
    39      1     reserved2    = 0x00
    40      ...   chunk frames (ciphertext || tag(16))

### 4.2 Header validation
open_stream reads exactly 40 bytes and rejects, each with a distinct
error code: magic mismatch, version mismatch, chunk_size mismatch,
reserved non-zero, reserved2 non-zero, nonce_prefix all zero.
reserved and reserved2 are v2+ extension hooks; unknown values are
rejected, not ignored.

### 4.3 Key derivation
- DEK: 32 random bytes, generated on the sender, lives only in the
  URL fragment. Never transmitted.
- StreamKey = HKDF-SHA256(DEK, salt = header.salt,
                           info = "nulldrop/v1/segment", len = 32).
- Fresh random salt per stream is mandatory.

### 4.4 AEAD
AES-256-GCM, 96-bit nonce, 128-bit tag, 64 KiB plaintext chunks.
The 40-byte preamble is AAD to every chunk. This is the STREAM
construction.

### 4.5 Nonce
nonce(12) = nonce_prefix(7) || uint32_be(index)(4) || final_flag(1).

nonce_prefix is at stream bytes 32..39. index starts at 0. final_flag
is 1 only on the last chunk. open_stream rejects: index not equal to
previous+1, any chunk after final_flag=1, stream end without
final_flag=1, AEAD tag mismatch. Each rejection has its own error code.

### 4.6 Padding (sender-side rule)
Padding is encrypted and lives inside the last chunk's plaintext.
Last chunk plaintext = tail_bytes || 0x00*pad_len || uint16_be(len(tail_bytes)).
pad_len is chosen so total ciphertext length lands on the next PURB
bucket. The final 2 bytes are always the tail length marker; the
receiver reads them, strips, and returns the original length.
Empty file: one chunk containing exactly uint16_be(0), padded per §4.7.

### 4.7 PURB length buckets (sender-side rule)
buckets = { m * 2^e | e in 0..48, m in 1..=255 }, deduplicated.
target = smallest bucket >= 40 + body_len + 16*chunk_count + 2.
The receiver does not need the bucket rule; it reads the tail marker.
Bucket rule is therefore refinable in a future version without
breaking wire compatibility.

### 4.8 URL fragment
https://host/d/<drop_id>#<base64url(DEK)>. The fragment is never sent
in HTTP requests. Clients strip it before building any request; a unit
test asserts this for every client.

### 4.9 Dependency allowlist (normative)
aes-gcm 0.10, hkdf 0.12, sha2 0.10, getrandom 0.2, thiserror 1,
zeroize 1, subtle 2. Dev: hex 0.4. Any addition requires human
approval, a Cargo.lock review, and cargo audit --deny warnings.

---

## Part 5 — Relay API (`docs/API.md`)

All responses are JSON: `{ "data": ..., "error": ..., "meta": ... }`.

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/drops` | Create a drop. Body includes PoW solution. Returns `{drop_id, upload_url}`. |
| `PUT` | `/v1/drops/:id/chunks/:index` | Append a chunk. Index must be contiguous. Rejects out-of-order. |
| `POST` | `/v1/drops/:id/claim` | Transition `created → claimed`. Returns `{download_url, expires_at}`. |
| `GET` | `/v1/drops/:id/chunks/:index` | Read a chunk while claimed. |
| `DELETE` | `/v1/drops/:id` | Sender-side cancel. |

### 5.1 State machine
`created → claimed → grace (≤ 5 min) → deleted`. Deletion removes ciphertext bytes from disk within the same request, not on a later GC pass.

### 5.2 Abuse controls
- `drop_id` = 128-bit OS CSPRNG, URL-safe. Constant-time comparison on lookup.
- Rate limit: per-source token bucket, 10/min, 100/h. Documented as weak behind Tor.
- Proof-of-work gate on `POST /v1/drops`: difficulty 16 leading zero bits, challenge bound to a short-lived server nonce. **This is the primary abuse lever** when IP-based limits are meaningless behind Tor.
- Adaptive difficulty under load: if drop-creation rate exceeds threshold, difficulty rises for new challenges.

### 5.3 Logging rules
Log only: event type, hash of drop ID (not the ID), byte count, timestamp. Never log chunk bytes, keys, or raw drop IDs.

---

## Part 6 — Architecture

```
crates/crypto/   chunked AEAD, HKDF, nonce, padding. No I/O.
crates/relay/    axum + SQLite. Blind storage, claim state machine, TTL, PoW, rate limits.
crates/cli/      nulldrop send, nulldrop receive. Single static binary.
web/             vanilla TS + WebCrypto + WASM crypto. No framework runtime.
docs/            THREAT_MODEL.md, FORMAT.md, API.md, ABUSE.md — normative.
```

### 6.1 Stack decisions (locked for MVP)
| Component | Choice | Why |
|---|---|---|
| Relay | Rust + axum + SQLite | Single binary, single file, easy self-host |
| Crypto | Rust, compiled native + WASM via wasm-bindgen | One implementation, two targets |
| Web | Vanilla TypeScript + WebCrypto + WASM | Minimal bundle, no supply-chain surface |
| CLI | Rust + clap | Static binary, scriptable |
| Deploy | Docker Compose | Self-host story from day one |

### 6.2 Explicitly rejected for MVP
Node relay, Redis, SvelteKit, Next.js, any analytics SDK, any CDN-loaded font or script, any third-party auth.

---

## Part 7 — Phase plan

| Phase | Name | Duration | Status | Done means |
|---|---|---|---|---|
| 00 | Foundation | 1 week | complete (tagged) | File tree exists, normative docs drafted, stack locked |
| 01 | Crypto core | 1–2 weeks | complete (tagged) | `crates/crypto` passes known-answer + negative tests |
| 02 | Relay MVP | 1–2 weeks | complete (tagged) | `curl` transcript reproduces every endpoint; grace deletion verified |
| 03 | Web client | 1–2 weeks | complete (tagged) | 10 MB round-trip in headless Chromium, byte-identical SHA-256 |
| 04 | CLI client | 1 week | complete (tagged) | `nulldrop send` / `receive` round-trip, resume works |
| 05 | Tor transport | 2–3 weeks | complete (tagged) | CLI Tor SOCKS5h + relay .onion (PQ crypto deferred per docs/THREAT_MODEL.md) |
| 06 | Payments and Pro | — | closed / out of scope (free-to-use v1.x) | No payments, accounts, Pro tier, license codes, or paywalled features. NullDrop remains free, self-hosted, Apache-2.0. |

> **Note on Phase 06:** Phase 06 is formally closed: NullDrop v1.x stays free to use. There will be no payments, accounts, Pro tier, or license codes. Optional donations, if ever added, are out-of-band and have no runtime effect on the relay, CLI, or web client.

**Rule:** a phase does not start until the previous phase's "Done means" checklist is fully green and a human has signed off.

---

## Part 8 — `AGENTS.md` (the agent constitution)

See `AGENTS.md` (extracted verbatim in Phase 00).

---

## Part 9 — `GOALS.md`

See `GOALS.md` (extracted verbatim in Phase 00).

---

## Part 10 — Prompt library (`PROMPTS.md`)

See `PROMPTS.md` and `harness/` (extracted verbatim in Phase 00).

---

## Part 11 — Working agreement between human and agent

1. **The human picks the next phase.** The agent does not start a new phase on its own initiative.
2. **The agent reads the "Read first" list before writing code.** No exceptions.
3. **The agent stops after each phase.** The human reviews the checklist, then either signs off or returns findings.
4. **Security review is a separate agent pass.** Never the same pass that wrote the code.
5. **The agent updates `GOALS.md` checkboxes** only after the corresponding test is green.
6. **If the agent hits an ambiguity in the normative docs, it stops and asks.** It does not guess on security-relevant behavior.
7. **No scope creep.** Anything not in the current phase prompt is out of scope, even if it is "obviously needed."
8. **The human commits.** The agent produces working trees, not commits.

---

## Part 12 — File tree to create

```
nulldrop/
├── BOOTSTRAP.md                  # this file
├── AGENTS.md                     # Part 8
├── CLAUDE.md                     # one line: @AGENTS.md
├── GOALS.md                      # Part 9
├── PROMPTS.md                    # Part 10
├── README.md                     # human-facing: what this is, how to run
├── docs/
│   ├── THREAT_MODEL.md           # Part 3
│   ├── FORMAT.md                 # Part 4
│   ├── API.md                    # Part 5
│   └── ABUSE.md                  # rate limits, PoW, Tor caveats
├── harness/
│   ├── phase-00-foundation.md
│   ├── phase-01-crypto-core.md   # Part 10.1
│   ├── phase-02-relay-mvp.md     # Part 10.2
│   ├── phase-03-web-client.md    # Part 10.3
│   ├── phase-04-cli-client.md    # Part 10.4
│   └── review-security.md        # Part 10.5
├── crates/
│   ├── crypto/
│   ├── relay/
│   └── cli/
├── web/
├── tests/
│   ├── vectors/
│   └── integration/
├── docker-compose.yml
└── Cargo.toml                    # workspace
```

---

## Part 13 — Phase 00 prompt

See `harness/phase-00-foundation.md`.

---

## Part 14 — Upgrade log (why this file looks the way it does)

11. **40-byte header, not 32.** The 7-byte nonce prefix is per-stream
    state, not per-chunk state. Placing it as a fixed preamble at
    offset 32..39 lets open_stream derive the stream key and validate
    the nonce space before reading any chunk. `reserved` and `reserved2`
    are rejected if non-zero, not ignored, to prevent silent downgrade.
12. **Padding lives inside the last chunk, not in extra padding chunks.**
    Keeping "N chunks of 64 KiB, last chunk possibly short" as an
    invariant is what makes CLI resume logic simple. It also makes the
    integrity story cleaner: no attacker can add or remove a padding
    chunk without breaking the final-flag nonce check. The tail length
    marker (uint16_be at the end of the last plaintext) is the strip
    signal, and it is inside the AEAD.
13. **PURB bucket rule is normative as `m * 2^e`, `1 <= m <= 255`.**
    "Mantissa <= exponent" in the earlier draft was shorthand and
    wrong. The bucket rule is sender-side and reviewer-side only;
    the receiver reads the tail marker. That means the bucket set can
    be refined later without breaking wire compatibility.
14. **Dependency allowlist is normative in docs/FORMAT.md §9.**
    Phase 00's "zero dependencies" applied to the stub crates only.
    Phase 01 is where the allowlist begins: seven crates, pinned,
    reviewed via Cargo.lock diff and cargo audit.

1. **PURB length buckets instead of constant-block padding.** Constant padding still leaves files uniquely identifiable by total length; PURB buckets reduce length leakage to `O(log log M)` bits with ~12 % worst-case overhead.
2. **Final-flag bit inside the nonce.** A pure counter nonce does not detect truncation; an attacker can drop the last chunk and the receiver decrypts a shorter file. The final flag makes truncation and extension detectable.
3. **Per-stream HKDF salt.** If one DEK seals multiple streams, only the nonce prefix separates them; a fresh random salt is belt-and-braces.
4. **PoW as the primary abuse lever.** Behind Tor, per-IP rate limits collapse or become meaningless. PoW with adaptive difficulty is the real control.
5. **No toolchain rules restated in `AGENTS.md`.** If `clippy -D warnings` enforces it, the prompt says the command and nothing more. Restating creates maintenance debt and dilutes signal.
6. **`CLAUDE.md` as a one-line import.** Claude Code reads `CLAUDE.md`, not `AGENTS.md`; the one-line import keeps a single source of truth.
7. **Honest threat-model boundary.** Traffic correlation by a global passive observer is acknowledged, not solved. Overclaiming anonymity is the fastest way to lose the journalist/NGO segment.
8. **Security review is a separate agent pass.** An agent reviewing its own code is weak evidence; a rule-based review prompt plus human sign-off is what makes the gate real.
9. **"Do not add them while you are here"** in the out-of-scope section. Scope creep is the most common agent failure mode on security projects.
10. **All prompts in English, all docs in English.** The product is Hungarian-first in marketing, but the code, prompts, and normative docs are English so any agent or contributor can work on them.

---

*End of bootstrap file.*
