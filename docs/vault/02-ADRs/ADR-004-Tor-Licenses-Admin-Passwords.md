---
title: ADR-004 — Tor Transport, Single-Use Licenses, Admin Panel & Password Links
status: accepted
tags:
  - adr
  - tor
  - licenses
  - admin
  - password
---

# ADR-004: Tor Transport, Single-Use Licenses, Admin Panel & Password Links

## Decisions

### 1. Fail-Closed Tor Transport (`v1.4.0`, Phase 05)
- **Choice:** CLI uses `ureq` `socks-proxy` with `socks5h://` ONLY (rejects `socks5://` local DNS). Auto-detects local Tor (`9050`/`9150`) for non-loopback hosts; `.onion` hostnames rejected unless Tor mode is active; zero silent fallback to clearnet. Timeouts: 45s connect / 120s read / 120s write. Tor Browser Standard mode supported (Safer/Safest disables WASM — documented).
- **Why:** Prevents accidental clearnet IP or DNS leaks for journalists/activists.
- **Rejected:** Embedding `arti` / `tor-client` (heavy binary/dep footprint); honoring ambient `HTTP_PROXY`; allowing `socks5://`.

### 2. Single-Use Ed25519 Licenses (`v1.7.0`–`v1.8.0`, Phase 09)
- **Choice:** Hosted relays may optionally accept `ndl1.<b64url(json)>.<b64url(sig)>` Ed25519-signed tokens (`max_uses == 1`) verified via `crates/license` (`ring` 0.17) **before** decoding or parsing JSON (`403 LICENSE_INVALID` before any DB access). Burned atomically in the same DB transaction as drop creation, storing only `id_hash = SHA-256("nulldrop/v1/license-id" || id_bytes)`. Self-hosted relays remain license-free.
- **Why:** Funds hosted bandwidth/storage without accounts, emails, subscriptions, or cross-drop linkability.
- **Rejected:** "Pro tier" accounts (Phase 06 closed); Stripe/PayPal (KYC/PII); multi-use linkable license keys.

### 3. Embedded Admin Panel & Auth (`v1.8.0`, Phase 10)
- **Choice:** English-only `#admin-view` inside the same SPA. `/admin/*` requires either `NULLDROP_ADMIN_TOKEN` (>= 32 chars enforced at startup in `crates/relay/src/config.rs`, 64 hex chars recommended) OR localhost auto-allow (token unset AND `trust_proxy=false` AND loopback peer AND no proxy headers). `Origin` must match `Host`; zero CORS allow headers on `/admin/*`. Config persisted to `{data_dir}/relay.json` (`0600`, atomic write) with hot-reload via `Arc<RwLock<LicenseRuntimeConfig>>`.
- **Why:** Safe operator management without exposing private keys to browsers or adding a separate admin server.
- **Rejected:** Storing `NULLDROP_ADMIN_TOKEN` in `relay.json`; returning `privkey.pem` to browser; trusting `X-Forwarded-For` for admin auth.

### 4. Password-Protected Links `#p1.` (`v1.9.0`, Phase 11)
- **Choice:** `#p1.<b64url(16B salt)>.<b64url(48B wrapped DEK)>`. KDF: Argon2id (`m = 64 MiB, t = 3, p = 4`), 44B output -> 32B key + 12B nonce, AES-256-GCM with AAD `b"nulldrop/v1/pw-wrap\0" || salt`. Ephemeral Web Worker terminated after use. Receiver MUST unwrap BEFORE `POST /claim` so wrong passwords never burn drops. Generic non-oracle error: `"invalid password or corrupted link"`. Unknown `p<N>.` versions rejected with `"unsupported link version"`.
- **Why:** Protects shared links against shoulder-surfing or leaked chat logs without adding a burn-by-guessing DoS vector.
- **Rejected:** HKDF for passwords; embedding passwords in QR codes; claiming before unwrap; distinct wrong-password vs tampered-tag errors.

## Links
- Normative specs: `AGENTS.md` (Rules 8–12), `docs/FORMAT.md §8`, `docs/HOSTED.md`
- [[01-Architecture/System-Overview|System Overview]]
- [[04-Gotchas/Engineering-Gotchas|Engineering Gotchas]]
