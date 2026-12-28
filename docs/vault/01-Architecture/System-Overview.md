---
title: NullDrop System Overview
tags:
  - nulldrop
  - architecture
baseline: v2.0.0 (5e42085)
---

# System Overview

NullDrop is an Apache-2.0, single-binary Rust + embedded web UI system for **one-time, end-to-end encrypted file drops over a blind relay**.

## Core Invariants (Summary — Authoritative Rules in `AGENTS.md`)
- **Zero-knowledge relay:** Plaintext, DEK, filename (encrypted inside AEAD in v2), and party identities never reach the relay. Relay code (`crates/relay/src/`) has zero crypto or preamble-parsing logic.
- **No identity:** No accounts, emails, or persistent user IDs. Hosted-tier single-use licenses are opaque Ed25519-signed bearer tokens hashed as `id_hash` on burn.
- **One-time claim & burn:** `POST /v1/drops/:id/claim` is atomic; claimed drops delete ciphertext bytes from disk immediately on expiry (`<= 5 min` grace, sliding renewal capped by `max_claim_secs`).
- **Fragment-only key channel:** `#<b64url(DEK)>` or `#p1.<salt>.<wrapped_dek>` never leaves the client. Zero browser storage (`localStorage`, `sessionStorage`, `IndexedDB`, cookies, service worker).

## Workspace Crates (`Cargo.toml`, Rust 2021, MSRV 1.75)

| Crate | Path | Responsibility | Key Dependencies |
|---|---|---|---|
| `nulldrop-crypto` | `crates/crypto/` | Chunked AES-256-GCM STREAM (v1 & v2), HKDF-SHA256, PURB padding, Argon2id `#p1.` wrap/unwrap, v2 encrypted metadata, incremental resume, WASM exports. **No I/O.** | `aes-gcm`, `argon2`, `hkdf`, `sha2`, `zeroize`, `subtle`, `wasm-bindgen` |
| `nulldrop-relay` | `crates/relay/` | Blind HTTP storage (`axum`), SQLite metadata (`rusqlite` bundled), atomic claim state machine, sliding grace, adaptive PoW, rate limits, 64-chunk batching, license verification, `/admin/*`, embedded web UI serving. | `axum`, `tokio`, `rusqlite`, `ring`, `tower-http` (`fs`), `nulldrop-license` |
| `nulldrop-cli` | `crates/cli/` | Single static binary (`nulldrop`): CLI (`send`, `receive`, `cancel`, `status`, `license`), double-click/`start` launcher, embedded relay + web UI (`include_dir`), Tor `socks5h://` client, resume state (`0600`). | `clap`, `ureq` (`tls`, `socks-proxy`), `qrcodegen`, `rpassword`, `include_dir` |
| `nulldrop-license` | `crates/license/` | **Protected boundary.** Ed25519 license signing, verification (before decode/parse), and parsing (`ndl1.<payload>.<sig>`). | `ring`, `serde`, `base64`, `zeroize` |
| `nulldrop-loadtest` | `crates/loadtest/` | Multi-client concurrent load generator against real `relay` + `nulldrop` binaries. | Workspace deps |

## Web Client (`web/`)
- Vanilla TypeScript + WebCrypto + WASM (`esbuild`, `typescript`, `@playwright/test`). Zero runtime npm dependencies, zero CDN, zero analytics.
- **Paper manifest** UI (`v1.13.0+`): self-hosted IBM Plex Sans + JetBrains Mono, light (`#F1F0EA`) / dark (`#0E0E0D`) with vermilion accent (`#BD2B24` / `#E25C53`), split URL `#` component, 6px relay status pixel, strict CSP (`frame-ancestors 'none'` via HTTP header).
- Modes: File send/receive, Text send/receive (`< 1 MiB` UTF-8 preview via `.value`/`textContent` only), EFF Large Wordlist (7,776 words) Diceware generator, English + Hungarian (`hu*`) i18n, English-only `#admin-view`.

## Wire Format Summary (Normative: `docs/FORMAT.md`)
- **v1 (`0x01`):** 40-byte preamble (`NDRP`, version, 64 KiB chunk size, 20B salt, 4B reserved, 7B nonce_prefix, 1B reserved2) as AAD; HKDF info `"nulldrop/v1/segment"`; last chunk padded to next PURB bucket with `uint16_be` tail length marker; optional `&n=` filename in URL fragment.
- **v2 (`0x02`, default in `v2.0.0`):** Same 40-byte preamble & STREAM framing; HKDF info `"nulldrop/v2/segment"`; plaintext begins with `uint64_be(original_len) || uint32_be(metadata_len) || metadata_json (<= 4096 B) || file_bytes || padding`; omits `&n=` from URL fragment (filename protected even on `#p1.` links). Receivers auto-detect v1/v2.

## Related Notes
- [[02-ADRs/ADR-001-Wire-Format-v1-and-v2|ADR-001: Wire Format v1 & v2]]
- [[02-ADRs/ADR-002-Blind-Relay-and-Batching|ADR-002: Blind Relay & Batching]]
- [[02-ADRs/ADR-003-Single-Binary-and-Web-UI|ADR-003: Single Binary & Web UI]]
- [[02-ADRs/ADR-004-Tor-Licenses-Admin-Passwords|ADR-004: Tor, Licenses, Admin & Passwords]]
- [[04-Gotchas/Engineering-Gotchas|Engineering Gotchas]]
