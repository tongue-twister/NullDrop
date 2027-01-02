---
title: NullDrop Second Brain — Index
tags:
  - nulldrop
  - moc
  - index
---

# NullDrop — Map of Content

> **Read order for agents:** Start here (`00-Index.md`) and [[05-Now]], then pull only the 1–3 notes relevant to your task. Normative specs live in `docs/THREAT_MODEL.md`, `docs/FORMAT.md`, and `docs/API.md` (never duplicate them here).

## Current State
- [[05-Now]] — Rolling `< 40`-line status: shipped baseline (`v2.9.0`), open tech debt, and next 3 priorities.

## 01 — Architecture
- [[01-Architecture/System-Overview|System Overview]] — Crate DAG (`crypto`, `relay`, `cli`, `license`, `loadtest`), vanilla TS + WASM web client, blind-relay boundaries, and wire format v1/v2 summary.

## 02 — Architecture Decision Records (ADRs)
- [[02-ADRs/ADR-001-Wire-Format-v1-and-v2|ADR-001: Wire Format v1 & v2]] — AES-256-GCM STREAM, 40-byte preamble, PURB padding, v2 encrypted metadata.
- [[02-ADRs/ADR-002-Blind-Relay-and-Batching|ADR-002: Blind Relay & Batching]] — `axum` + SQLite, state machine, sliding grace, 64-chunk batching, adaptive PoW.
- [[02-ADRs/ADR-003-Single-Binary-and-Web-UI|ADR-003: Single Binary & Web UI]] — Embedded single-binary distribution, vanilla TS + WASM, paper manifest UI, text mode & Diceware.
- [[02-ADRs/ADR-004-Tor-Licenses-Admin-Passwords|ADR-004: Tor, Licenses, Admin & Passwords]] — Fail-closed `socks5h://`, Ed25519 single-use licenses, `/admin/*` auth, `#p1.` Argon2id unwrap-before-claim.
- [[02-ADRs/ADR-005-Multi-File-Bundles|ADR-005: Multi-File Bundles]] — Raw concatenated v2 stream + encrypted `kind: "bundle"` metadata manifest, flat sanitized filenames, 1 link / 1 license.
- [[02-ADRs/ADR-006-WebCrypto-AES-GCM-Acceleration|ADR-006: WebCrypto AES-GCM Acceleration]] — Hybrid WASM framing + native `crypto.subtle` AES-256-GCM with automatic WASM fallback and KAT parity.
- [[02-ADRs/ADR-007-Pipelined-CLI-Batching|ADR-007: Pipelined CLI Batching]] — Bounded 1-deep `std::thread::scope` + `sync_channel(1)` upload/download pipeline with zero new crates.
- [[02-ADRs/ADR-008-Isolated-Payment-Vending|ADR-008: Isolated Payment Vending]] — Separate `crates/vending` daemon (`nulldrop vending serve`), zero new crates, BTCPay Greenfield + loopback demo, strict key/DB isolation.
- [[02-ADRs/ADR-009-RFC9474-Blind-Quota-Credits|ADR-009: RFC 9474 Blind Quota Credits]] — Blind-signed fungible 1 GiB `ndc1.` credits (`RSABSSA-SHA384-PSS-Randomized`), monthly epoch keys, ephemeral `drop_credit_acks`, monotonic packs, explicit-click minting.
- [[02-ADRs/ADR-010-Sub-GiB-Credits-and-Simplified-Send-UX|ADR-010: 256 MiB Credits & Simplified Send UX]] — `256 MiB` (`0.25 GiB`) credit granularity, GiB display, compact single-CTA Send UI, `.ndcredits` drag-and-drop, and opt-in `nulldrop_passbook_v1` auto-load.

## 03 — Active Specs
- [[03-Specs/README|Specs Index & Template]] — Spec authoring rules, lifecycle statuses, and active feature specs.
- [[03-Specs/v2-9-0-quick-wins-bundle|v2.9.0 Quick Wins Bundle Spec]] — Completed Phase 27 spec (Sender Burn/Revoke, Mobile Share, CLI folder send & `--copy`, public `/v1/status` epoch transparency).
- [[03-Specs/v2-8-0-subgib-credits-and-send-ux|v2.8.0 256 MiB Credits & Send UX Spec]] — Completed Phase 26 spec (`256 MiB` credits, GiB display, compact Send UI, `.ndcredits` drag-and-drop, opt-in `nulldrop_passbook_v1` auto-load).
- [[03-Specs/v2-7-0-blind-quota-credits|v2.7.0 RFC 9474 Blind Quota Credits Spec]] — Completed Phase 25 spec (Step 0 `v2.6.3` PURB hotfix + Phase 25A blind-credit protocol + Phase 25B pure-TS Web & CLI UX).
- [[03-Specs/v2-6-0-payments-vending|v2.6.0 Payments & License Vending Spec]] — Completed Phase 24 spec (`crates/vending`, relay `/v1/capabilities` advertisement, Paper Manifest payment modal + auto-fill across 7 languages, Docker `--profile payments`).
- [[03-Specs/v2-5-0-brand-i18n-polish|v2.5.0 Brand Identity, 7-Language i18n & Polish Spec]] — Completed Phase 23 spec (3A Faceted Sealed Drop SVG + Windows `.exe` icon, 7 languages EN/ZH/HI/ES/FR/DE/HU, 5-word Diceware, fixed receipt/QR layout, README overhaul).
- [[03-Specs/v2-4-0-web-ux-polish|v2.4.0 Web UI & UX Polish Spec]] — Completed Phase 22 spec (Paper Manifest UX polish, in-memory theme toggle, full-window D&D/paste, live ETA/WebCrypto badge, Copy CLI, local Receive-tab link opener).
- [[03-Specs/v2-3-1-security-hardening|v2.3.1 Security Hardening & Repo Polish Spec]] — Completed Phase 21 spec (Wave 21A code hardening + fuzzing; Wave 21B CI/supply-chain, Docker, and repo polish).
- [[03-Specs/v2-3-cli-pipelining|v2.3 Pipelined CLI Batching Spec]] — Completed Phase 20 spec (bounded 1-deep `std::thread` pipeline + `Dockerfile` Rust sync).
- [[03-Specs/v2-2-webcrypto-aes-gcm|v2.2 WebCrypto AES-GCM Spec]] — Completed Phase 19 spec (hybrid WASM framing + WebCrypto AES-GCM).
- [[03-Specs/v2-1-multi-file-bundles|v2.1 Multi-File Bundles Spec]] — Completed Phase 18 spec (1 link, 1 drop, 1 license + `cargo-binstall` metadata).

## 04 — Gotchas
- [[04-Gotchas/Engineering-Gotchas|Engineering Gotchas]] — Windows PowerShell, CI/Docker, Browser/WASM, SQLite/axum, Crypto, and Packaging traps.

## Private / Local-Only (Gitignored)
- [[private/hosted-nulldrop-com|Hosted nulldrop.com Notes (Private)]] — Local-only ops, pricing, and BTCPay planning notes (excluded from Git via `.gitignore`).

## Normative Repository Docs (Outside Vault)
- `AGENTS.md` — 12 non-negotiable security rules, build/test commands, testing standards, protected boundaries.
- `docs/THREAT_MODEL.md` — Adversaries A1–A4 (protected boundary).
- `docs/FORMAT.md` — Normative wire format v1/v2, `#p1.` password wrapping, §9 dependency allowlist (protected boundary).
- `docs/API.md` — Normative relay HTTP API & batch endpoints.
- `docs/HARDENING.md` — Pre-launch fuzzing, resilience, loadtest benchmarks, and threat-model verification.
- `harness/review-security.md` — Fresh-session security review checklist.
