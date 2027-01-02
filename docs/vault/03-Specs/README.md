---
title: Active Feature Specs — Index & Template
tags:
  - specs
  - workflow
---

# Specs Index & Template

Specs in `docs/vault/03-Specs/` are authored by the **NullDrop Advisor** (`.agents/skills/nulldrop-advisor/SKILL.md`) during Preflight before any application code is written.

## Active Specs
*(None currently active — start a new preflight with `nulldrop-advisor`.)*

## Completed Specs
- [[03-Specs/v2-9-0-quick-wins-bundle|v2.9.0 — Quick Wins Bundle (Revoke, Mobile Share, CLI Folder/--copy, Public Status)]] (`status: done`, Phase 27)
- [[03-Specs/v2-8-0-subgib-credits-and-send-ux|v2.8.0 — 256 MiB Quota Credits, Simplified Send UX & Opt-In Passbook Auto-Load]] (`status: done`, Phase 26)
- [[03-Specs/v2-7-0-blind-quota-credits|v2.7.0 — RFC 9474 Blind-Signed Quota Credits (ndc1.)]] (`status: done`, Phase 25)
- [[03-Specs/v2-6-0-payments-vending|v2.6.0 — Integrated Automated Payments & License Vending]] (`status: done`, Phase 24)
- [[03-Specs/v2-5-0-brand-i18n-polish|v2.5.0 — Brand Identity, 7-Language i18n, UI Polish & README Overhaul]] (`status: done`, Phase 23)
- [[03-Specs/v2-4-0-web-ux-polish|v2.4.0 — Web UI & UX Polish]] (`status: done`, Phase 22)
- [[03-Specs/v2-3-1-security-hardening|v2.3.1 — Security Hardening, CI/Supply-Chain & Repo Polish]] (`status: done`, Phase 21)
- [[03-Specs/v2-3-cli-pipelining|v2.3 — Pipelined CLI Batching & Dockerfile Toolchain Sync]] (`status: done`, Phase 20)
- [[03-Specs/v2-2-webcrypto-aes-gcm|v2.2 — WebCrypto AES-GCM Hardware Acceleration]] (`status: done`, Phase 19)
- [[03-Specs/v2-1-multi-file-bundles|v2.1 — Multi-File Bundles & cargo-binstall Metadata]] (`status: done`, Phase 18)
- *(Phases 00–17 live in `harness/phase-00-foundation.md` through `harness/phase-17-metadata.md`.)*

---

## Standard Spec Template

```markdown
---
title: <Feature Title>
slug: <slug>
status: draft | approved | in_progress | done | superseded
baseline: <git tag / commit>
---

# <Feature Title>

## Goal
## Non-Goals
## Locked Decisions
## Exact Files to Touch
## Protocol / API / Wire Contracts
## Security Invariants Check (Rules 1–12 & Protected Boundaries)
## Test & Harness Verification ("Done Means")
## Handoff Prompt (for Coding Tab)
```

## Links
- [[00-Index|Vault Index]]
- [[05-Now|Current State]]
