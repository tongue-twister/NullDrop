---
name: sync-vault
description: >-
  Updates NullDrop's Obsidian Second Brain (docs/vault/) after code changes,
  bug fixes, spec completions, or releases. Use at the end of a coding or
  release task to keep 05-Now.md, ADRs, gotchas, and 00-Index.md accurate.
---

# Sync NullDrop Vault

Keep `docs/vault/` concise, accurate to the live repository, and free of stale
context or leaked private data.

## Steps

1. **Inspect recent repo state:**
   - Run `git status --short` and `git log -n 5 --oneline` (PowerShell-safe).
   - Inspect `git diff --stat` if there are uncommitted changes.
2. **Read current vault spine:**
   - Read `docs/vault/00-Index.md` and `docs/vault/05-Now.md`.
3. **Rewrite `docs/vault/05-Now.md` (strictly `< 40` lines):**
   - Update `updated:` date and `baseline:` tag/commit in frontmatter.
   - **Shipped:** recent completed work with exact `crates/` or `web/` paths.
   - **Open Tech Debt / Broken:** failing tests, open edge cases, or pending
     polish items.
   - **Next 3 Priorities:** concrete next steps.
4. **Update deeper notes ONLY if something lasting changed:**
   - Architecture or protocol boundary changed -> update
     `docs/vault/01-Architecture/System-Overview.md` (reference normative
     `docs/*.md` rather than duplicating).
   - Lasting design trade-off made -> add `docs/vault/02-ADRs/ADR-XXX-<slug>.md`
     (mark any replaced ADR `status: superseded` instead of overwriting).
   - New Rust/WASM/browser/CI/Windows trap discovered -> append to
     `docs/vault/04-Gotchas/Engineering-Gotchas.md`.
   - Spec in `docs/vault/03-Specs/` completed -> set `status: done` in its
     frontmatter and move its entry in `docs/vault/03-Specs/README.md`.
5. **Verify `[[wikilinks]]` and privacy:**
   - Ensure every markdown note under `docs/vault/` is linked from
     `docs/vault/00-Index.md` using `[[wikilinks]]`.
   - **Public repo guardrail:** Never copy content from `docs/vault/private/`
     (or any `.env`/secret/token) into public vault notes, and never modify
     `docs/vault/private/` unless explicitly asked.
