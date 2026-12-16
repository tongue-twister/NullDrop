# Phase 00 — Foundation

## Task: Phase 00 — Foundation

### Read first
- BOOTSTRAP.md (this file)

### Instruction
1. Create the file tree in Part 12 of BOOTSTRAP.md.
2. Extract each normative section into its target file:
   - Part 3 -> docs/THREAT_MODEL.md
   - Part 4 -> docs/FORMAT.md
   - Part 5 -> docs/API.md
   - Part 8 -> AGENTS.md
   - Part 9 -> GOALS.md
   - Part 10 -> PROMPTS.md
   - Part 10.1–10.5 -> harness/phase-0X-*.md and harness/review-security.md
3. Create CLAUDE.md containing exactly one line: `@AGENTS.md`
4. Create Cargo.toml workspace with three members: crates/crypto,
   crates/relay, crates/cli. Each crate gets a stub lib.rs / main.rs
   that compiles.
5. Create docker-compose.yml with a single `relay` service, port 8080.
6. Create docs/ABUSE.md describing the token bucket, the PoW gate, and
   the Tor caveat.
7. Do NOT implement any crypto, relay logic, or client code in this phase.

### Constraints
- No dependencies beyond workspace members at this point.
- All placeholder files must be valid Rust / TS that compile or lint clean.

### Done means
- [ ] `cargo build --workspace` succeeds.
- [ ] `cargo clippy --workspace -- -D warnings` clean.
- [ ] Every file in Part 12 exists.
- [ ] `docker compose config` validates.
- [ ] Human review requested; agent stops.
