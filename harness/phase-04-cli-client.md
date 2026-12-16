# Phase 04 — CLI client

## Task: Implement the NullDrop CLI client (MVP)

### Read first
- AGENTS.md
- docs/API.md
- crates/crypto public API docs

### Instruction
1. Commands:
   - `nulldrop send <file>` -> prints fragment URL + QR in terminal
   - `nulldrop receive <url>` -> decrypts to <name> in cwd
   - `nulldrop cancel <drop_id>` -> DELETE
2. Resume support: if upload or download is interrupted, re-running the
   same command resumes from the last acknowledged chunk.
3. Progress bar on stderr; machine-readable output on stdout behind
   `--json` for scripting.
4. Key parsing: the fragment is stripped before any HTTP request is
   built. Add a unit test that asserts this.

### Constraints
- Single static binary.
- No config file required. Environment variables for host override only.
- No telemetry.

### Done means
- [ ] Round-trip of 100 MB between two CLI invocations, SHA-256 match.
- [ ] Interrupt at 50% and resume, final file SHA-256 match.
- [ ] Unit test: URL builder never emits the fragment.
