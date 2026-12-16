# NullDrop

A one-time, end-to-end encrypted file drop. The relay never sees the
plaintext, the keys, or the identities of the parties, and the file is
unrecoverable from the relay after one successful claim.

> **Status: Phase 00 (foundation).** Nothing works yet. Do not use this
> for real transfers.

## Honest limits
NullDrop does **not** defend against a global passive observer who can
watch both sender and receiver and correlate traffic timing. Tor (phase 05)
raises the cost of that attack; it does not eliminate it. See
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Layout
| Path | What |
|---|---|
| `crates/crypto` | Chunked AEAD, HKDF, nonce, padding. No I/O. |
| `crates/relay` | Blind relay (axum + SQLite). |
| `crates/cli` | `nulldrop send` / `receive`. |
| `web/` | Browser client (vanilla TS + WASM). |
| `docs/` | Normative specs: threat model, wire format, API, abuse controls. |
| `harness/` | Per-phase task prompts for coding agents. |

## Build
```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace -- -D warnings
docker compose up relay      # relay on :8080 (stub until phase 02)
```

## Contributing / agents
Read [AGENTS.md](AGENTS.md) first. Phases are gated; see
[BOOTSTRAP.md](BOOTSTRAP.md) Part 7 and Part 11.
