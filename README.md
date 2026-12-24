# NullDrop

**NullDrop is a one-time, end-to-end encrypted file drop where the relay never sees the plaintext, the keys, or the identities of the parties, and the file is unrecoverable from the relay after one successful claim.**

> **Wormhole-level ease + OnionShare-level anonymity + blind relay.**

NullDrop is free to use, self-hosted, and Apache-2.0 licensed. There is no account, no Pro tier, no license code, and no paywalled feature.

---

## Download

Pre-built binaries for Windows, Linux, and macOS are attached to each
[GitHub Release](../../releases). Each archive contains the CLI (`nulldrop`),
relay server (`relay`), web client (`web/`), and `start-relay` helpers. See
[`docs/INSTALL.md`](docs/INSTALL.md) for per-platform steps (including
SmartScreen / Gatekeeper notes for unsigned binaries). Docker users: see Quick
start below.

---

## Quick start

### 1. Docker (easiest — relay + web UI)

```sh
docker build -t nulldrop-relay:dev .
docker compose up -d relay
# Open http://localhost:8080 in a browser
```

### 2. CLI (single static binary)

```sh
cargo build -p nulldrop-cli --release

# Send a file (prints the one-time share URL with #DEK[&n=<filename>] fragment on stdout)
./target/release/nulldrop send <file> --host http://127.0.0.1:8080

# Receive and decrypt (saves under original filename by default; -o overrides; omit <share-url> or pass '-' for stdin/prompt)
./target/release/nulldrop receive <share-url>
```

### 3. Tor mode (CLI SOCKS5h + `.onion` relay)

```sh
# Route CLI traffic through local Tor daemon (default socks5h://127.0.0.1:9050)
./target/release/nulldrop send <file> --tor --host http://<your-relay>.onion

# Or point at Tor Browser's SOCKS5h port via env var or --tor-proxy
NULLDROP_TOR_PROXY=socks5h://127.0.0.1:9150 \
  ./target/release/nulldrop receive <share-url> -o out.bin

# Publish your self-hosted relay as a Tor v3 .onion hidden service
docker compose --profile tor up -d
docker compose --profile tor logs tor | grep -i hostname
```

Tor mode is **fail-closed**: only `socks5h://` (remote DNS) is accepted, unreachable proxies exit with code `3` and never fall back to direct connections, and `.onion` URLs are rejected pre-DNS unless Tor mode is active.

---

## What NullDrop protects

- **Content (A1 & A2):** Files are encrypted client-side with AES-256-GCM in 64 KiB chunks (STREAM construction, per-stream HKDF-SHA256 salt, PURB length-bucket padding). The 32-byte decryption key lives only in the URL fragment (`#...`), which is never sent in HTTP requests and never reaches the relay.
- **Metadata visible to the relay (A2):** The relay sees only a random 128-bit `drop_id` (stored and logged only as hashes), padded ciphertext size, upload/download timestamps, claim count, and peer IP or Tor exit node. Once claimed, a drop is deleted after the grace period (`<= 5 min`) or immediately on `DELETE`.
- **Global passive observer (A3):** A global passive observer watching both endpoints can correlate traffic timing. **Tor raises the cost, it does not solve it.** This limitation is acknowledged in every UI and document.

## What NullDrop does NOT protect

- **No filename in the v1 encrypted stream:** Any default download filename is a local receiver-side convention and is never sent to the relay.
- **Not a messaging app:** One-shot file drops only; no accounts, no identities, no persistent inbox.
- **Not a backup or archival service:** Drops are ephemeral (unclaimed TTL default 24 h; claimed grace period `<= 5 min`) and deleted synchronously once expired or canceled.
- **No physical media recovery guarantee:** Relay deletion is unlink-based; SSD wear-leveling and copy-on-write filesystem remnants are outside the relay's threat model boundary.

---

## Documentation

Normative specifications live in `docs/`:

- [`docs/FORMAT.md`](docs/FORMAT.md) — v1 wire format, AEAD framing, PURB padding, URL fragment rules, and dependency allowlists
- [`docs/API.md`](docs/API.md) — Relay HTTP API, state machine, configuration env vars, static serving, and CORS
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — Adversaries (A1/A2/A3), client guarantees, and MVP boundaries
- [`docs/ABUSE.md`](docs/ABUSE.md) — Proof-of-work gate, adaptive difficulty, rate limits, and Tor caveats

Phase specifications and security review checklists live in [`harness/`](harness/).

---

## Development

See [`AGENTS.md`](AGENTS.md) for build/test commands, non-negotiable security rules, and testing standards, and [`BOOTSTRAP.md`](BOOTSTRAP.md) for the architecture and phase plan.

```sh
cargo test --workspace
cargo clippy --workspace -- -D warnings
cargo fmt --check
cargo audit --deny warnings
```

---

## License

Apache License, Version 2.0 — see [`LICENSE`](LICENSE).

The vendored browser QR encoder under `web/vendor/qrcodegen/` is licensed under the MIT License (see `web/vendor/qrcodegen/LICENSE`).
