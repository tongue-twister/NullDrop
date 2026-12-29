# NullDrop

**NullDrop is a one-time, end-to-end encrypted file drop where the relay never sees the plaintext, the keys, or the identities of the parties, and the file is unrecoverable from the relay after one successful claim.**

> **Wormhole-level ease + OnionShare-level anonymity + blind relay.**

Since **v1.3.0**, NullDrop ships as a **single executable** per platform: one
`nulldrop` binary is the CLI, the launcher, the relay, and the embedded web UI.
There is nothing to install and nothing to unpack — download it and run it.

NullDrop is free to self-host and Apache-2.0 licensed; a hosted tier with larger files and longer retention is available via single-use licenses — no account required.

---

## Try it free

- **Hosted free tier**: <https://nulldrop.com> — files up to 1 GB, 48h retention, no account, no email.
- **Self-host**: run `docker compose up -d relay` on your own machine. Full control, no third party, any file size, any retention.
- **CLI**: `nulldrop send file.bin --host https://nulldrop.com`
- **Batch transfer**: chunks are sent in batches of up to 64 per HTTP request (default), reducing round-trips ~64×. A 1 GB file over a 50ms-RTT link drops from ~4 hours to ~4 minutes.

### Licenses

Some hosted relays (like <https://nulldrop.com>) may offer larger files or longer retention via paid single-use license codes. No account required: enter the code in the web UI or pass `--license <file>` to `nulldrop send`. Self-hosted relays remain license-free.

---

## Download

Grab the binary for your platform from the
[GitHub Releases](../../releases) page:

| Platform | Asset | How to run |
|---|---|---|
| Windows x64 | `nulldrop-2.2.0-windows-x64.exe` | Double-click it |
| Linux x64 | `nulldrop-2.2.0-linux-x64` | `chmod +x nulldrop-2.2.0-linux-x64 && ./nulldrop-2.2.0-linux-x64` |
| macOS | `nulldrop-2.2.0-macos-*` | When available (see [`docs/INSTALL.md`](docs/INSTALL.md)) |

The binaries are **unsigned** (no paid code-signing certificate). On Windows,
SmartScreen warns on first run: click **More info → Run anyway**. On macOS,
Gatekeeper blocks the first run: remove the quarantine attribute with
`xattr -d com.apple.quarantine nulldrop-2.2.0-macos-*`.

Always verify your download against `SHA256SUMS.txt` from the same release
(see [`docs/INSTALL.md`](docs/INSTALL.md#verify-download)).

### Package managers

- **Scoop (Windows):**
  ```powershell
  scoop install https://raw.githubusercontent.com/tongue-twister/NullDrop/main/packaging/scoop/nulldrop.json
  ```
- **`cargo-binstall` (Windows / Linux):**
  ```sh
  cargo binstall --git https://github.com/tongue-twister/NullDrop nulldrop-cli
  ```
- **Winget & AUR:** Ready-to-submit manifests live in [`packaging/winget/`](packaging/winget/) and [`packaging/aur/`](packaging/aur/) (see [`packaging/README.md`](packaging/README.md)).

---

## Verify release signatures

Every release is signed with Sigstore cosign (keyless OIDC) and
attested with GitHub's SLSA provenance. Both are free to verify and
require no keys to be shared.

### Verify SLSA provenance (recommended — simplest)

```sh
gh attestation verify nulldrop-2.2.0-windows-x64.exe \
  --repo tongue-twister/NullDrop

# Expected output: "Loaded ... attestations ..."
# "Verification succeeded"
```

This confirms the file was built by the official workflow on
`github.com/tongue-twister/NullDrop`.

### Verify cosign signature

```sh
# Install cosign: https://docs.sigstore.dev/cosign/installation/
cosign verify-blob \
  --certificate-identity-regexp 'https://github\.com/tongue-twister/NullDrop/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --signature nulldrop-2.2.0-windows-x64.exe.sig \
  nulldrop-2.2.0-windows-x64.exe

# Expected: "Verified OK"
```

The signature is bound to the GitHub Actions OIDC token — it proves
the file was signed by NullDrop's release workflow, not an attacker.

### Verify SHA-256 (baseline check)

Always do this first — it's the simplest check and works offline:

```sh
sha256sum -c SHA256SUMS.txt                                      # Linux
shasum -a 256 -c SHA256SUMS.txt                                  # macOS
Get-FileHash nulldrop-2.2.0-windows-x64.exe -Algorithm SHA256   # Windows
```

---

## Quick start (double-click)

1. Download the binary for your platform (above).
2. Double-click it (or run it with no arguments). NullDrop starts a local relay
   on `127.0.0.1:8080` and opens the web UI in your browser.
3. Drop a file, share the one-time link. The recipient opens the link and
   clicks **Download & decrypt**; the file is then gone from the relay.

Prefer a different port, no browser, a portable data folder, or GB-scale limits?

```sh
nulldrop start --port 9000 --no-browser --portable --max-drop-bytes 5368709120
```

See [`docs/INSTALL.md#large-files-gb-scale`](docs/INSTALL.md#large-files-gb-scale)
for GB-scale transfer guidance (sliding grace renewal, disk caps, streaming
downloads, and browser caveats).

---

## Quick start (CLI)

With a local relay running (`nulldrop` or `nulldrop start` in another terminal):

```sh
# Send a file (prints the one-time share URL with #DEK[&n=<filename>] fragment on stdout)
nulldrop send file.txt --host http://127.0.0.1:8080

# Receive and decrypt (saves under the original filename by default; -o overrides;
# omit <share-url> or pass '-' for stdin/prompt)
nulldrop receive <share-url>
```

**Multiple files:** `nulldrop send file1 file2 file3` on the CLI, or select
multiple files in the web UI (up to 20 per batch). Each file becomes an
independent drop — one share URL per file. On a relay that requires licenses,
each file needs its own single-use license.

**Send a secret (no file needed):**
- **Web:** switch to the **Text** tab, paste the secret, and click **Encrypt and upload** (with optional built-in EFF Diceware passphrase generator). The receiver gets a **View as text** toggle for small UTF-8 payloads (`< 1 MiB`).
- **CLI:** `echo "secret" | nulldrop send --stdin --host https://nulldrop.com` (optional `--name secret.txt`; defaults to `stdin.txt`).
- **Receive to stdout:** `nulldrop receive '<url>' -o - | <command>` (e.g., `| gpg --decrypt`, `| jq`, `| tar -x`).

Run `nulldrop --help` for all subcommands (`start`, `send`, `receive`,
`cancel`, `relay serve`, `relay admin stats|gc`). The full CLI reference is in
[`docs/INSTALL.md`](docs/INSTALL.md#cli-reference).

---

## Quick start (Docker)

The Docker image ships only `/usr/local/bin/nulldrop` (web UI embedded);
it runs `nulldrop relay serve` by default.

```sh
docker build -t nulldrop-relay:dev .
docker compose up -d relay
# Open http://localhost:8080 in a browser
```

---

## Password-protected links

Optional password layer for extra security — useful when the share URL might leak (shoulder surfing, browser history, chat logs, or link-preview bots). The sender sets a password on send; the receiver is prompted to enter it before claiming the drop.

```sh
# CLI: send with a password (or use --password-file / --password-stdin)
nulldrop send photo.png --host http://127.0.0.1:8080 \
  --password "my strong passphrase"

# CLI: receive (omit --password on a TTY for a hidden prompt)
nulldrop receive "http://127.0.0.1:8080/d/<id>#p1.<salt>.<wrapped>" \
  --password "my strong passphrase"
```

**Web:** enter an optional password in the **Password (optional)** field on the Send form.

**Notes:**
- The password is **not** included in the share URL or QR code. Share it separately (a different channel is best).
- If the password is lost, the file cannot be decrypted.
- Argon2id (`m = 64 MiB`, `t = 3`, `p = 4`) intentionally takes ~1–2 seconds per check in the browser to resist offline brute-force attacks.
- A wrong password does **not** burn the one-time link; you can retry.
- The original filename (if included via `&n=`) is **not** password-protected. Pass `--no-name-in-url` (CLI) if the filename must also stay secret.

---

## Privacy and Tor

NullDrop has two deployment models:

- **Self-hosted relay** (you run `nulldrop` locally; the default
  when you double-click the executable): the relay runs on your
  machine — Tor is unnecessary.

- **Remote relay** (someone else runs it, e.g. a newsroom or NGO):
  the relay sees your IP. Use Tor:

  ```bash
  nulldrop send file.txt --host https://drop.example.org \
    --tor-proxy socks5h://127.0.0.1:9150
  ```

  Web: open the relay in Tor Browser (Standard security level) and
  prefer an `.onion` relay address if one is available.

- **Auto-detection (CLI)**: if Tor is running on `127.0.0.1:9050`
  (system Tor) or `127.0.0.1:9150` (Tor Browser), `nulldrop` detects
  it automatically for non-loopback hosts and routes through Tor.
  If no Tor is found, it prints a warning. Pass `--no-tor` to
  silence the warning for deliberate direct connections.

- **Web client**: if you open the web UI from a non-loopback
  hostname that is not `.onion`, a banner reminds you that the relay
  may see your IP.

---

## Tor mode (CLI SOCKS5h + `.onion` relay)

```sh
# Route CLI traffic through local Tor daemon (default socks5h://127.0.0.1:9050)
nulldrop send <file> --tor --host http://<your-relay>.onion

# Or point at Tor Browser's SOCKS5h port via env var or --tor-proxy
NULLDROP_TOR_PROXY=socks5h://127.0.0.1:9150 \
  nulldrop receive <share-url> -o out.bin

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
- **Not a backup or archival service:** Drops are ephemeral (unclaimed TTL default 48 h; claimed grace period `<= 5 min`) and deleted synchronously once expired or canceled.
- **No physical media recovery guarantee:** Relay deletion is unlink-based; SSD wear-leveling and copy-on-write filesystem remnants are outside the relay's threat model boundary.

---

## Hosting & admin panel

For hosted relay operators: the relay includes a web admin panel
(**Admin** tab in the web UI) for keypair management, license issuance,
and configuration — no PowerShell needed. See
[`docs/OPERATIONS.md`](docs/OPERATIONS.md) for the day-to-day ops
guide and [`docs/HOSTED.md`](docs/HOSTED.md) for deployment.

For CLI automation: `nulldrop license keygen|issue|check`.

---

## Documentation

- [`docs/FAQ.md`](docs/FAQ.md) — frequently asked questions and troubleshooting
- [`docs/INSTALL.md`](docs/INSTALL.md) — per-platform install, verification, CLI reference, and environment variables

Normative specifications live in `docs/`:

- [`docs/FORMAT.md`](docs/FORMAT.md) — v1 wire format, AEAD framing, PURB padding, URL fragment rules, and dependency allowlists
- [`docs/API.md`](docs/API.md) — Relay HTTP API, state machine, configuration env vars, static serving, and CORS
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — Adversaries (A1/A2/A3), client guarantees, and MVP boundaries
- [`docs/ABUSE.md`](docs/ABUSE.md) — Proof-of-work gate, adaptive difficulty, rate limits, and Tor caveats

Phase specifications and security review checklists live in [`harness/`](harness/).

---

## Development

See [`AGENTS.md`](AGENTS.md) for build/test commands, non-negotiable security rules, and testing standards, and [`BOOTSTRAP.md`](BOOTSTRAP.md) for the architecture and phase plan. Building the single binary from source is described in [`docs/INSTALL.md`](docs/INSTALL.md#from-source). For pre-launch hardening results (fuzz tests, resilience, load test, upgrade path, and threat-model audit), see [`docs/HARDENING.md`](docs/HARDENING.md).

```sh
cargo test --workspace
cargo clippy --workspace -- -D warnings
cargo fmt --check
cargo audit --deny warnings
```

---

## License

Apache License, Version 2.0 — see [`LICENSE`](LICENSE).

The vendored browser QR encoder under `web/vendor/qrcodegen/` is licensed under the MIT License (see `web/vendor/qrcodegen/LICENSE`). The self-hosted Inter and JetBrains Mono fonts bundled with the web UI are licensed under the SIL Open Font License 1.1.
