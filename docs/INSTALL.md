# Installing NullDrop

Since **v1.3.0**, NullDrop is a **single executable** per platform. The one
`nulldrop` binary contains the CLI, the launcher, the relay server, and the
built web UI (embedded). There is no archive to extract and no installer.

Release assets on [GitHub Releases](../../releases):

- `nulldrop-2.4.0-windows-x64.exe` — Windows x64
- `nulldrop-2.4.0-linux-x64` — Linux x64 (glibc)
- `nulldrop-2.4.0-macos-x64` / `nulldrop-2.4.0-macos-arm64` — macOS, when available
- `SHA256SUMS.txt` — checksums for every binary
- `LICENSE`

Running `nulldrop` with no arguments starts a local relay on
`127.0.0.1:8080` and opens the web UI in your default browser.
`nulldrop start` replaces the legacy relay launcher scripts.

> **Unsigned binaries.** NullDrop is open source and the binaries are not
> code-signed (no paid certificate). Windows SmartScreen and macOS Gatekeeper
> will warn on first run; the steps below explain how to proceed. Always
> [verify the download](#verify-download) first.

---

## Hosting modes

### Foreground (default)

```sh
nulldrop
```

Relay runs in this terminal. Closing the terminal stops the relay.
The link works only while the terminal is open.

Good for: one-off transfers you are watching, quick tests.

### Background

```sh
nulldrop start --background
```

Relay detaches from this terminal, keeps running until you stop it or the
machine reboots. Stop with: `nulldrop stop`. Check status with:
`nulldrop status`.

Good for: sharing a link with someone who will download within the next day
or two (default TTL is 48h).

### Docker (recommended for ongoing use)

```sh
docker compose up -d relay
```

Relay runs as a container, restarts on failure, survives reboot if Docker is
configured to start on boot. Requires Docker installed.

Good for: newsrooms, NGOs, self-hosters who want the relay up long-term.
See [`docs/HOSTED.md`](HOSTED.md) for a complete hosting recipe.

### System service (Linux systemd, macOS launchd, Windows Task Scheduler)

See [`docs/HOSTED.md`](HOSTED.md) for platform-specific unit examples.

### TTL and size defaults

Free-tier self-host default (v1.6.0): 48h unclaimed TTL, 100 MiB per-drop
max. Raise via flags on `start` / `relay serve`:

```sh
nulldrop start --unclaimed-ttl-secs 604800 --max-drop-bytes 10737418240
```

Or env vars: `NULLDROP_UNCLAIMED_TTL_SECS`, `NULLDROP_MAX_DROP_BYTES`.

---

## Privacy: who sees your IP?

The relay never sees your file content, filename, or decryption key.
The relay can see your IP address unless you use Tor.

| Scenario | Relay sees your IP? |
|---|---|
| Self-hosted relay (`localhost:8080`) | The relay IS you — no external party |
| Remote relay, no Tor | Yes — the relay sees your real IP |
| Remote relay, Tor | A Tor exit node IP |
| `.onion` relay | No (relay cannot see your IP) |

Recommendation: if you use a relay you do not operate, use Tor.
On the CLI, either pass `--tor-proxy socks5h://127.0.0.1:9150`
(Tor Browser) / `socks5h://127.0.0.1:9050` (Tor daemon), or just
have Tor running — `nulldrop` auto-detects it for non-loopback hosts.
In a browser, use Tor Browser and prefer `.onion` relay addresses.

What Tor does NOT solve: a global passive observer (A3) can still
correlate traffic timing if they watch both you and the relay.
See [`docs/THREAT_MODEL.md`](THREAT_MODEL.md).

---

## Package managers

- **Scoop (Windows):**
  ```powershell
  scoop install https://raw.githubusercontent.com/tongue-twister/NullDrop/main/packaging/scoop/nulldrop.json
  ```
- **`cargo-binstall` (Windows / Linux):**
  ```sh
  cargo binstall --git https://github.com/tongue-twister/NullDrop nulldrop-cli
  ```
- **Winget & AUR:** Ready-to-submit manifests for `microsoft/winget-pkgs` and
  Arch Linux AUR (`nulldrop-bin`) live in [`packaging/winget/`](../packaging/winget/)
  and [`packaging/aur/`](../packaging/aur/) (see [`packaging/README.md`](../packaging/README.md)).

---

## Windows

1. Download `nulldrop-2.4.0-windows-x64.exe` from [Releases](../../releases).
2. [Verify the download](#verify-download).
3. Double-click the `.exe`.
4. **SmartScreen warning:** Windows SmartScreen shows "Windows protected your
   PC" on first run. Click **More info** → **Run anyway**.
5. A console window opens, the relay starts on `127.0.0.1:8080`, and your
   browser opens the web UI. Close the console window (or press `Ctrl+C`) to
   stop the relay.
6. Or use the CLI from PowerShell:
   ```powershell
   .\nulldrop-2.4.0-windows-x64.exe start --no-browser          # relay only
   .\nulldrop-2.4.0-windows-x64.exe send file.txt --host http://127.0.0.1:8080
   .\nulldrop-2.4.0-windows-x64.exe receive <share-url>
   ```
   Tip: rename the file to `nulldrop.exe` and place it in a folder on your
   `PATH` to type just `nulldrop`.

Data is stored in `%LOCALAPPDATA%\NullDrop\data` by default, or in
`<exe_dir>\data` with `--portable` (useful on a USB stick).

---

## Linux

1. Download `nulldrop-2.4.0-linux-x64` from [Releases](../../releases).
2. [Verify the download](#verify-download).
3. Make it executable and run it:
   ```sh
   chmod +x nulldrop-2.4.0-linux-x64
   ./nulldrop-2.4.0-linux-x64
   ```
   This starts the relay on `127.0.0.1:8080` and opens your browser
   (`--no-browser` to skip).
4. Optionally install it on your `PATH`:
   ```sh
   install -m 0755 nulldrop-2.4.0-linux-x64 ~/.local/bin/nulldrop
   ```
5. CLI usage:
   ```sh
   nulldrop send file.txt --host http://127.0.0.1:8080
   nulldrop receive <share-url>
   ```

Data is stored in `$XDG_DATA_HOME/nulldrop` (fallback
`~/.local/share/nulldrop`) by default, or in `<exe_dir>/data` with
`--portable`.

---

## macOS

macOS binaries are not currently published (macOS CI runners are unavailable
for the private repository). They will be attached as
`nulldrop-2.4.0-macos-x64` (Intel) and `nulldrop-2.4.0-macos-arm64` (Apple
Silicon) once available; until then, build [from source](#from-source).

1. Download the binary for your architecture from [Releases](../../releases)
   and [verify it](#verify-download).
2. **Gatekeeper warning:** macOS blocks unsigned binaries downloaded from the
   internet. Remove the quarantine attribute and make it executable:
   ```sh
   xattr -d com.apple.quarantine nulldrop-2.4.0-macos-*
   chmod +x nulldrop-2.4.0-macos-*
   ```
   (Alternatively, right-click the binary in Finder and choose **Open** the
   first time.)
3. Run it:
   ```sh
   ./nulldrop-2.4.0-macos-arm64        # or nulldrop-2.4.0-macos-x64
   ```

Data is stored in `$XDG_DATA_HOME/nulldrop` (fallback
`~/.local/share/nulldrop`) by default, or in `<exe_dir>/data` with
`--portable`.

---

## Docker

The image ships only `/usr/local/bin/nulldrop` with the web UI embedded
(`ENTRYPOINT ["nulldrop"]`, `CMD ["relay", "serve"]`).

```sh
docker build -t nulldrop-relay:dev .
docker compose up -d relay
# Open http://localhost:8080 in a browser
```

Admin commands run through the same binary:

```sh
docker compose exec relay nulldrop relay admin stats
docker compose exec relay nulldrop relay admin gc
```

For Tor v3 `.onion` hidden-service hosting:

```sh
docker compose --profile tor up -d
docker compose --profile tor logs tor | grep -i hostname
```

---

## From source

Requirements: Rust (stable; CI image `rust:1.100.1-bookworm`) with the
`wasm32-unknown-unknown` target, `wasm-pack` `0.13.1`, and Node.js 22.

```sh
# 1. Build the WASM crypto package (crates/crypto/pkg/)
wasm-pack build crates/crypto --target web --features wasm

# 2. Build the web client into web/dist/
cd web
npm ci
npm run build
cd ..

# 3. Build the single binary (embeds web/dist/)
cargo build --release -p nulldrop-cli
# -> target/release/nulldrop (nulldrop.exe on Windows)
```

> **Important:** `web/dist/` must exist **before** `cargo build`. The web UI is
> embedded at compile time; if `web/dist/` is missing, a placeholder page is
> embedded instead of the real web client.

---

## Verify download

Download `SHA256SUMS.txt` from the same [GitHub Release](../../releases) and
check the binary before running it:

- **Windows (PowerShell):**
  ```powershell
  Get-FileHash nulldrop-2.4.0-windows-x64.exe -Algorithm SHA256
  # Compare the Hash output with the matching line in SHA256SUMS.txt
  ```
- **Linux:**
  ```sh
  sha256sum -c --ignore-missing SHA256SUMS.txt
  ```
- **macOS:**
  ```sh
  shasum -a 256 -c --ignore-missing SHA256SUMS.txt
  ```

After checksum verification, also verify the signature:

```sh
gh attestation verify nulldrop-2.4.0-windows-x64.exe \
  --repo tongue-twister/NullDrop
```

or (with cosign installed):

```sh
cosign verify-blob \
  --bundle nulldrop-2.4.0-windows-x64.exe.sigstore.json \
  --certificate-identity-regexp 'https://github\.com/tongue-twister/NullDrop/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  nulldrop-2.4.0-windows-x64.exe
```

A successful verification means the binary was built by the
NullDrop release workflow on GitHub — not tampered with after
download and not replaced with a malicious file.

---

## CLI reference

| Command | Description |
|---|---|
| `nulldrop` | Start the local relay on `127.0.0.1:8080` and open the web UI in the browser |
| `nulldrop start [--port N] [--no-browser] [--portable] [--background] [--max-drop-bytes N] [--max-total-bytes N] [--max-claim-secs N] [--unclaimed-ttl-secs N] [--max-batch-chunks N] [--license-pubkey VAL] [--require-license] [--licensed-max-ttl-secs N]` | Same as no arguments, with options: custom port, skip opening the browser, portable data dir, detached background mode, size/TTL/batching, and license overrides |
| `nulldrop status [--portable]` | Report status, PID, port, uptime, data dir, and log path of a background relay |
| `nulldrop stop [--portable]` | Stop a running background relay cleanly (verifies PID via HTTP ping before signaling) |
| `nulldrop send <file>` | Encrypt and upload a file; prints the one-time share URL (and a QR code) |
| `nulldrop receive [<share-url> \| -]` | Download and decrypt; saves under the original filename by default |
| `nulldrop cancel <drop_id-or-share-url>` | Delete a drop from the relay immediately |
| `nulldrop relay serve [--port N] [--max-drop-bytes N] [--max-total-bytes N] [--max-claim-secs N] [--unclaimed-ttl-secs N] [--max-batch-chunks N] [--license-pubkey VAL] [--require-license] [--licensed-max-ttl-secs N]` | Run the relay only (headless server mode, used by Docker) |
| `nulldrop relay admin stats` | Print relay statistics |
| `nulldrop relay admin gc` | Run garbage collection of expired drops |
| `nulldrop license keygen [--out-priv PATH] [--out-pub PATH]` | Generate an Ed25519 license signing keypair (`0600` private key PEM) |
| `nulldrop license issue --privkey PATH --tier NAME --max-ttl DUR --max-drop-bytes N [--valid-days N] [--max-uses N] [--id B64URL] [--out PATH]` | Issue a single-use Ed25519-signed license blob |
| `nulldrop license check <blob> --pubkey <val>` | Offline-verify a license blob (honors global `--json`) |

Flags for `send` / `receive` / `cancel` (`--host`, `--json`, `--tor`, `--tor-proxy`, `--no-tor` are global):

| Flag | Description |
|---|---|
| `--host <URL>` | Relay base URL (overrides `NULLDROP_HOST`; default `http://127.0.0.1:8080`) |
| `--json` | Machine-readable JSON on stdout (structured JSON errors on stderr) |
| `--tor` | Route all requests via Tor SOCKS5h (default `socks5h://127.0.0.1:9050`) |
| `--tor-proxy <socks5h://host:port>` | Explicit SOCKS5h proxy (implies `--tor`; overrides `NULLDROP_TOR_PROXY`) |
| `--no-tor` | Disable Tor auto-detection and force a direct connection without warning |
| `--no-qr` | (`send`) Do not print the terminal QR code |
| `--no-resume` | (`send`, `receive`) Disable the resume state file on disk |
| `--fresh` | (`send`) Discard prior upload resume state and start a new drop |
| `--no-name-in-url` | (`send`) Omit the `&n=<filename>` fragment parameter (v1.0.1 compatibility) |
| `--batch-size <N>` | (`send`, `receive`) Override chunks per batch request (capped at relay's `max_batch_chunks`) |
| `--no-batch` | (`send`, `receive`) Disable batching and use single-chunk requests (`--batch-size 1`) |
| `--license <BLOB_OR_@FILE>` | (`send`) Paid-tier license blob or `@/path/to/license.txt` |
| `--ttl <DURATION>` | (`send`) Requested unclaimed drop retention (e.g. `30d`, `90d`, `2160h`, `7776000s`) |
| `--password <PW>` | (`send`, `receive`) Password for `#p1.` link protection (visible in argv/ps; prefer `--password-file` or `--password-stdin`) |
| `--password-file <PATH>` | (`send`, `receive`) Read link password from a file (strips one trailing newline) |
| `--password-stdin` | (`send`, `receive`) Read link password as one line from stdin |
| `-o, --output <path>` | (`receive`) Output path (overrides the original filename) |
| `--force` | (`receive`) Overwrite an existing output file |

Run `nulldrop <command> --help` for the authoritative list.

---

## Environment variables

### CLI

| Variable | Description |
|---|---|
| `NULLDROP_HOST` | Default relay base URL for `send` / `receive` / `cancel` |
| `NULLDROP_TOR_PROXY` | SOCKS5h proxy URL; setting it enables Tor mode (only `socks5h://` accepted) |
| `NULLDROP_STATE_DIR` | Directory for CLI resume state files |

### Relay (`nulldrop`, `nulldrop start`, `nulldrop relay serve`)

See [`docs/API.md`](API.md) §4.1 for defaults and normative details.

| Variable | Description |
|---|---|
| `NULLDROP_BIND` | Listen address |
| `NULLDROP_DATA_DIR` | Data directory (SQLite DB + ciphertext blobs) |
| `NULLDROP_GRACE_SECS` | Grace period after claim before deletion (`<= 300`); renewed on each `GET` chunk |
| `NULLDROP_MAX_CLAIM_SECS` | Hard cap on sliding claim duration from `claimed_at` (default `86400`, max `604800`) |
| `NULLDROP_UPLOAD_IDLE_SECS` | Idle TTL for `uploading` drops between chunk `PUT`s (default `14400`, 4h) |
| `NULLDROP_UNCLAIMED_TTL_SECS` | Lifetime of a finalized (`ready`) drop before claim |
| `NULLDROP_MAX_DROP_BYTES` | Maximum ciphertext size per drop (default 100 MiB) |
| `NULLDROP_MAX_TOTAL_BYTES` | Maximum total stored bytes across all drops (default 10 GiB; `0` = unlimited) |
| `NULLDROP_MAX_BATCH_CHUNKS` | Maximum chunks per batch `PUT`/`GET` request (default `64`, range `1..=256`) |
| `NULLDROP_POW_DIFFICULTY` | Base proof-of-work difficulty |
| `NULLDROP_POW_ADAPTIVE_THRESHOLD` | Load threshold for adaptive PoW difficulty |
| `NULLDROP_POW_MAX_DIFFICULTY` | Maximum adaptive PoW difficulty |
| `NULLDROP_SWEEP_INTERVAL_SECS` | Expired-drop sweep interval |
| `NULLDROP_TRUST_PROXY` | Trust `X-Forwarded-For` from a reverse proxy |
| `NULLDROP_WEB_DIR` | Optional override: serve web assets from this directory instead of the embedded UI |
| `NULLDROP_CORS_ORIGIN` | Allowed CORS origin |
| `NULLDROP_DISABLE_IP_RATE_LIMIT` | Disable per-IP rate limiting (e.g. behind Tor) |
| `NULLDROP_LICENSE_PUBKEY` | Optional Ed25519 public key for verifying paid-tier licenses (base64url or `@/path/to/file`) |
| `NULLDROP_REQUIRE_LICENSE` | Require a valid license on `POST /v1/drops` (`true`/`false`, default `false`) |
| `NULLDROP_LICENSED_MAX_TTL_SECS` | Hard upper cap on unclaimed TTL for licensed drops (default `7776000` = 90d) |
| `NULLDROP_ADMIN_TOKEN` | Bearer token for `/admin/*` endpoints (required for remote/reverse-proxy admin access; >= 32 bytes entropy) |

---

## Large files (GB-scale)

Since **v1.5.0**, NullDrop supports multi-gigabyte drops without running out
of RAM or expiring mid-transfer:

- **Operator limits:** Raise the per-drop limit and configure total disk and
  claim duration caps via CLI flags or environment variables:
  ```sh
  # Example: allow up to 5 GiB per drop, 50 GiB total disk, 24h max claim window
  nulldrop relay serve \
    --max-drop-bytes 5368709120 \
    --max-total-bytes 53687091200 \
    --max-claim-secs 86400
  ```
- **Sliding grace window:** Each downloaded chunk extends the claimed drop's
  grace deadline (`X-Drop-Expires-At`) up to `NULLDROP_MAX_CLAIM_SECS`, so slow
  downloads (including over Tor) do not expire after 5 minutes.
- **Recommended clients:** Use the **CLI** (`nulldrop send` / `nulldrop receive`)
  or **Chrome / Edge** (which stream decrypted chunks straight to disk via the
  File System Access API with O(chunk) memory). Firefox and Tor Browser lack
  the File System Access API and buffer downloads in memory; for files larger
  than 500 MiB, the web UI displays a warning recommending the CLI.
- **Batched transfers:** Since v1.6.5, chunk batching is enabled by default
  (up to 64 chunks per HTTP request via `NULLDROP_MAX_BATCH_CHUNKS`, capped at
  8 over Tor), reducing round-trips by ~64× on high-latency links. Pass
  `--no-batch` or `--batch-size N` to override.

---

## Common setup failures

- **Port `8080` already in use:** Run `nulldrop start --port 9000` (or set
  `NULLDROP_BIND`), or stop an existing background relay with `nulldrop stop`.
- **HTML `413` from nginx:** Raise `client_max_body_size 10m;` in your nginx
  config so batched chunk uploads (~4.2 MiB) are not rejected.
- **`Browser not supported` in Tor Browser:** Use Tor Browser's **Standard**
  security level (Safer/Safest disable WebAssembly).
- **Admin tab unavailable behind a reverse proxy:** Set `NULLDROP_ADMIN_TOKEN`
  (localhost auto-allow is disabled when `NULLDROP_TRUST_PROXY=true` or proxy
  headers are present).
- **Placeholder web page when building from source:** Ensure `web/dist/` is
  built (`cd web && npm ci && npm run build`) *before* `cargo build`.

See [`docs/FAQ.md#troubleshooting`](FAQ.md#troubleshooting) for the full list
of error codes and fixes.
