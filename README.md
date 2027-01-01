<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/logo-light.svg" />
  <img alt="NullDrop" src="docs/assets/logo-light.svg" width="240" />
</picture>

**One-time, end-to-end encrypted file drops. Zero accounts. Blind relay. Single 10 MB binary.**

[![CI](https://github.com/tongue-twister/NullDrop/actions/workflows/ci.yml/badge.svg)](https://github.com/tongue-twister/NullDrop/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tongue-twister/NullDrop?label=release)](https://github.com/tongue-twister/NullDrop/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Sigstore Signed](https://img.shields.io/badge/Sigstore-SLSA%20%2B%20Cosign-2F6B3A.svg)](#security--verification)

[Download](#download) · [Quick Start](#quick-start) · [Why NullDrop](#why-nulldrop) · [Security](#security--verification) · [Docs](#documentation)

</div>

---

## Interface

Paper Manifest UI — adapts automatically to light and dark mode, with zero browser storage, zero cookies, and a split URL that visually separates what goes to the relay from the `#` key that stays in your browser.

| Send & Bundle | One-Time Receipt & Split-URL |
|---|---|
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/send-dark.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/send-light.png" /><img alt="NullDrop Paper Manifest — Send and multi-file bundle view" src="docs/screenshots/send-light.png" width="100%" /></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/receipt-dark.png" /><source media="(prefers-color-scheme: light)" srcset="docs/screenshots/receipt-light.png" /><img alt="NullDrop Paper Manifest — One-time share receipt with split URL and QR code" src="docs/screenshots/receipt-light.png" width="100%" /></picture> |

---

## Why NullDrop

| Capability | How it works |
|---|---|
| **Client-side AES-256-GCM + WebCrypto** | 64 KiB STREAM chunks with HKDF-SHA256 and PURB length-bucket padding; hardware-accelerated via WebCrypto in browsers with automatic WASM fallback. |
| **Key never hits the relay** | The 32-byte `#DEK` lives strictly in the URL fragment, stripped immediately on load and never sent in HTTP requests. Wire format v2 encrypts filenames inside the AEAD stream. |
| **One-time claim & burn** | Atomic SQLite claim state machine (`uploading → ready → claimed → deleted`); unrecoverable from the relay after one download (`<= 5 min` grace). |
| **Multi-file bundles & secret text** | Drop up to 20 files or paste a secret note → 1 link, 1 claim, 1 license; built-in 5-word EFF Diceware passphrase generator (~65 bits entropy). |
| **Fail-closed Tor & zero-storage UI** | Native `socks5h://` + `.onion` support on CLI with auto-detection; zero `localStorage`, cookies, analytics, or CDNs; 7 languages (`EN`, `中文`, `हिन्दी`, `ES`, `FR`, `DE`, `HU`). |
| **Single static executable** | CLI, launcher, blind relay, and embedded Web UI in one ~10 MB binary — free to self-host, Apache-2.0. |

---

## Download

Grab the latest binary from [GitHub Releases](https://github.com/tongue-twister/NullDrop/releases/latest):

| Platform | Binary | Run |
|---|---|---|
| Windows x64 | `nulldrop-2.6.0-windows-x64.exe` | Double-click (or `.\nulldrop-2.6.0-windows-x64.exe`) |
| Linux x64 | `nulldrop-2.6.0-linux-x64` | `chmod +x nulldrop-2.6.0-linux-x64 && ./nulldrop-2.6.0-linux-x64` |

```powershell
# Scoop (Windows)
scoop install https://raw.githubusercontent.com/tongue-twister/NullDrop/main/packaging/scoop/nulldrop.json

# cargo-binstall (Windows / Linux)
cargo binstall --git https://github.com/tongue-twister/NullDrop nulldrop-cli
```

Ready-to-submit **Winget** and **AUR** manifests live in [`packaging/`](packaging/README.md). Binaries are unsigned (no paid cert); always verify against `SHA256SUMS.txt` and Sigstore below.

---

## Quick Start

**1. Double-click / local web UI** — starts a local relay on `127.0.0.1:8080` and opens your browser:

```sh
nulldrop
# Or detach in the background (48h default retention):
nulldrop start --background
```

**2. CLI send, bundle, stdin & receive:**

```sh
nulldrop send report.pdf notes.txt --host http://127.0.0.1:8080
echo "one-time secret" | nulldrop send --stdin --host http://127.0.0.1:8080
nulldrop receive '<share-url>'          # saves under encrypted original filename (-o - for stdout)
```

**3. Self-host with Docker (optional Tor v3 `.onion` service):**

```sh
docker compose up -d relay              # http://127.0.0.1:8080
docker compose --profile tor up -d      # publishes a Tor v3 .onion hidden service
```

---

## Security & Verification

<details>
<summary>Verify release signatures (SLSA provenance, Sigstore Cosign bundle &amp; SHA-256)</summary>

```sh
# 1. Baseline SHA-256 check (works offline)
sha256sum -c --ignore-missing SHA256SUMS.txt                     # Linux
Get-FileHash nulldrop-2.6.0-windows-x64.exe -Algorithm SHA256    # Windows (PowerShell)

# 2. GitHub SLSA build provenance (recommended)
gh attestation verify nulldrop-2.6.0-windows-x64.exe --repo tongue-twister/NullDrop

# 3. Sigstore Cosign keyless bundle
cosign verify-blob \
  --bundle nulldrop-2.6.0-windows-x64.exe.sigstore.json \
  --certificate-identity-regexp 'https://github\.com/tongue-twister/NullDrop/.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  nulldrop-2.6.0-windows-x64.exe
```

</details>

<details>
<summary>Password-protected links &amp; Tor mode</summary>

- **Password layer (`#p1.`):** Wraps the 32-byte DEK with Argon2id (`m = 64 MiB`, `t = 3`, `p = 4`) + AES-256-GCM. Unwraps locally before `POST /claim`, so a wrong password never burns the link. Share the password out-of-band (never included in the URL or QR).
  ```sh
  nulldrop send photo.png --password-stdin --host https://drop.example.org
  nulldrop receive '<url>' --password-stdin
  ```
- **Tor mode (fail-closed):** Auto-detects local Tor (`127.0.0.1:9050` / `9150`) for non-loopback hosts, rejects `.onion` without Tor, rejects `socks5://` (remote DNS `socks5h://` only), and never falls back to direct connections.
  ```sh
  nulldrop send file.bin --tor --host http://<your-relay>.onion
  ```

</details>

<details>
<summary>Threat model &amp; what NullDrop does / does not protect</summary>

- **Protects (A1 & A2):** File contents, filenames (v2), and decryption keys never reach the relay. The relay stores only hashed drop IDs, padded ciphertext chunks, and minimal lifecycle state until deletion.
- **Does not solve (A3):** A global passive observer watching both sender and receiver can correlate traffic timing. Tor raises the cost of correlation, but does not solve it.
- **Boundaries:** Not a messaging app or backup service; relay deletion is unlink-based (SSD/CoW media remnants are out of scope). Hosted operators can optionally issue single-use Ed25519 licenses via the in-browser **Admin** tab or `nulldrop license`.

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) and [`SECURITY.md`](SECURITY.md) for the complete threat model and disclosure policy.

</details>

---

## Documentation

| Guide | Normative Specs & Engineering |
|---|---|
| [`docs/INSTALL.md`](docs/INSTALL.md) — Install, CLI reference & env vars | [`docs/FORMAT.md`](docs/FORMAT.md) — Wire format v1/v2, PURB & allowlists |
| [`docs/FAQ.md`](docs/FAQ.md) — Common questions & troubleshooting | [`docs/API.md`](docs/API.md) — Relay HTTP API & batch endpoints |
| [`docs/HOSTED.md`](docs/HOSTED.md) — Production & `.onion` hosting | [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — Adversaries A1–A4 |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) — Admin panel & licenses | [`docs/ABUSE.md`](docs/ABUSE.md) — PoW & rate-limit design |
| [`docs/PAYMENTS.md`](docs/PAYMENTS.md) — Automated license vending (BTCPay / demo) | [`docs/HARDENING.md`](docs/HARDENING.md) — Fuzzing & load benchmarks |
| [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) | [`CHANGELOG.md`](CHANGELOG.md) — Release history |

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). Vendored browser QR encoder (`web/vendor/qrcodegen/`) is MIT licensed; self-hosted IBM Plex Sans and JetBrains Mono fonts are licensed under SIL OFL 1.1.
