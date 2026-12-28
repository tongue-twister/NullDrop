# NullDrop — Frequently Asked Questions & Troubleshooting

## Frequently Asked Questions

### 1. Why does the link stop working when I close my terminal or laptop?

By default, running `nulldrop` (foreground mode) runs the relay inside that
terminal session. Closing the terminal or shutting down the machine stops the
relay, so the share link becomes unreachable until the relay is started again
(and only if the drop has not expired yet).

- **Survive terminal close (until reboot):** `nulldrop start --background`
  (check with `nulldrop status`, stop with `nulldrop stop`).
- **Survive reboot (recommended for ongoing use):** `docker compose up -d relay`.

See [`docs/INSTALL.md`](INSTALL.md#hosting-modes) ("Hosting modes") for details.

### 2. Why does my link say "Link expired" even though I didn't download it?

There are two common reasons:

- **TTL expired:** Unclaimed drops expire after **48 hours** by default
  (`NULLDROP_UNCLAIMED_TTL_SECS=172800`), unless a longer TTL was configured or
  a paid license with longer retention was used.
- **Already claimed:** NullDrop links are one-time. If someone else opened the
  link and clicked **Download & decrypt** (or ran `nulldrop receive`), the drop
  was claimed and deleted.

Note: Link-preview bots (Signal, Slack, WhatsApp, etc.) **cannot** burn a drop
because claiming requires an explicit user click (`POST /v1/drops/:id/claim`).

### 3. Can the relay operator or my ISP see my file or filename?

No. File content, the encryption key (DEK), and the filename never reach the
relay. Your browser or CLI encrypts the file locally before upload, and the
decryption key lives only in the URL `#fragment`, which browsers and the CLI
never transmit in HTTP requests.

What the relay *can* see: opaque ciphertext, padded size, a random `drop_id`
(stored and logged only as a hash), timestamps, and your IP address (or Tor
exit node).

**Filename protection:** Wire format v2 (default since `v2.0.0`) encrypts the
filename and optional MIME type inside the AEAD stream rather than putting them
in the URL fragment — so `#p1.` password-protected links protect the filename
too. Pass `--no-name-in-url` (CLI) or check **Omit filename from encrypted
metadata** (web) to omit the filename from encrypted metadata in v2 (and to
omit `&n=` in legacy `--wire-format v1` links, where `&n=` in the URL fragment
is not password-protected).

### 4. I lost the password or forgot the `#...` part of the link. Can it be recovered?

No. NullDrop is zero-knowledge — the relay never sees or stores your decryption
key or password. A lost password or a link copied without its `#...` fragment
cannot be recovered; the sender will need to upload the file again.

### 5. Does a wrong password burn the one-time link?

No. For password-protected links (`#p1....`), the receiver unwraps the DEK
locally **before** sending `POST /v1/drops/:id/claim` to the relay. A wrong
password fails locally and leaves the drop claimable so you can retry with the
correct password.

### 6. Why does unlocking a password-protected link take 1–2 seconds?

Password-protected links derive the wrapping key with **Argon2id**
(`m = 64 MiB`, `t = 3`, `p = 4`). The 1–2 second delay is intentional: it makes
offline brute-force attacks against a leaked URL expensive.

### 7. Why do I get a Windows SmartScreen or macOS Gatekeeper warning?

NullDrop is open-source and the release binaries are **unsigned** (paid
code-signing certificates are not used). Always verify the binary's SHA-256
checksum against `SHA256SUMS.txt` from the same release first (see
[`docs/INSTALL.md`](INSTALL.md#verify-download)), then:

- **Windows:** Click **More info** → **Run anyway**.
- **macOS:** Remove the quarantine flag with
  `xattr -d com.apple.quarantine nulldrop-*` (or right-click → **Open**).

### 8. How do I send files larger than 100 MiB or 1 GB?

- **Self-hosted relay:** Raise the per-drop limit via `--max-drop-bytes` (e.g.,
  `nulldrop start --max-drop-bytes 10737418240` for 10 GiB) or
  `NULLDROP_MAX_DROP_BYTES`.
- **Hosted relay:** Use a paid single-use license with higher size and TTL
  limits (or configure `licensed_max_ttl_secs` in the web admin panel).
- **Client choice:** For multi-gigabyte files, use the **CLI**
  (`nulldrop send` / `nulldrop receive`). In the web client, v2 downloads
  buffer decrypted bytes into an in-memory Blob because the filename is
  encrypted inside chunk 0 and unknown until after claim; Chrome/Edge File
  System Access API streaming to disk applies only to legacy v1 links. Firefox
  and Tor Browser always buffer downloads in memory and warn above 500 MiB.

### 9. Does Tor make me completely anonymous?

Tor hides your IP address from the relay (and an `.onion` relay never sees a
client IP at all). However, a **global passive observer (A3)** who watches both
sender and receiver can still correlate traffic timing. Tor raises the cost of
correlation; it does not eliminate it. See
[`docs/THREAT_MODEL.md`](THREAT_MODEL.md#1-adversaries).

### 10. What happens if my upload or download drops halfway?

- **CLI:** Re-run the exact same `nulldrop send` or `nulldrop receive` command
  to resume from the last acknowledged chunk. Resume state is stored in
  `%LOCALAPPDATA%\NullDrop\state\` (Windows) or `~/.local/state/nulldrop/`
  (Linux/macOS) and deleted automatically on completion.
- **Web:** The browser client does not persist resume state (zero browser
  storage), so keep the tab open until the transfer finishes. For single-file
  uploads, a transient network drop pauses the upload in memory so you can
  click **Resume upload** (or wait for auto-resume when back online) without
  re-uploading earlier chunks; reloading or closing the tab discards progress.
  After claiming a drop, the grace window is **sliding** — each downloaded
  chunk extends the deadline up to `NULLDROP_MAX_CLAIM_SECS` (default 24h).

### 11. Can I send multiple files at once?

Yes. On the web, select up to **20 files** per batch; they upload sequentially
as independent drops (each gets its own share URL and decryption key). On the
CLI, `nulldrop send file1 file2 file3` uploads sequentially with no cap,
printing one share URL per line on stdout.

Each file becomes a separate drop and consumes one license — if a relay
requires licenses (`NULLDROP_REQUIRE_LICENSE=true`), multi-file sends are
disabled and you must send files one at a time with individual single-use
licenses. Multi-file batches on the web do not support pause/resume or
cross-reload resume; use the CLI if you need resume across restarts (see Q10).

### 12. Can I send a short secret (API key, password, note) without creating a file?

Yes. On the web UI, switch to the **Text** tab on Send, paste the content, and
upload — the receiver gets a **View as text** toggle for small UTF-8 files
(`< 1 MiB`) that displays the secret directly in a read-only textarea with a
Copy button without needing to open a saved file.

On the CLI, pipe content via stdin:

```sh
echo "api_key_here" | nulldrop send --stdin --host https://...
```

The receiving CLI can pipe decrypted plaintext directly to stdout:

```sh
nulldrop receive "<url>" -o - | jq
```

The default filename is `note.txt` on the web (`stdin.txt` on the CLI,
overridable with `--name`). In wire format v2 (default since `v2.0.0`), the
filename is stored inside encrypted AEAD metadata (and protected by the
password on `#p1.` links). Pass `--no-name-in-url` (CLI) or check **Omit
filename from encrypted metadata** (web) to omit the filename from encrypted
metadata in v2 (or to omit `&n=` when sending legacy `--wire-format v1` links,
where `&n=` in the URL fragment is not password-protected).

### 13. How do I generate a strong passphrase for a password-protected link?

The web UI includes a built-in Diceware passphrase generator based on the
**EFF Large Wordlist** (7,776 words, 4–6 words selectable; default 5 words =
~64.6 bits of entropy). Click **Generate strong passphrase** next to the
password field to populate the password input and view its entropy in bits.

On the CLI you can supply any passphrase you generate (e.g., from
`/usr/share/dict/words` or any diceware list) — NullDrop does not require a
specific generator.

---

## Troubleshooting

### `LICENSE_REQUIRED` (HTTP 401)
- **Cause:** The relay has `NULLDROP_REQUIRE_LICENSE=true` and no license was
  supplied.
- **Fix:** Obtain a single-use license from the relay operator (e.g., at
  `nulldrop.com`) or use a free/self-hosted relay. Pass `--license @license.txt`
  on the CLI or paste the `ndl1....` blob into the **License code** field in
  the web UI.

### `LICENSE_INVALID` / `LICENSE_EXPIRED` / `LICENSE_USED` / `LICENSE_NOT_YET_VALID` (HTTP 403)
- **Cause:** The license blob is truncated/corrupted, its signature does not
  match the relay's public key, its validity window has ended (or not started),
  or it was already redeemed.
- **Fix:** Verify you copied the entire `ndl1.<payload>.<sig>` string without
  whitespace or truncation. Each license is single-use — once used to create a
  drop, request a new one for the next upload. For `LICENSE_NOT_YET_VALID`,
  check your system clock.

### `DROP_TOO_LARGE` (HTTP 413) or HTML `413` from nginx
- **Cause:** The ciphertext exceeds the relay's `NULLDROP_MAX_DROP_BYTES` (or
  your license's `max_drop_bytes`), **or** an upstream nginx reverse proxy is
  enforcing its default `client_max_body_size 1m` against batched chunk
  requests (~4.2 MiB with default 64 chunks/batch).
- **Fix:** Raise `NULLDROP_MAX_DROP_BYTES` on the relay (or use a higher-tier
  license). If using nginx, set `client_max_body_size 10m;` in your server
  block (see [`docs/HOSTED.md`](HOSTED.md#nginx-reverse-proxy-optional)).

### `RATE_LIMITED` (HTTP 429)
- **Cause:** Too many drop creation/claim/challenge requests from the same IP.
- **Fix:** Wait the `Retry-After` duration (the CLI and web client retry
  automatically for short waits), or route through Tor to use a different exit
  node. Operators hosting an `.onion` hidden service should set
  `NULLDROP_DISABLE_IP_RATE_LIMIT=true` because all Tor requests arrive from
  `127.0.0.1`.

### `DROP_GONE` (HTTP 410) / `DROP_NOT_FOUND` (HTTP 404)
- **Cause:** The drop has already been claimed, was canceled, expired past its
  TTL, or the `drop_id` is mistyped.
- **Fix:** One-time links work only once. Ask the sender to create a new drop.

### `Missing decryption key in link fragment`
- **Cause:** The URL was copied or opened without the `#<key>` (or `#p1....`)
  fragment.
- **Fix:** Ask the sender for the complete share link including everything
  after `#`.

### `"Browser not supported"` in Tor Browser
- **Cause:** Tor Browser's **Safer** and **Safest** security levels disable
  WebAssembly, which NullDrop requires for client-side encryption/decryption.
- **Fix:** Switch Tor Browser's security level to **Standard** (JavaScript +
  WebAssembly enabled), or use the `nulldrop` CLI with `--tor-proxy
  socks5h://127.0.0.1:9150`.

### Port `8080` already in use
- **Cause:** Another process (or an already-running `nulldrop` instance) is
  bound to `127.0.0.1:8080`.
- **Fix:** Pass `--port 9000` (e.g., `nulldrop start --port 9000`) or set
  `NULLDROP_BIND=127.0.0.1:9000`. If a previous background relay is running,
  check with `nulldrop status` or stop it with `nulldrop stop`.

### Tor SOCKS5h proxy unreachable (CLI exit code `3`)
- **Cause:** Tor mode is active (`--tor`, `--tor-proxy`, or
  `NULLDROP_TOR_PROXY`), but no Tor SOCKS5h proxy is listening on the configured
  port (`9050` for system Tor daemon, `9150` for Tor Browser). Tor mode is
  fail-closed and never falls back to a direct connection.
- **Fix:** Start Tor Browser (`--tor-proxy socks5h://127.0.0.1:9150`) or the
  system Tor daemon (`--tor`, default `127.0.0.1:9050`).

### `"Tor not detected"` warning on CLI
- **Cause:** You connected to a non-loopback relay without Tor running on
  `127.0.0.1:9050` or `9150`. This warning is intentional so you know the relay
  can see your IP address.
- **Fix:** Start Tor to route automatically, or pass `--no-tor` to silence the
  warning when a direct connection is intentional.
