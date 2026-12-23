# Installing NullDrop

Pre-built archives for Windows, Linux, and macOS are attached to each
[GitHub Release](../../releases). Each archive contains:

- `nulldrop` / `nulldrop.exe` — CLI client
- `relay` / `relay.exe` — blind relay server
- `web/` — built browser client assets
- `start-relay.ps1` and `start-relay.sh` — local relay + browser launchers
- `LICENSE` and `README.txt`

---

## Windows

1. Download `nulldrop-1.0.1-windows-x64.zip` from [Releases](../../releases).
2. Extract it anywhere (for example `C:\Tools\NullDrop`).
3. **SmartScreen warning:** Because these open-source binaries are unsigned
   (no paid code-signing certificate), Windows SmartScreen will warn on first
   run. Click **More info** -> **Run anyway**.
4. Start the local relay and open the web UI at `http://localhost:8080`:
   ```powershell
   .\start-relay.ps1
   ```
5. Or use the CLI directly:
   ```powershell
   .\nulldrop.exe send file.txt --host http://127.0.0.1:8080
   .\nulldrop.exe receive <share-url> -o out.bin
   ```

---

## Linux

1. Download `nulldrop-1.0.1-linux-x64.tar.gz` from [Releases](../../releases).
2. Extract and enter the directory:
   ```sh
   tar xzf nulldrop-1.0.1-linux-x64.tar.gz
   cd nulldrop-1.0.1-linux-x64
   ```
3. Start the relay and open the browser:
   ```sh
   ./start-relay.sh
   ```
4. Or use the CLI directly:
   ```sh
   ./nulldrop send file.txt --host http://127.0.0.1:8080
   ./nulldrop receive <share-url> -o out.bin
   ```

---

## macOS

1. Download the archive for your architecture from [Releases](../../releases):
   - `nulldrop-1.0.1-macos-x64.tar.gz` for Intel Macs
   - `nulldrop-1.0.1-macos-arm64.tar.gz` for Apple Silicon (M1/M2/M3/M4)
2. Extract and enter the directory:
   ```sh
   tar xzf nulldrop-1.0.1-macos-*.tar.gz
   cd nulldrop-1.0.1-macos-*
   ```
3. **Gatekeeper warning:** macOS Gatekeeper blocks unsigned binaries downloaded
   from the internet on first run. Remove the quarantine attribute:
   ```sh
   xattr -d com.apple.quarantine nulldrop relay
   ```
   (Alternatively, right-click the binary in Finder and choose **Open** the first
   time.)
4. Start the relay and open the browser:
   ```sh
   ./start-relay.sh
   ```
5. Or use the CLI directly:
   ```sh
   ./nulldrop send file.txt --host http://127.0.0.1:8080
   ./nulldrop receive <share-url> -o out.bin
   ```

---

## Verify your download

Download `SHA256SUMS.txt` from the same [GitHub Release](../../releases) and
verify the archive before extracting:

- **Windows (PowerShell):**
  ```powershell
  Get-FileHash nulldrop-1.0.1-windows-x64.zip -Algorithm SHA256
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

---

## Docker

```sh
docker build -t nulldrop-relay:dev .
docker compose up -d relay
# Open http://localhost:8080 in a browser
```

For Tor v3 `.onion` hidden-service hosting:

```sh
docker compose --profile tor up -d
docker compose --profile tor logs tor | grep -i hostname
```

---

## From source

```sh
cargo build -p nulldrop-cli --release
cargo build -p nulldrop-relay --release
```

Building the web client from source requires `wasm-pack` (`0.13.1`) and Node 22;
see [`README.md`](../README.md) and [`web/README.md`](../web/README.md).
