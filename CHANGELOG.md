# Changelog

All notable changes to NullDrop are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.9.0] - 2027-01-02

*No new dependencies; `Cargo.lock` workspace version bump only.*

### Added
- **Sender Burn / Revoke Now (Web UI & CLI):** Added a 2-step `#revoke-drop-btn` on the Web UI receipt screen (5s confirm auto-reset; calls `DELETE /v1/drops/:id`, immediately wipes link/QR DOM, and disables action buttons) and `nulldrop revoke <url-or-id> [--yes]` in the CLI (strips `#fragment` locally per Rule 8 and cleans local resume state).
- **Mobile Native Share:** Added `#share-url-btn` on the Web UI receipt screen using `navigator.share`, displayed only on browsers that support the Web Share API.
- **CLI Folder Send & `--copy`:** `nulldrop send ./folder` now recursively bundles directories (strictly refusing symlinks via `symlink_metadata`, enforcing max depth 32 and empty-dir checks, with deterministic sorting and collision-safe flattened filenames per ADR-005); `nulldrop send --copy` pipes the share URL via `stdin` (never `argv`) to the native OS clipboard tool (`clip.exe`, `pbcopy`, `wl-copy`/`xclip`/`xsel`) with a non-fatal warning if unavailable.
- **Public Epoch Transparency & Live Status (`GET /v1/status`):** Added unauthenticated zero-PII `GET /v1/status` (`Control` rate limit) returning relay version, uptime, blind-credit status, and active monthly RSA-2048 epoch `spki_sha256` fingerprints, paired with a Paper Manifest `Status & Transparency` footer modal across all 7 languages.

## [2.8.1] - 2027-01-02

*No new dependencies; `Cargo.lock` workspace version bump only.*

### Added
- **Post-mint Web UI success screen (`#payment-step-mint-done`):** after minting blind-signed quota credits, the payment modal now displays the loaded GiB quota summary (`"X.X GiB loaded and ready to use — no pasting needed."`), the backup passbook filename saved to Downloads with a drag-to-restore hint, a 1-click opt-in `"Remember quota in this browser"` toggle (synced bidirectionally with the Send bar checkbox, default OFF), a `"Download backup again"` action, and `"Start uploading →"` across all 7 languages (`en`, `zh`, `hi`, `es`, `fr`, `de`, `hu`).
- **CLI post-mint wallet tip:** `nulldrop credits buy` and `nulldrop credits claim` now print a concise tip reminding users that `nulldrop send <file> --credits` auto-loads the wallet or that the `.ndcredits` file can be dragged onto the Web UI.
- **Local same-origin dev preview script (`scripts/dev-payments.ps1`):** loopback-only Windows PowerShell 5.1 helper (`127.0.0.1:8085`) proxying `/buy*` to `vending serve` (`127.0.0.1:8090`) and `/*` to `relay serve` (`127.0.0.1:8080`) with automatic demo Ed25519 keygen and clean process shutdown.

### Fixed
- **Demo vending `Payment Settled` page:** blind-credit orders now display clear blind-credit minting instructions (`"Close this tab and switch back to your original NullDrop tab (or terminal) to mint your quota credits."`) instead of single-use license copy and a second-tab `Return to NullDrop` button.

## [2.8.0] - 2027-01-02

*No new dependencies; removed unused `tracing-subscriber` edge from `nulldrop-vending` + internal workspace version bump only.*

### Changed
- **256 MiB (`0.25 GiB`) blind quota credits:** switched `CREDIT_UNIT_BYTES` from `1 GiB` to `256 MiB` (`268_435_456` bytes) across relay, CLI, vending, and web client so sub-GiB uploads no longer waste a full `1 GiB` credit (e.g., a `500 MB` upload on a `5.0 GiB` pack uses `0.5 GiB`, leaving `4.5 GiB`). Default vending tiers now mint `20` (Plus `5 GiB`), `100` (Pro `25 GiB`), `400` (Vault `100 GiB`), and `1,200` (Enterprise `300 GiB`) blind credits, with `MAX_TIER_CREDITS = 1_600`, `MAX_MINT_BODY_BYTES = 640 KiB`, `MAX_CREDITS_PER_REQUEST = 64`, and `MAX_CREDITS_BODY_BYTES = 48 KiB`.
- **Simplified Web Send UX:** consolidated the Send card into a single compact GiB Quota bar (`Buy quota`, `Load`, contextual `Download`/`Save`/`Clear`), removed the duplicate `#buy-license-btn`, moved paste/legacy `ndl1.` input into a collapsed `<details>` disclosure with smart `ndc1.`/`ndl1.` detection, and moved the Diceware passphrase generator button inline inside the password row across all 7 languages (`en`, `zh`, `hi`, `es`, `fr`, `de`, `hu`).
- **`.ndcredits` drag-and-drop:** dropping a `.ndcredits` file onto the Send dropzone or window loads it directly into the passbook instead of staging it for encrypted upload.
- **Opt-in browser passbook auto-load:** added an unchecked-by-default `"Remember quota in this browser"` checkbox storing only validated unspent `ndc1.` tokens under the single `localStorage` key `"nulldrop_passbook_v1"` (zero browser storage on default visit; deleted immediately on uncheck, Clear, or 0 balance).
- **CLI & Vending polish:** `nulldrop credits buy` resolves relative `checkout_url` paths against `--vending-url` so printed URLs are directly clickable; `nulldrop credits balance` displays both GiB and credit counts; removed unused `tracing-subscriber` dependency from `crates/vending/Cargo.toml`.

## [2.7.0] - 2027-01-01

### Added
- **RFC 9474 Blind-Signed Fungible Quota Credits (`ndc1.`, Phase 25A & 25B):**
  - Built on the `v2.6.3` PURB wire-size headroom fix so buyers can spend purchased
    1 GiB quota credits across multiple independent drops with full A2 & A4
    cryptographic unlinkability.
  - **Vending Blind Signer (`crates/vending`):** Added monthly RSA-2048
    (`e = 65537`, 90-day validity, 7-day pre-generation) epoch key management in
    `{data_dir}/epochs/YYYY-MM.pem` (`0600`), Ed25519-signed `EpochKeyCert`
    (`ndec1.`), `GET /buy/epochs`, and idempotent `POST /buy/orders/:invoice_id/mint`
    using `blind-rsa-signatures 0.19` (`RSABSSA-SHA384-PSS-Randomized`;
    human-approved addition to `docs/FORMAT.md §9`, workspace `rust-version = "1.88"`,
    0 RustSec advisories).
  - **Relay Credit Verifier & Pay-As-You-Stream (`crates/relay`):** Added strict
    294 B SPKI → 270 B PKCS#1 RSA-2048 verification via existing `ring 0.17`
    (zero new relay crates), SQLite `epoch_keys` pinning (`GET /v1/credits/epochs`,
    `DELETE /admin/epochs/:kid`), `credits_*` capability fields in
    `GET /v1/capabilities`, `credits`/`epoch_cert` support on `POST /v1/drops`
    (`1` credit/GiB for `<= 30d`, `2` credits/GiB for `31–90d`), atomic
    `POST /v1/drops/:id/credits` streaming attachment, `used_credits` nullifier
    tracking (no `drop_db_key`), and ephemeral `drop_credit_acks` purged on
    drop finalization or deletion.
  - **Pure-TS Web Client (`web/`):** Added `web/src/blind_rsa.ts` implementing
    `RSABSSA-SHA384-PSS-Randomized` (`BigInt` + WebCrypto `SHA-384` / `RSA-PSS`,
    zero new npm packages), relay/vending epoch `spki_sha256` cross-check,
    explicit-click minting (`#payment-step-mint`, `#buy-claim=` safe), in-memory
    `.ndcredits` passbook (`file`, paste, optional Chromium File System Access
    in-place save, zero browser storage per Rule 7), upfront balance check,
    pay-as-you-stream GiB attachment, `beforeunload` unsaved-credits guard,
    non-probing `403 CREDIT_USED` halt, and 7-language i18n parity
    (`EN`/`ZH`/`HI`/`ES`/`FR`/`DE`/`HU`).
  - **CLI Client (`crates/cli`):** Added pure-safe-Rust (`#![forbid(unsafe_code)]`,
    `ring` + `sha2`) RFC 9474 blinding/unblinding (zero new CLI crates),
    `nulldrop credits buy`, `nulldrop credits claim` (`--secret-stdin`),
    `nulldrop credits balance` (offline), and `nulldrop send --credits` /
    `--credits-file` with pay-as-you-stream GiB attachment, `0600` `.ndcredits`
    wallet + `PendingMintState` + crash-safe `UploadState` `in_flight_credits`
    resume, non-probing `403 CREDIT_USED` halt, and strict Rule 9 SOCKS5h Tor
    routing across both relay and vending URLs.
  - **Docs & Harness:** Updated `docs/FORMAT.md §9`, `docs/THREAT_MODEL.md §1.5`,
    `docs/API.md`, and `docs/PAYMENTS.md`; added `harness/phase-25-blind-credits.md`.

### Changed
- **Monotonic Credit Pack Pricing (`crates/vending`):** Updated default packs to
  monotonic per-credit pricing — `Plus` (5 credits / €1 / 7d), `Pro` (25 credits /
  €3 / 30d), `Vault` (100 credits / €10 / 90d), and `Enterprise` (300 credits /
  €30 / 90d) — eliminating multi-pack arbitrage while preserving €1/€3/€10/€30
  tiers.

## [2.6.3] - 2027-01-01

### Fixed
- **PURB wire-size headroom on exact tier boundaries (`crates/vending`, `web/`):**
  - Added `exact_purb_wire_v2()` in `crates/vending/src/config.rs` so default
    paid tiers (`5 / 25 / 50 / 100 GiB`) include exact v2 PURB + 4 KiB metadata
    headroom (`5_402_263_552`, `26_977_763_328`, `53_955_526_656`,
    `107_911_053_312` bytes), ensuring an exact-boundary upload never trips
    `413 DROP_TOO_LARGE`.
  - Added `estimateV2WireBytes()` in `web/src/main.ts` so `#send-upgrade-banner`
    and `recommendTierForSize()` compare estimated v2 PURB wire bytes against
    relay/tier caps (staging an exact `100 MiB` file on a `100 MiB` free relay
    now shows the upgrade banner immediately).
  - Aligned `PaymentOrderData` in `web/src/api.ts` with optional `invoice_id`
    and `expires_at` fields returned by `crates/vending`.
- **Web header cleanup (`web/`):**
  - Removed the redundant `#relay-status` host label and status pixel from the
    header (`b31a57d`).
- Zero new third-party crates; `Cargo.lock` contains only internal `nulldrop-*`
  workspace bumps (`2.6.2 -> 2.6.3`).

## [2.6.2] - 2027-01-01

### Changed
- **Paper Manifest styling for standalone `/buy` pages (`crates/vending`):**
  - Added static `GET /buy/styles.css` matching NullDrop's Light & Dark Paper
    Manifest tokens (`style-src 'self'`, `script-src 'none'`, zero inline
    styles) with the 3A Faceted Sealed Drop header, responsive 2-column tier
    grid, styled demo checkout confirmation, and monospace `<textarea readonly>`
    license output.
- **Dependency & toolchain updates:**
  - Updated `tokio` to `1.55.1` (`#6`) and `Dockerfile` builder image to
    `rust:1.101.0-bookworm` (`#7`).

## [2.6.1] - 2027-01-01

### Fixed
- **Single-binary `NULLDROP_PAYMENT_URL` & `--payment-url` (`crates/relay`, `crates/cli`):**
  - `load_config_with_file()` (used by `nulldrop relay serve` and `nulldrop start`)
    now reads `NULLDROP_PAYMENT_URL` from the environment and accepts the new
    `--payment-url <URL>` CLI flag (also forwarded by `nulldrop start --background`).
- **Standalone zero-JS `/buy` checkout landing page (`crates/vending`):**
  - Added `GET /buy` (and `/buy/`) rendering a zero-JS, strict-CSP
    (`script-src 'none'; style-src 'none'`) HTML tier selector, plus
    `POST /buy/checkout-form` (rate-limited, 4 KiB body cap, 10s timeout)
    returning `303 See Other` to `/buy/demo-checkout/<id>` (demo) or the
    validated BTCPay `checkout_url` (btcpay).
  - Updated `POST /buy/demo-settle/<id>` to render the minted single-use
    `ndl1.` license blob in a readonly `<textarea>` with a link back to
    `public_url` so standalone local demo users can copy/paste the license
    without a reverse proxy.
- **Windows NTFS atomic save retry (`crates/relay`):**
  - Retries transient `PermissionDenied` (`os error 5`) in `save_relay_file`
    on Windows with bounded backoff.
- No new dependencies; `Cargo.lock` workspace version bump only (`2.6.0 -> 2.6.1`).

## [2.6.0] - 2027-01-01

### Added
- **Isolated Payment & License Vending (`crates/vending`, `nulldrop vending serve`):**
  - New workspace crate `nulldrop-vending` (`#![forbid(unsafe_code)]`) compiled
    into the single `nulldrop` binary under `nulldrop vending serve`, keeping
    `privkey.pem`, payment credentials, and `vending.db` strictly isolated from
    the blind relay (which holds `pubkey.txt` only).
  - Production **BTCPay Server** Greenfield API integration with strict
    verify-before-parse `BTCPay-Sig` HMAC-SHA256 webhooks (`ring::hmac::verify`),
    disabled redirects/env-proxies, `checkoutLink` origin validation, atomic
    idempotent settlement (`TransactionBehavior::Immediate`), constant-time
    Bearer `claim_secret` polling (`subtle::ConstantTimeEq`), and automatic
    24-hour order purging.
  - Opt-in loopback-only `demo` provider (`NULLDROP_VENDING_PROVIDER=demo`) for
    instant local end-to-end testing (hard-refuses non-loopback binds).
  - Configurable tier catalog via `--tiers-file` / `NULLDROP_VENDING_TIERS_FILE`
    defaulting to Plus (€1 / 5 GiB / 7d), Pro (€3 / 25 GiB / 30d), Vault
    (€10 / 50 GiB / 90d), and Enterprise (€30 / 100 GiB / 90d).
- **Relay Payment Advertisement (`crates/relay`):**
  - Added `NULLDROP_PAYMENT_URL` with strict validation (allows `/buy`-style
    relative paths, `https://`, and loopback `http://`; rejects `//`, `..`,
    `?`, `#`, `\`, `javascript:`, `data:`, and non-loopback `http://`).
  - `/v1/capabilities` now advertises `payment_enabled` and `payment_url` when
    both `NULLDROP_LICENSE_PUBKEY` and `NULLDROP_PAYMENT_URL` are configured.
- **Web UI Payment Modal & Smart Upgrade UX (`web/`):**
  - Paper Manifest `#payment-modal` (tier selection, checkout link, live
    polling, one-click license auto-fill & copy), header `#header-upgrade-btn`,
    license-section `#buy-license-btn`, and smart `#send-upgrade-banner`
    recommending the smallest fitting tier when staged files exceed the free
    limit — all hidden when `payment_enabled: false` and localized across all 7
    languages (`EN`/`ZH`/`HI`/`ES`/`FR`/`DE`/`HU`).
  - `#buy-claim=<invoice_id>.<claim_secret>` fragment stripped immediately on
    load via `history.replaceState` with zero browser storage (Rule 7) and
    unchanged strict CSP (`connect-src 'self'`).
- **Docker & Operator Docs:**
  - Added hardened `vending` service to `docker-compose.yml` under
    `profiles: ["payments"]` (`read_only: true`, `cap_drop: [ALL]`,
    `no-new-privileges:true`).
  - Added `docs/PAYMENTS.md` and `harness/phase-24-payments.md`; updated
    `docs/HOSTED.md` and `docs/API.md`.
- Zero new third-party Rust crates or npm packages (`Cargo.lock` adds only
  internal workspace member `nulldrop-vending`; `web/package-lock.json`
  untouched).

## [2.5.0] - 2026-12-30

### Added
- **Unified Brand Identity & Windows `.exe` Icon:**
  - Pure-vector **3A Faceted Sealed Drop** polygonal SVG emblem in
    `web/src/assets/{logo,favicon}.svg`, inline `<svg class="brand-mark">` in
    the web header, and adaptive Light/Dark vertical lockups in
    `docs/assets/logo-{light,dark}.svg`.
  - Multi-resolution `crates/cli/assets/nulldrop.ico` (`16–256px` RGBA
    PNG-in-ICO) + `nulldrop.rc` embedded via MSVC `rc.exe` in
    `crates/cli/build.rs` (zero new crates; graceful no-op if `rc.exe` absent).
- **7-Language Web Localization (`EN`, `ZH`, `HI`, `ES`, `FR`, `DE`, `HU`):**
  - Added Simplified Chinese (`zh`), Hindi (`hi`), Spanish (`es`), French (`fr`),
    and German (`de`) alongside English and Hungarian with 100% compile-time
    and unit-test key parity (`Record<MessageKey, string>`), in-memory
    `navigator.language` prefix auto-detection, and compact header
    `<select id="lang-select">` (zero browser storage, zero `320×568` overflow).
- Phase 23 acceptance checklist in `harness/phase-23-brand-i18n.md`.

### Changed
- **Web UI Polish (`web/`):**
  - Simplified EFF Diceware generator to a single 5-word (~65-bit entropy)
    `#diceware-generate-btn` button (removed `#diceware-words-select` dropdown).
  - Fixed receipt button and QR card layout: framed `#qr-wrap` as a horizontal
    `.qr-card` with `"Scan to open on mobile"` hint and moved `#send-another-btn`
    to a dedicated left-aligned `.upload-result__footer` hairline bar.
  - Updated `--font-ui` stack to `'IBM Plex Sans', system-ui, -apple-system, sans-serif`
    for crisp CJK and Devanagari rendering without bundling multi-MB fonts.
- **GitHub Landing Page (`README.md`) & Screenshots:**
  - Overhauled `README.md` into a scannable landing page with centered adaptive
    Light/Dark 3A hero lockup, refreshed Wave 23A screenshots
    (`docs/screenshots/`), 6-row feature table, 3-step Quick Start, and
    `<details>` verification/Tor/threat-model drawers.
- Zero new Rust crates or npm packages; `Cargo.lock` and `web/package-lock.json`
  untouched.

## [2.4.0] - 2026-12-30

### Added
- **Web UI & UX Polish (`web/`):**
  - Strictly in-memory light/dark `#theme-toggle` (`html[data-theme]`, overriding
    `prefers-color-scheme`, zero browser storage / cookies per Rule 7) plus
    `--ok-tint` and `--warn-tint` Paper Manifest tokens.
  - Full-window drag-and-drop overlay (`#window-drop-overlay`), focus-guarded
    `Ctrl+V`/`Cmd+V` paste-to-send (synthesizing `clipboard-image.<ext>` for
    unnamed clipboard images), and `Ctrl/Cmd+Enter` submit shortcuts from
    `#secret-textarea` and `#send-password`.
  - `#file-add-more-btn` (merges up to 20 files), `#file-clear-all-btn`, live
    `#text-counter` character/byte readout, upgraded `#drop-zone` with static
    inline SVG icon and paste/bundle hint.
  - Pause-aware throughput & ETA tracking (`createThroughputTracker` +
    `formatEta`), `#upload-engine-badge` / `#download-engine-badge` showing
    `WebCrypto AES-256-GCM` vs `WASM AES-256-GCM`, ARIA `progressbar`
    attributes, and CSS-only `#receive-kdf-progress` indeterminate bar during
    `#p1.` Argon2id unwrap (respecting `prefers-reduced-motion`).
  - `#copy-cli-btn` (`buildCliReceiveCommand` with POSIX single-quote escaping,
    never embedding passwords), `.btn--copied` confirmation state, `--warn`
    accent styling on `#send-password-warning`, and 30s live `#receipt-expires`
    countdown.
  - Local-only same-origin `#receive-link-form` in the Receive tab (immediate
    input clear, fragment stripped via `history.replaceState`, click-gated
    `/claim`, cross-origin rejection), post-receive `#receive-send-another-btn`,
    per-row `"Saved"` badge in `#bundle-manifest`, and `#text-preview` top
    copy toolbar.
  - Full EN/HU i18n parity, restored `.input:focus-visible` keyboard focus
    rings, standardized `aria-current="page"` nav tabs, eliminated duplicate
    Tab stop on `#file-input`, and mobile touch targets with zero horizontal
    overflow at `320x568` and `375x667`.
- Phase 22 acceptance checklist in `harness/phase-22-web-ux.md` and unit/E2E
  coverage in `web/tests/unit/web.test.mjs` and `web/tests/e2e/nulldrop.spec.ts`.
- Zero new npm or Rust dependencies; `Cargo.lock` and `web/package-lock.json`
  untouched.

## [2.3.1] - 2026-12-30

### Security
- **Relay hardening (`crates/relay`):**
  - Pre-check drop existence, `uploading` state, and chunk contiguity in SQLite
    before buffering request bodies (`put_chunk`, `put_chunk_batch`); bound
    batch body limit by requested `count` and wrap body reads in a 60s timeout.
  - Rate-limit non-loopback and failed `/admin/*` authentication attempts
    (`BucketKind::Control`); expand `has_proxy_headers` (`Via`,
    `X-Forwarded-Proto`, `X-Forwarded-Host`, `CF-Connecting-IP`,
    `True-Client-IP`); reject duplicate `Origin`/`Host`,
    `Sec-Fetch-Site: cross-site`, and non-`application/json` `POST /admin/*`.
  - Write `privkey.pem` atomically (`create_new` + `0600` + `sync_all` +
    `rename`) and serialize `admin_keygen`/`admin_config` via an async mutex.
  - Switch `get_chunk`/`get_chunk_batch` to `TransactionBehavior::Immediate`;
    make `sweep_expired` conditionally delete (`AND expires_at <= ?2`) before
    unlinking blobs; cap active `pow_challenges` at `10,000`; clean orphan
    blobs on `Store::open`; clamp `claim_drop` grace by `max_claim_secs`.
  - Add `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and
    `X-Frame-Options: DENY` to `/v1/*`, `/admin/*`, and web responses.
- **Crypto & License hardening (`crates/crypto`, `crates/license`, `docs/FORMAT.md §7`):**
  - Advance past the 16-byte inter-chunk PURB dead zone via
    `next_purb_bucket(bucket + 1)` instead of falling back to `pad_len = 0`
    (`docs/FORMAT.md §7`).
  - Mark `StreamOpener::done` only after final length/metadata validation;
    expose `WasmStreamOpener::isPoisoned()`; wrap internal `prefix_bytes`,
    `metadata_bytes`, and owned secret WASM inputs in `Zeroizing`.
  - Enforce `MAX_LICENSE_BLOB_LEN = 4096` at entry of `verify_blob` and
    `parse_blob_unverified`; prefer strict PKCS#8 v2 parsing (`from_pkcs8`)
    with sign+verify self-check on v1 fallback; return `Zeroizing` buffers from
    `pem_to_der` and `der_to_pem`.
- **CLI hardening (`crates/cli`):**
  - Strictly validate host/port in `normalize_base_host` (reject `@` userinfo
    and empty/zero/non-numeric ports) + defense-in-depth `extract_host_from_authority`
    so `http://example.onion:` can never bypass Rule 9 Tor policy.
  - Clamp `relay_max_batch` to `256`; reject `chunk_count == 0 || > u32::MAX`
    after `POST /claim` and on `DownloadState` load.
  - Strip C0/C1 control chars and Unicode bidi overrides and trim stem spaces
    before Windows reserved-name checks in `sanitize_filename`.
  - Pass `O_NOFOLLOW` on Unix (via existing `nix` `"fs"` feature, zero new
    crates) for owner-only/`.part`/state/PID/privkey/`relay.log` files; use
    `create_new(true)` for atomic temp files; check `symlink_metadata` instead
    of `.exists()`.
  - Unlink `UploadState` on `cancel` `404`/`410` and on early upload I/O/resume
    failures.
- **Web client hardening (`web/`):**
  - Mirror Rust C1/bidi/reserved-stem filename sanitization; validate integer
    PoW difficulty `0..=28` with a 120s worker timeout; zeroize `plaintextParts`,
    `bundleChunks`, `previewChunks`, and merged preview buffers after use and in
    `receiveFile()` `finally`.
  - Replace `window.prompt` admin token dialog with an inline
    `<input type="password" autocomplete="off">` form, **Lock / Clear token**
    button, and automatic token clear on tab leave (Rule 7 compliant).
  - Remove duplicate `onLangChangeCallbacks` event listeners and update stale
    v1 filename labels.
- **CI, Supply-Chain & Deployment hardening:**
  - Pin every external GitHub Action in `.github/workflows/` to a 40-char
    commit SHA with least-privilege `permissions:`; add `cargo fmt --check`,
    `cargo audit`, WASM feature tests, web unit tests, and Linux Playwright E2E
    to `ci.yml`; add weekly `.github/workflows/audit.yml`; run tests before
    signing and remove mutable `target/` cache in `release.yml`; switch Cosign
    to self-contained `--bundle` (`.sigstore.json`).
  - Pin `Dockerfile` base images by multi-arch `@sha256:` digests and verify
    `wasm-pack` SHA-256 over TLS 1.2+; harden `docker-compose.yml`
    (`127.0.0.1:8080:8080`, `cap_drop: [ALL]`, `no-new-privileges:true`,
    read-only `tor` with `tmpfs: [/tmp]`) and `docs/HOSTED.md` systemd + nginx
    recipes.
- No new dependencies; `Cargo.lock` and `web/package-lock.json` untouched.

### Added
- Expanded deterministic fuzzing in `crates/crypto/tests/fuzz.rs` and
  `crates/cli/tests/fuzz.rs`, plus 9 relay hardening regression tests in
  `crates/relay/tests/hardening.rs` and unit tests in `web/tests/unit/web.test.mjs`.
- `.github/dependabot.yml`, `SECURITY.md`, `CONTRIBUTING.md`, GitHub issue/PR
  templates, and `harness/phase-21-hardening.md`.

### Changed
- Moved `RELEASE_NOTES_v1.0.0.md` to `docs/archive/RELEASE_NOTES_v1.0.0.md`.
- Refreshed `README.md` (badges, v2/v2.1 bundles, IBM Plex Sans attribution,
  Cosign `--bundle`, `--ignore-missing` checksums), `docs/FAQ.md` (Q11 bundles),
  `docs/ABUSE.md` (48h unclaimed TTL default), `docs/INSTALL.md`, and
  `docs/HARDENING.md`.

## [2.3.0] - 2026-12-29

### Added
- Pipelined CLI batching (`crates/cli/src/commands.rs`) using stdlib
  `std::thread::scope` + bounded `std::sync::mpsc::sync_channel(1)`:
  - Batched uploads overlap reading & AES-256-GCM sealing of batch `N+1` with
    HTTP `PUT` of batch `N` (bypassed for `batch_size <= 1`, `<= 1` remaining
    batch, and the first resumed batch).
  - Batched downloads overlap HTTP `GET` of batch `N+1` with decrypting,
    hashing, and writing batch `N` (bypassed for `batch_size <= 1` or `<= 1`
    remaining batch).
- Integration tests in `crates/cli/tests/batch_transfer.rs` covering
  multi-batch (`>= 4` batches) pipelined v2 single-file and bundle round-trips,
  mid-pipeline fault-injected TCP proxy resume, `--no-resume` cleanup,
  mid-pipeline tampered chunk cleanup, and mid-pipeline source truncation
  DEK state unlink.

### Changed
- `Dockerfile` and `docs/INSTALL.md`: aligned Rust base image with CI's pinned
  `rust:1.100.1-bookworm`.

### Security
- Extra in-flight RAM strictly bounded to up to 2 extra batches (~8.4 MiB);
  `web/package-lock.json` untouched. No new dependencies; `Cargo.lock`
  workspace version bump only.
- Preserves Rule 1 (`Zeroizing` plaintext slice buffers; `UploadState` DEK
  unlinked on any unrecoverable producer or sender error), Rule 8 (all `0600`
  `.part` files unlinked and fetcher cancelled/joined on any `FormatError`,
  `404`/`410`, or `--no-resume` error), and Rule 9 (Tor `socks5h://`
  fail-closed).
- Zero changes to `crates/crypto/**`, `crates/relay/**`, `crates/license/**`,
  `web/**`, `docs/THREAT_MODEL.md`, or `docs/FORMAT.md`.

## [2.2.0] - 2026-12-29

### Added
- Hybrid WebCrypto AES-256-GCM hardware acceleration in the browser client
  (`web/src/crypto.ts`): delegates per-chunk `AES-256-GCM` encrypt/decrypt
  (with up to 64-chunk `Promise.all` batch concurrency) to native
  `crypto.subtle` while keeping 100% of STREAM framing, HKDF-SHA256, PURB
  padding, nonce construction, monotonicity, and v1/v2 metadata validation in
  `crates/crypto` (WASM).
- Automatic fallback to pure-WASM `sealNextChunk` / `openChunk` when
  `crypto.subtle` is unavailable (e.g., non-HTTPS `http://` LAN self-hosting).
- Split-step crypto primitives in `crates/crypto` (`derive_stream_key_from_preamble`,
  `PreparedSealChunk`, `StreamSealer::{preamble, prepare_next_chunk}`,
  `StreamOpener::{preamble, poison, prepare_open_chunk, finish_open_chunk}`)
  and corresponding `wasm-bindgen` exports.
- Node 22 unit tests verifying byte-for-byte KAT parity (`v01`–`v08`),
  WebCrypto ↔ WASM cross-interop, fail-closed opener poisoning, negative
  tamper/reorder/duplicate/truncation cases, and `forceWasm` fallback.

### Security
- `deriveStreamKey` returns raw stream key bytes transiently; `web/src/crypto.ts`
  immediately imports them into a non-extractable `CryptoKey`
  (`extractable: false`) and zeroizes the raw key buffer (`keyBytes.fill(0)`).
  Framed plaintext buffers are zeroized immediately after `encrypt`.
- `StreamOpener` is permanently poisoned on any authentication or framing error
  (including WebCrypto `OperationError` via `opener.poison()`), rejecting all
  subsequent calls with `FormatError::ChunkAuth`.
- Zero wire format, relay, or CLI changes; `crates/crypto/src/format.rs` and
  `web/package-lock.json` untouched. No new dependencies; `Cargo.lock`
  workspace version bump only.

## [2.1.0] - 2026-12-29

### Added
- Multi-file bundles (1 link, 1 drop, 1 single-use license) using wire format
  `v2` encrypted metadata (`{"kind":"bundle","files":[...]}`) and a raw
  concatenated payload (`file_0 || ... || file_{N-1}`) with zero new
  dependencies and zero relay changes (`docs/FORMAT.md §10.2`).
- CLI: `--separate` flag on `send` to opt into legacy independent per-file
  drops when sending multiple files; `ConcatReader` zero-copy streaming upload
  and bundle-aware upload/download resume; optional `bundle_files` field in
  `--json` output.
- CLI: `[package.metadata.binstall]` metadata in `crates/cli/Cargo.toml` for
  `cargo binstall nulldrop-cli`.
- Crypto WASM: `WasmStreamOpener::declared_len()` read-only getter for
  verifying bundle manifest total size against `original_len`.
- Web UI: multi-file bundle send (`2..=20` files streamed sequentially into
  `WasmStreamSealerV2`, compatible with a single license) and receive bundle
  manifest table with per-file **Download** and **Download all** buttons.

### Changed
- CLI `send` (with default `--wire-format v2`) and Web send now bundle `2+`
  files into a single drop by default instead of creating N separate drops.
- CLI `receive` extracts bundles into `./nulldrop-<drop_id_8>/` by default (or
  `-o <dir>`), refusing non-empty target directories without `--force` and
  rejecting `-o -`.
- `--no-name-in-url` / web omit-filename mode on bundles substitutes synthetic
  filenames (`file-01.bin`, `file-02.bin`, ...) inside encrypted metadata.

### Security
- Bundle metadata is strictly validated on both send and receive: `kind ==
  "bundle"`, non-empty `files`, `size >= 0`, checked `sum(size) ==
  original_len`, flat `sanitize_filename` per entry, case-insensitive
  duplicate rejection (`to_ascii_lowercase()`), and 4 KiB cap checked before
  drop creation.
- CLI bundle extraction streams every file to an owner-only (`0600`) `.part`
  file, renames all files only after `final_flag = 1` authenticates, and
  unlinks all `.part` files (plus any newly created directory) on any
  `FormatError`.
- Web bundle manifest renders all filenames via `.textContent` only (no
  `innerHTML`, zero browser storage).
- Wire format version (`0x02`), `crates/crypto/src/format.rs`, `crates/relay/`,
  `crates/license/`, `docs/FORMAT.md §9`, and `web/package-lock.json`
  untouched. No new dependencies; `Cargo.lock` workspace version bump only.

## [2.0.0] - 2026-12-27

### Added
- Wire format v2: encrypted metadata (filename + optional MIME) inside the
  AEAD stream. `&n=` URL fragment parameter is deprecated for v2 senders
  (still accepted by v2 receivers for v1 backward compatibility).
- HKDF info v2 = `"nulldrop/v2/segment"` (domain separation from v1).
- Crypto: `StreamSealerV2`, `StreamOpener` v1/v2 auto-detect with
  `metadataJson()`, and `metadata` module (`seal_stream_v2`,
  `open_stream_v2`, `open_stream_auto`).
- CLI: `--wire-format <v1|v2>` flag on `send` (default `v2`).
- KAT vectors `v05`–`v08` (v2 streams with encrypted metadata).
- Password-protected v2 drops now protect the filename too.

### Changed
- `send` defaults to wire format v2 (no `&n=` in URL fragment).
- `--no-name-in-url` in v2 omits filename from encrypted metadata (empty
  metadata).
- CLI `receive` resolves the target filename after chunk 0 decrypts v2
  metadata; the file-exists check runs after claim with a clear message.
- Web v2 downloads use Blob download (`a.download` from decrypted metadata;
  FSA picker is unavailable for v2 since filename is unknown before claim).
- CLI `UploadState` / `DownloadState` gain `wire_version` and metadata
  fields for v2-aware resume.

### Security
- Wire format v2: filename and MIME type now live inside AEAD ciphertext,
  closing the `&n=` URL-fragment filename leak (including on `#p1.`
  password-protected links).
- Decrypted metadata is treated as untrusted input: 4 KiB cap and UTF-8
  validation in `nulldrop-crypto`, JSON parsing and `sanitize_filename` in
  CLI and Web.
- Backward compatibility: v1 streams remain readable indefinitely by v2
  receivers; v1 receivers on v2 streams fail cleanly at the version check.
- No new dependencies; `Cargo.lock` workspace version bump only.

## [1.14.1] - 2026-12-27

### Added
- Sigstore cosign keyless signing for release binaries (`.sig`
  files published alongside binaries).
- GitHub native SLSA provenance attestations via
  `actions/attest-build-provenance` (verifiable with
  `gh attestation verify`).
- "Verify release signatures" section in `README.md`.
- Verification steps in `docs/INSTALL.md`.

### Fixed
- Rust 1.100+ clippy lints: `manual_checked_ops` in
  `crates/relay/src/pow.rs` (`checked_div` fix), `result_large_err`
  in `crates/cli/src/http.rs` (`Box<ureq::Error>`). No functional
  change.
- Flaky macOS test `batch_first_attempt_409_not_treated_as_success`
  made deterministic.
- Windows CI background test hang — added explicit timeout.
  (No production code change.)

### Security
- No crypto changes, no wire format changes, no relay changes.
- Release binaries are now verifiably built by NullDrop's CI
  workflow (Sigstore identity = GitHub Actions OIDC token of this
  repo's `release.yml`).
- No new dependencies; `Cargo.lock` workspace version bump only.

## [1.14.0] - 2026-12-27

### Added
- Web UI: **Text** send mode — paste a secret into a textarea and encrypt it as
  a drop (same v1 wire format). Default filename `note.txt` (editable). Receive
  side shows a **View as text** toggle for small UTF-8 files (`< 1 MiB`) that
  displays content in a read-only textarea with a Copy button.
- Web UI: Diceware passphrase generator (EFF Large Wordlist, 7,776 words, 4/5/6
  words selectable, ~65 bits entropy at 5 words) integrated next to the
  password field with entropy bits shown.
- CLI: `nulldrop send --stdin` reads content from stdin; `--name <filename>`
  sets the `&n=` filename (default `stdin.txt`). `nulldrop receive '<url>' -o -`
  writes decrypted content directly to stdout without creating a `.part` file.
- `web/src/assets/eff_large_wordlist.txt` + bundled `web/src/assets/eff_wordlist.ts`
  (EFF Large Wordlist, CC-BY 3.0 US).
- `docs/FAQ.md`: Q12 (text/secret mode) and Q13 (Diceware passphrase generator).

### Changed
- CLI `send`: `FILE` positional argument is optional when `--stdin` is passed;
  `--stdin` and `FILE` are mutually exclusive (`clap`).
- Receive view: for received files `< 1 MiB` that decode as valid UTF-8, shows
  a **View as text** toggle (uses textarea `.value` / `textContent` only, no
  XSS surface).

### Security
- Wire format unchanged (v1). No relay changes. No crypto changes.
- Text mode seals raw UTF-8 bytes with the exact same AES-256-GCM STREAM
  framing as files. All existing invariants hold.
- Text preview uses `.value` / `textContent` only (never `innerHTML`) —
  untrusted decrypted content cannot inject HTML/script into the receiver page.
- Filename (`&n=`) is not password-protected — same caveat as file mode
  (`docs/FORMAT.md §8`). Use `--no-name-in-url` (CLI) or **Omit filename from
  link** (web) if filename secrecy is needed.
- Zero new third-party dependencies; `Cargo.lock` workspace version bump only.

## [1.13.1] - 2026-12-27

### Fixed
- Removed ignored `frame-ancestors 'none'` directive from the HTML `<meta>` CSP tag to eliminate browser console notices (still enforced via the relay HTTP `Content-Security-Policy` header).

## [1.13.0] - 2026-12-27

### Changed
- Web UI re-skinned to the "paper manifest" design system:
  - Self-hosted IBM Plex Sans (400, 600) + JetBrains Mono (400), replacing Inter.
  - Light paper (`#F1F0EA`) default palette with automatic `prefers-color-scheme: dark` (`#0E0E0D`) and `#BD2B24` / `#E25C53` vermilion accent (all text pairs >= 4.91:1 WCAG contrast).
  - Removed hero banner, trust-badge row, inline SVG icons, gradients, glassmorphism, and rounded card chrome.
  - Added split URL component (divided at `#` with `sent to relay` / `never sent to relay` annotations) on Send receipts and Receive manifests (redacted in memory on Receive).
  - Added 6px top-bar status pixel beside the relay host label (local/`.onion`, clearnet, busy blink during PoW/Argon2id/transfers, unreachable; frozen under `prefers-reduced-motion: reduce`).
  - Added Send receipt metadata rows (`File`, `Size`, `Expires`), "Omit filename from link" option, black-on-white square QR with password caption, Receive manifest (`File`, `Protection`, `Lifecycle`), password Show/Hide toggle on Receive, mono error codes, and plain Admin in-page navigation.
  - Updated EN and HU copy with full key parity (Admin remains English-only).

### Security
- Presentation and copy update only; no changes to cryptography, wire format, relay API, or browser storage invariants (zero browser storage, zero secret logging).

## [1.12.0] - 2026-12-27

### Added
- Fuzz tests (crypto + CLI): seeded XorShift64 PRNG, 10,000 iterations per
  parser/stream target plus Argon2id password-wrap edge cases, zero panics.
- Resilience tests (relay): disk cap enforcement (`507 STORAGE_FULL`),
  atomic batch rollback, `SIGKILL` recovery, restart state preservation,
  `SIGTERM` clean shutdown, and crash-during-delete (`404` on missing blob).
- CI workflow (`.github/workflows/ci.yml`): runs on push to `main` + PRs
  across `ubuntu-latest`, `macos-latest`, and `windows-latest`, including a
  cross-platform `pwsh` functional smoke test (build, start relay, upload,
  download, SHA-256 verify, stop).
- Loadtest binary (`crates/loadtest/`, `publish = false`): spawns `N`
  concurrent clients to measure relay throughput and p50/p95/p99 latencies.
  Not included in release assets.
- `docs/HARDENING.md`: pre-launch audit doc with threat model verification,
  `AGENTS.md` rule enforcement grep checks, load test results, and
  bidirectional upgrade path verification (`v1.6.0` ↔ `v1.12.0`).

### Changed
- `README.md`: added link to `docs/HARDENING.md` in the Development section.

### Security
- No changes to crypto, wire format, relay API, or error codes.
- Fuzz tests verify zero panics on malformed input across crypto, URL/fragment
  parsers, and license decoding.
- Resilience tests verify SQLite and blob atomicity under kill, restart, and
  disk-cap exhaustion.
- Upgrade path verification confirms `v1.6.0` clients work with `v1.12.0`
  relays and vice versa.

## [1.11.0] - 2026-12-27

### Added
- CLI multi-file: `nulldrop send file1 file2 file3` — variadic positional args,
  sequential upload, one share URL per line on stdout, per-file progress on
  stderr, QR suppressed when sending more than one file.
- CLI `--json` multi-file schema: `{"ok": bool, "drops": [...]}` for 2+ files
  (single-file keeps the existing flat object schema).
- Web multi-file: file input `multiple` attribute, up to 20 files per batch,
  sequential per-file upload with per-file result rows (filename, share URL,
  Copy button, per-row QR, plus Copy all links).
- Web pause/resume on network failure (single-file only): after `fetchWithRetry`
  exhausts, keep `StreamSealer`, DEK, and pending batch in JS memory, display
  **Resume upload** / **Cancel** buttons, and attempt a single auto-resume on
  the browser `online` event. Zero browser storage used (Rule 7 intact).
- Multi-file license interaction: `--license` + multiple files returns a usage
  error before any network call (CLI); `require_license=true` or non-empty
  license input forces single-file selection with an inline notice (web).
- `docs/FAQ.md`: Q11 (multi-file upload) and updated Q10 (web in-memory
  pause/resume note).

### Changed
- Web send: `sendFile` returns `expiresAt` per file instead of mutating
  module-global state (prevents multi-file expiry clobbering).
- Web send: password input is captured and cleared once before the multi-file
  loop; the same password applies to each file with a fresh Argon2id salt per
  file.
- Web send: `#file-chip` renders a file list when multiple files are selected
  while preserving the exact single-file DOM layout and IDs for 1 file.

### Security
- Wire format unchanged. Crypto core unchanged. Relay unchanged.
- Zero browser storage: pause state lives strictly in JS/WASM memory and is
  discarded on tab reload/close (documented in UI).
- Multi-file: each file gets a fresh 32-byte random DEK and fresh
  `StreamSealer` salt/nonce prefix with no shared crypto state.
- Password-protected multi-file: same password, distinct 16-byte Argon2id salts
  and distinct wrapped DEKs per file — cryptographically independent.
- License: single-use semantics unchanged; multi-file is disabled when a
  license is required or supplied (one license per drop = one file per drop).

## [1.10.0] - 2026-12-27

### Added
- CLI error hints: for user-facing error codes, stderr output shows a `hint:`
  line suggesting an actionable fix (e.g., `LICENSE_USED` → `"Each license is
  single-use. Request a new one from the operator."`).
- CLI `--json` error schema adds optional `hint` field
  (`skip_serializing_if = "Option::is_none"`). Backward-compatible.
- CLI help examples: `--help` output for `send`, `receive`, `start`, `cancel`,
  and `license` includes practical examples in an `EXAMPLES:` `after_help`
  section.
- Web UI Hungarian translation: full Send / Receive / Unsupported / Banner /
  Footer localization. Auto-detects from `navigator.language` (`hu*` →
  Hungarian, else English). Header toggle (`EN | HU`) switches session
  language. Zero browser storage — reload re-detects.
- Web error hints: `#result-error` / `#send-error` display an actionable
  human-readable hint under the error title.
- `docs/FAQ.md`: 10 common user questions + Troubleshooting section.
- `docs/INSTALL.md`: missing CLI flags, missing relay env vars, current binary
  names, and Common setup failures subsection.
- `web/src/i18n/` TypeScript modules: `en.ts` (source of truth, `as const`),
  `hu.ts` (`Record<MessageKey, string>` for compile-time parity), `index.ts`
  (`t`, `setLang`, `getLang`, `detectLang`, `hydrate`).

### Changed
- `README.md`: removed contradictory `"no Pro tier"` line; updated version
  references and TTL default (`48 h`, not `24 h`); added link to `docs/FAQ.md`.
- CLI `license` subcommands now use `CliError` for consistent error formatting
  (including hints).
- Web language toggle: `EN | HU` pill in header (next to tabs), updating
  `<html lang>` on switch. Confirmed bundled `Inter.woff2` includes full
  Hungarian glyph coverage (`ő`/`Ő`/`ű`/`Ű`).
- Footer version updated to `v1.10.0` (was `v1.9.0`).
- Fixed dead `/docs/INSTALL.md` link in web UI → points to
  `https://github.com/tongue-twister/NullDrop/blob/main/docs/INSTALL.md`.
- Web e2e tests set `locale: "en-US"` via `web/playwright.config.ts` so
  auto-detect selects English for existing tests.

### Security
- No crypto changes, no wire format changes, no relay behavior changes.
- Error hints for password/crypto errors remain generic non-oracle across
  wrong-password, tampered-salt, and tampered-ciphertext failures.
- Language auto-detect reads `navigator.language` (public browser property);
  zero browser storage, zero cookies (rule 7 unchanged).
- i18n dictionaries are static TS modules bundled into the app; no external
  translation service, no CDN, no runtime API calls.
- API error code identifiers stay frozen English (`RATE_LIMITED`,
  `LICENSE_REQUIRED`, etc.) — only human-facing text is translated.

## [1.9.0] - 2026-12-27

### Added
- Password-protected links: optional password layer for share URLs.
  Sender wraps DEK with password-derived key (Argon2id `m=64MiB`
  `t=3` `p=4`, AES-256-GCM). Fragment format extended with `#p1.`
  prefix. Wire format and relay unchanged.
- CLI: `--password`, `--password-file`, `--password-stdin` flags on `send`
  and `receive`. `rpassword` crate for TTY no-echo prompt.
- CLI `--json` output adds `password_protected: bool` field.
- Web: optional password field on send form; two-step unlock flow
  on receive (Argon2id in ephemeral Web Worker, then Save-as + download).
- New `crates/crypto/src/password.rs` module: `derive_wrapping_key`,
  `wrap_dek_with_password`, `unwrap_dek_with_password`. WASM exports
  added (`wrap_dek_with_password_wasm`, `unwrap_dek_with_password_wasm`).
- `argon2 = "0.5"` added to `docs/FORMAT.md §9.1` crypto allowlist.
- `rpassword = "7"` added to `docs/FORMAT.md §9.4` CLI allowlist.
- `docs/FORMAT.md §8` fragment format extended.
- `docs/THREAT_MODEL.md §1.6` password-protection threat analysis.
- `AGENTS.md` rule 8 updated (allow both `#<DEK>` and `#p1.` forms);
  new rule 12 (password wrap security properties).

### Changed
- Fragment parsing on send/receive now supports both formats.
  Unprotected `#<DEK>` continues to work identically.
- Web receive flow: for password-protected links, password prompt
  appears first; Save-as and Download buttons appear only after
  successful unlock.
- CLI send/upload resume: password is not persisted in `UploadState`;
  resumed uploads require re-entering password. Fresh salt is
  generated on resume (fragment may differ from earlier run).
- Web footer version updated to `1.9.0`.

### Security
- Wire format unchanged. Crypto core (chunks, DEK, HKDF, PURB) unchanged.
- Relay unchanged — password layer is client-side only. Relay never
  sees the fragment.
- Argon2id (`m=64MiB`, `t=3`, `p=4`) resists offline brute-force on leaked
  URLs. Error messages are generic (`"invalid password or corrupted
  link"`) — no oracle.
- Wrong password NEVER claims the drop. Receiver unwraps BEFORE
  claiming; failed unwrap leaves the drop intact.
- Password never sent to relay, never logged, never persisted in
  browser storage, never in CLI state.
- Private `&n=<filename>` caveat documented: filename is not
  password-protected. Users who want filename secret use
  `--no-name-in-url`.

## [1.8.0] - 2026-12-26

### Added
- Single-binary distribution: `nulldrop` now includes the license tool
  (`nulldrop license keygen/issue/check`). The separate `nulldrop-license`
  binary is removed.
- Web admin panel (third **Admin** tab in web UI): relay status, keypair
  generation, license issuance, live config toggles (`require_license`,
  `licensed_max_ttl_secs`), and drops list + force delete.
- Admin endpoints: `GET /admin/status`, `POST /admin/keygen`,
  `POST /admin/issue`, `POST /admin/config`, `GET /admin/drops`,
  `DELETE /admin/drops/:db_key`.
- Config file `{data_dir}/relay.json` persists `license_pubkey`,
  `require_license`, `licensed_max_ttl_secs`. Precedence: flag > env >
  file > default.
- Hot-reload of license config via admin panel — no restart needed.
- `GET /v1/capabilities` adds `admin_enabled` and `admin_auth_required`.
- `NULLDROP_ADMIN_TOKEN` env var for remote admin access.
- `docs/OPERATIONS.md`: day-to-day ops guide (token handling, keypair
  backup/rotation, license selling workflow, support policy, monitoring,
  incident response).
- `docs/HOSTED.md`: web admin panel workflow section.
- Admin auth: Bearer token OR localhost auto-allow (only when token unset
  AND `trust_proxy=false` AND socket peer is loopback AND no proxy headers).
  Origin header checked against Host on all `/admin/*` routes. Fail-closed
  behind any proxy.
- `AGENTS.md` rule 11: admin endpoint auth requirements.

### Changed
- Binary count: 4 release assets -> 2 (`nulldrop` per platform).
- `nulldrop license keygen/issue` subcommands added (previously in the
  standalone `nulldrop-license` binary which is now removed).
- `nulldrop license check` uses global `--json` (local `--json` removed).
- Web footer version updated to `1.8.0`.
- `Cache-Control: no-store` extended to `/admin/*` (was `/v1/` only).
- `GET /v1/capabilities` response adds `admin_enabled` and
  `admin_auth_required`.

### Security
- Wire format unchanged. Crypto unchanged.
- Admin auth: fail-closed behind reverse proxies. Localhost auto-allow ONLY
  when (no token set) AND (`trust_proxy=false`) AND (socket peer is loopback)
  AND (no `X-Forwarded-For`/`Forwarded`/`X-Real-IP` headers). Any other case
  requires Bearer token.
- CSRF: `Origin` must match `Host` on `/admin/*` (ignoring scheme). No CORS
  allow headers on `/admin/*`.
- Admin token: JS memory only (never `localStorage`/`sessionStorage`/cookies).
  Cleared on reload. `docs/OPERATIONS.md` documents >= 32-byte entropy
  requirement.
- Private key at `{data_dir}/privkey.pem` — `0600` on Unix, never displayed
  in browser. Backup moved to `.bak-<ts>` before overwrite on regenerate.
- `docs/THREAT_MODEL.md` §1.5 updated: on-relay signing key is an optional
  hosted-tier convenience; self-hosters recommended offline.
- Admin endpoint responses never leak key material or license blobs in logs.

## [1.7.1] - 2026-12-25

### Fixed
- Release workflow now builds and publishes the `nulldrop-license` operator
  binary alongside the main `nulldrop` binary. Previously the license tool
  was only available by building from source.

## [1.7.0] - 2026-12-25

### Added
- Ed25519 license infrastructure (`ndl1.<payload>.<sig>`).
- `crates/license` workspace crate: shared verification library and operator binary
  `nulldrop-license` (`keygen`, `issue`, `check`).
- Relay: `NULLDROP_LICENSE_PUBKEY`, `NULLDROP_REQUIRE_LICENSE`,
  `NULLDROP_LICENSED_MAX_TTL_SECS` env vars + matching CLI flags on `start`,
  `relay serve`, and standalone `relay serve`.
- Relay: `GET /v1/capabilities` endpoint (advertises license support and tier limits).
- Relay: `POST /v1/drops` accepts optional `ttl_secs` and `license` fields in the JSON
  body; responds with `licensed` and optional `tier`.
- Relay: per-drop `max_drop_bytes` and `unclaimed_ttl_secs` columns in `drops` table
  (idempotent `ALTER TABLE` schema migration backfilling existing rows).
- Relay: `used_licenses` table (`license_id_hash` PK, atomic burn in same `BEGIN IMMEDIATE`
  transaction as drop creation, pruned 1h after license expiry).
- CLI: `--license <blob-or-@file>` and `--ttl <dur>` flags on `send`.
- CLI: `nulldrop license check <blob-or-@file> --pubkey <b64-or-@file>`.
- Web: optional license input + drop retention TTL selector (shown only when relay
  advertises license support).
- New error codes: `401 LICENSE_REQUIRED`; `403 LICENSE_INVALID`, `LICENSE_EXPIRED`,
  `LICENSE_NOT_YET_VALID`, `LICENSE_USED`.
- New adversary A4 (license issuer / hosted relay operator) in `docs/THREAT_MODEL.md`.
- `ring = "0.17"` promoted to direct dependency of relay, CLI, and license crate
  (already present transitively in `Cargo.lock` via `ureq`/`rustls` — zero new
  third-party crates).

### Changed
- `POST /v1/drops` response adds `licensed` (bool) and `tier` (optional).
- Relay `drop_created` log gains `licensed` field; new `license_rejected` log event
  on failure.
- CLI `401`/`403` license errors now exit `2` (was `1`).
- CLI and web multi-day expiry display uses `Xd Yh` format when `> 48h`.

### Security
- Wire format (`docs/FORMAT.md §§1-8`) and `crates/crypto` unchanged.
- New threat model entry: A4 license issuer. Single-use random license IDs prevent
  cross-drop linkability across separate purchases.
- License signature is verified BEFORE base64url-decoding or JSON-parsing the payload
  (defense in depth).
- `used_licenses` stores `id_hash` (`SHA-256("nulldrop/v1/license-id" || id_bytes)`),
  never raw `id`.
- Existing A1/A2/A3 properties preserved (blind relay, fragment never sent, zero
  browser storage).

## [1.6.5] - 2026-12-25

### Added
- Batched chunk transfer: `PUT` and `GET /v1/drops/:id/chunks` accept
  `?start=N&count=M` for multi-chunk operations using `[u32_be(len)][bytes]`
  per-chunk framing.
- `max_batch_chunks` field in `POST /v1/drops` and `POST /v1/drops/:id/claim`
  responses (relay capability advertisement).
- `NULLDROP_MAX_BATCH_CHUNKS` env var (default `64`, range `1..=256`) and
  `--max-batch-chunks` flag on `nulldrop start` / `nulldrop relay serve`
  (and standalone `relay serve`).
- CLI `--batch-size N` and `--no-batch` flags on `send` and `receive`.
- `X-Drop-Expires-At` header on `409 DROP_FINALIZED` responses (helps
  clients recover from a lost ack on the final batch `PUT`).
- `harness/phase-08-batched-transfer.md`.

### Changed
- CLI and Web clients batch up to `max_batch_chunks` per request
  (default `64`). Tor mode CLI caps batches at `8` chunks (~512 KiB per
  request) to stay inside the 120s read/write timeout.
- `409 CHUNK_OUT_OF_ORDER` with `expected_index == start + count` is
  treated as success on retry (lost-ack recovery).
- `409 DROP_FINALIZED` on a `final=true` batch is treated as success
  (lost-ack recovery).
- Backward compatible with v1.6.0 relays (missing `max_batch_chunks`
  -> single-chunk path) and v1.6.0 clients (single-chunk endpoints
  unchanged).

### Security
- Wire format unchanged (`docs/FORMAT.md` and `crates/crypto/` untouched).
- Relay blindness preserved (chunks remain opaque — the 4-byte length
  prefix is declared by the client and validated by the relay only for
  `1..=65592` bounds).
- Same adversaries, same threat model.
- Batch endpoints excluded from rate limits (same as single-chunk).
- No new crates. `Cargo.lock` diff is workspace version lines only.

## [1.6.0] - 2026-12-25

### Added
- `nulldrop start --background` — detach the relay from the terminal. It
  runs until stopped (`nulldrop stop`) or until the machine reboots. Survives
  terminal close. PID file at `{data_dir}/relay.pid`; log at
  `{data_dir}/relay.log`.
- `nulldrop status` — reports whether the relay is running, PID, port,
  uptime, data dir, log path.
- `nulldrop stop` — stops a background relay cleanly (`SIGTERM` with 3s
  grace, then `SIGKILL`). Verifies PID via HTTP ping before sending signals
  (prevents killing an unrelated process on PID reuse).
- `--unclaimed-ttl-secs N` flag on `nulldrop start` and `nulldrop relay serve`.
- `POST /v1/drops` response includes `expires_at` field.
- `PUT /v1/drops/:id/chunks/:index?final=true` response includes
  `X-Drop-Expires-At` header.
- `nulldrop send --json` output includes `expires_at` field.
- Web UI: send-success warning box showing link lifetime and copyable
  commands for `nulldrop start --background` and
  `docker compose up -d relay` (self-hosted only; hidden on remote relays).
- `docs/HOSTED.md` — deployment recipe for a public relay (env vars,
  systemd unit, Caddy config, monitoring, abuse handling).
- `docs/INSTALL.md` — new "Hosting modes" section.
- `README.md` — "Try it free" section pointing to hosted tier.

### Changed
- Default `NULLDROP_UNCLAIMED_TTL_SECS` changed from `86400` (24h) to
  `172800` (48h). Self-hosters who want 24h can set it explicitly.
- `nulldrop send` human-mode output adds `"Expires: ..."` line to stderr
  after the share URL.

### Security
- No changes to crypto, wire format, relay state machine, error codes, or
  logging.
- New `nulldrop stop` verifies the target PID is a responding NullDrop relay
  via HTTP ping before sending signals. Stale PID files are removed without
  attempting to signal the (potentially reused) PID.

## [1.5.0] - 2026-12-25

### Added
- **Relay: sliding grace renewal** (`NULLDROP_MAX_CLAIM_SECS`, default 86400s / 24h,
  hard cap 604800s / 7d): each successful `GET /v1/drops/:id/chunks/:index`
  renews `expires_at` up to `claimed_at + max_claim_secs` and returns the
  updated deadline in the `X-Drop-Expires-At` RFC 3339 header.
- **Relay: upload idle TTL** (`NULLDROP_UPLOAD_IDLE_SECS`, default 14400s / 4h):
  `uploading` drops expire after 4h of inactivity (refreshed on each `PUT` up
  to `created_at + max_claim_secs`) and reset to `NULLDROP_UNCLAIMED_TTL_SECS`
  (24h) on finalization.
- **Relay: relay-wide disk cap** (`NULLDROP_MAX_TOTAL_BYTES`, default 10 GiB;
  `0` = unlimited) returning `507 STORAGE_FULL`, plus a per-drop chunk count
  cap (`max_drop_bytes / 65536 + 4`, returning `413 CHUNK_TOO_LARGE`).
- **Relay: fail-fast size advertising & 409 resume hint**: `POST /v1/pow/challenge`
  includes `max_drop_bytes`; `409 CHUNK_OUT_OF_ORDER` includes `expected_index`.
- **Crypto WASM: `Sha256Stream`** incremental SHA-256 hasher (`new`, `update`,
  `finalize`, `finalizeHex`) for O(chunk) browser integrity verification.
- **Web client: streaming downloads & fail-fast**: uses File System Access API
  (`showSaveFilePicker`) when available (Chrome/Edge) to stream decrypted
  chunks directly to disk with `writable.abort()` on any error; shows a
  large-file RAM warning (>500 MiB) on Blob-fallback browsers (Firefox/Tor
  Browser); replaces full-Blob SHA-256 with streaming WASM `Sha256Stream`;
  refreshes download deadline from `X-Drop-Expires-At`; fails fast before PoW
  if ciphertext exceeds `max_drop_bytes`; throttles progress DOM repaints
  (>= 150ms).
- **CLI: GB-scale ergonomics**: throttles resume state writes (every 64 chunks
  or 5s, flushed on SIGINT/error); skips pre-upload SHA-256 when `--no-resume`
  is set; computes receive SHA-256 inline during decryption; jumps directly to
  `expected_index` on `409 CHUNK_OUT_OF_ORDER` resume; fails fast on
  `max_drop_bytes` (exit 6, zero chunk PUTs); updates `expires_at` from
  `X-Drop-Expires-At`; fixes resumed download progress offset (`+40` preamble
  bytes); throttles progress bar redraws (>= 100ms) with human-readable units;
  adds `--max-drop-bytes`, `--max-total-bytes`, and `--max-claim-secs` flags to
  `nulldrop start` and `nulldrop relay serve`.

### Changed
- **Relay SQLite & I/O**: enabled `PRAGMA synchronous = NORMAL;`, downgraded
  per-chunk `chunk_uploaded`/`chunk_downloaded` tracing logs to `debug`, and
  released the SQLite mutex before reading chunk bytes from disk in `get_chunk`.

### Deferred
- **Chunk batching / pipelining (`K1`)**: sequential one-chunk-per-HTTP-request
  transfer remains the transport model in v1.5.0; multi-chunk batching to reduce
  RTT overhead on high-latency links (e.g. Tor) is deferred to `v1.6.0`.

### Security
- Wire format, AEAD construction, PURB padding, key handling, and zero-storage
  web invariants are unchanged. No new crates or npm dependencies added.

## [1.4.0] - 2026-12-24

### Added
- CLI: auto-detect a running Tor SOCKS proxy (`127.0.0.1:9050` or
  `127.0.0.1:9150`) for non-loopback hosts and route through it
  automatically. Prints a warning to stderr if no Tor is detected.
- CLI: `--no-tor` flag to skip auto-detection and force a direct
  connection without warning.
- Web client: clearnet banner shown above the app when the web UI is
  served from a non-loopback hostname that is not `.onion`.
- `README.md` + `docs/INSTALL.md`: "Privacy and Tor" / "Privacy: who sees your
  IP?" sections.

### Changed
- CLI Tor warnings printed once per invocation to stderr.

### Security
- No changes to crypto, wire format, relay API, error codes, or
  logging. Self-hosted relay (`localhost`) behavior unchanged: no
  probe, no warning. Explicit `--tor` / `--tor-proxy` / `NULLDROP_TOR_PROXY`
  still override auto-detect (fail-closed as before).

## [1.3.0] - 2026-12-24

### Added
- Single-executable packaging: one `nulldrop` binary combines the CLI, local
  launcher, in-process relay, and embedded web UI (via `include_dir` 0.7 per
  `docs/FORMAT.md` §9.5).
- Zero-arg launch: running `nulldrop` with no arguments (or double-clicking the
  binary) starts a local relay on `127.0.0.1:8080` and opens the web UI in the
  default browser.
- New subcommands: `nulldrop start [--port N] [--no-browser] [--portable]` and
  `nulldrop relay serve [--port N]` / `nulldrop relay admin stats|gc`.
- Web client redesign: dark theme, self-hosted Inter and JetBrains Mono fonts
  (SIL OFL 1.1), trust badges, SHA-256 digest display after download, inline QR
  SVG download, copy feedback, and mobile-responsive layout.
- CSP updated to include `font-src 'self'` for the self-hosted web fonts.

### Changed
- GitHub Releases now ship a single executable per platform
  (`nulldrop-1.3.0-windows-x64.exe`, `nulldrop-1.3.0-linux-x64`, plus
  `SHA256SUMS.txt` and `LICENSE`) instead of multi-file `.zip` / `.tar.gz`
  archives.
- Docker image now ships only `/usr/local/bin/nulldrop` (`ENTRYPOINT
  ["nulldrop"]`, `CMD ["relay", "serve"]`) with the web UI embedded.

### Removed
- Separate `relay` binary from GitHub Release artifacts.
- `start-relay.ps1` / `start-relay.sh` helper scripts from GitHub Release
  artifacts (replaced by `nulldrop` / `nulldrop start`).

### Security
- No changes to the cryptographic core, v1 wire format, relay HTTP API
  endpoints, or threat model.
- Web client continues to never send the URL fragment, uses zero browser
  storage, and logs no secrets to the console.

## [1.0.2] - 2026-12-24

### Added
- Preserve original filename (including extension) via optional
  `&n=<base64url(filename)>` inside the URL fragment (`docs/FORMAT.md §8`) so
  the receiver gets a ready-to-open file with no manual rename. Backward
  compatible with legacy `#<DEK>` URLs (`nulldrop-<id8>.bin` fallback).
- Web client sender attaches `&n=`; receiver sanitizes and pre-fills the
  "Save as" input and `<a download>` filename.
- CLI `send` attaches `&n=` by default (`--no-name-in-url` omits it for legacy
  v1.0.1 compatibility); CLI `receive` without `-o` saves directly under the
  sanitized original filename.

### Security
- Filename travels strictly in the URL fragment alongside the DEK; the relay
  remains blind and never sees the filename (`docs/THREAT_MODEL.md`).
- Receivers strictly sanitize decoded filenames (basename only, strip control
  chars, reject `..` and Windows reserved device names, cap at 100 UTF-8 bytes)
  before display or save.

## [1.0.1] - 2026-12-23

### Added
- GitHub Actions release workflow (`.github/workflows/release.yml`): 4 native
  targets (`windows-x64`, `linux-x64`, `macos-x64`, `macos-arm64`), packaged
  archives, and `SHA256SUMS.txt` attached to each GitHub Release.
- Per-platform archives containing CLI (`nulldrop`), relay (`relay`), built web
  client (`web/`), `start-relay.ps1` / `start-relay.sh` launchers, `LICENSE`,
  and generated `README.txt`.
- `docs/INSTALL.md` and `README.md` "Download" section.

### Changed
- Version bump `1.0.0` -> `1.0.1` (no crypto, relay, CLI, or web source changes).

### Security
- No code changes. Pinned GitHub Actions by major version, minimal workflow
  permissions (`contents: write`), no `pull_request_target`.

## [1.0.0] - 2026-12-21

First MVP release of NullDrop: a one-time, end-to-end encrypted file drop with
a blind relay, browser client, single-binary CLI, and opt-in Tor transport.

### Added

#### Crypto core (`crates/crypto`, Phase 01)
- STREAM-based authenticated encryption with AES-256-GCM (96-bit nonce, 128-bit
  tag, 64 KiB plaintext chunks) and per-stream HKDF-SHA256 key derivation from
  a 32-byte random DEK (`info = "nulldrop/v1/segment"`).
- 40-byte plaintext preamble (`magic = "NDRP"`, `version = 0x01`, `chunk_size =
  65536`, 20-byte random `salt`, 4-byte zero `reserved`, 7-byte non-zero random
  `nonce_prefix`, 1-byte zero `reserved2`) passed as AAD to every chunk.
- `uint64_be` length-prefix plaintext framing with PURB length-bucket padding
  (`m * 2^e`, `1 <= m <= 255`) so total ciphertext length lands on the target
  PURB bucket.
- Six distinct header validation errors (`HeaderMagic`, `HeaderVersion`,
  `HeaderChunkSize`, `HeaderReservedNonzero`, `HeaderReserved2Nonzero`,
  `HeaderNoncePrefixZero`) and collapsed non-oracle `ChunkAuth` error for all
  chunk-level failures (wrong key, tampered tag, reordering, duplication,
  truncation, extension, zero frames).
- Independent Python-generated Known-Answer Test (KAT) vectors under
  `tests/vectors/` cross-checked against `seal_stream_deterministic` and
  `open_stream`.
- Stateful `O(chunk)` incremental API (`StreamSealer` / `StreamOpener`) with
  `wasm-bindgen` WASM adapter (Phase 03) and chunk-level resume helpers
  (`StreamSealer::resume`, `StreamOpener::resume`, Phase 04), cross-checked
  byte-for-byte against `seal_stream` / `open_stream`.

#### Blind relay (`crates/relay`, Phase 02)
- Rust (`axum` + `rusqlite` bundled SQLite) blind relay serving plain HTTP
  behind an upstream TLS terminator or Tor sidecar, with `relay serve`,
  `relay admin stats`, and `relay admin gc` subcommands.
- State machine `uploading -> ready -> claimed -> deleted` with atomic
  single-winner claim (`UPDATE ... WHERE db_key = ? AND state = 'ready'`),
  repeatable chunk downloads during the grace period (`<= 300s`), synchronous
  in-request deletion + file unlink on `DELETE` or expired access, and periodic
  background expiry sweep.
- Opaque chunk storage (`<data_dir>/drops/<db_key_hex>`) with zero crypto-core
  dependency; raw `drop_id` is never persisted or logged (128-bit CSPRNG IDs
  hashed to `db_key` and truncated `log_hash`; constant-time comparison).
- Proof-of-work gate (`POST /v1/pow/challenge`, `SHA-256(nonce || uint64_be(counter))`,
  single-use, atomically burned on `POST /v1/drops`, adaptive difficulty under
  load) and per-IP in-memory dual token-bucket rate limits (Control & Challenge
  buckets; chunk endpoints excluded).
- Allowlisted structured logging only (event type, `log_hash`, byte count,
  timestamp, status code).
- Optional static web serving (`NULLDROP_WEB_DIR`, `tower-http` `fs` only,
  SPA fallback for `/` and `/d/:id`, traversal rejection, `GET`/`HEAD` only),
  exact-origin CORS (`NULLDROP_CORS_ORIGIN`, never `*`, no credentials), and
  strict security headers (CSP, `Referrer-Policy: no-referrer`, `nosniff`,
  `noindex, nofollow`, `COOP: same-origin`, `Cache-Control: no-store`).
- Docker multi-stage build (`Dockerfile`) compatible with `read_only: true` and
  `/data` rw volume (`docker-compose.yml`).

#### Web client (`web/`, Phase 03)
- Vanilla TypeScript + WebCrypto + WASM browser client with zero runtime npm
  dependencies, no framework runtime, no CDN, no analytics, and no service worker.
- Immediate URL fragment parsing (strict 32-byte unpadded base64url DEK) and
  stripping via `history.replaceState` before any network request; zero browser
  storage (`localStorage`, `sessionStorage`, `IndexedDB`, cookies); no console
  logging of secrets, fragments, or plaintext.
- Explicit user click ("Download & decrypt") required before `POST /claim`;
  same-origin Web Worker for PoW solving; vendored MIT Nayuki `qrcodegen`
  rendered as inline SVG (no `<canvas>`); Tor Browser Standard startup check;
  A3 traffic-correlation disclosure in the footer.
- Playwright headless Chromium e2e suite verifying 10 MB round-trip SHA-256,
  real 404 + route-intercepted 410 expiry UX, zero fragment leakage across all
  HTTP requests, empty browser storage, and security headers.

#### CLI client (`crates/cli`, Phase 04)
- Single synchronous static binary (`nulldrop`) using `ureq` (rustls +
  `webpki-roots` only; no `tokio` or async runtime in `[dependencies]`, no
  OpenSSL, no `--verbose` flag).
- Subcommands `send`, `receive`, and `cancel` with `--host`, `--json`,
  `--no-qr`, `--no-resume`, `--fresh`, `-o`/`--output`, and `--force`.
- Strict 32-byte unpadded base64url fragment validation, fragment-free API URL
  builder, `zeroize::Zeroizing` on secrets/plaintext buffers, stdin/TTY URL
  input option, TTY-aware progress bar and Unicode half-block QR on `stderr`,
  structured `--json` output/error envelopes, and documented exit codes
  (`0/1/2/3/4/5/6/130`).
- Owner-only (`0700` dir / `0600` file) atomic resume state with per-key lock:
  upload state holds transient DEK (unlinked immediately on completion, cancel,
  expiry, or unrecoverable error; `--no-resume` disables it); download state
  never stores the DEK.
- Owner-only (`0600`) `.part` decryption file atomically promoted on verified
  completion and immediately unlinked on any `FormatError` with non-oracle
  error message.
- Upload 409 crash-window recovery (`CHUNK_OUT_OF_ORDER` `+1` retry; final-chunk
  `DROP_FINALIZED` treated as complete), `SIGINT` state/part preservation (exit
  `130`, no remote `DELETE`), and integration tests covering 100 MB round-trip
  and deterministic 50% upload/download interrupt & resume.

#### Tor transport (Phase 05)
- Opt-in CLI Tor SOCKS5h support via `--tor` (default `socks5h://127.0.0.1:9050`),
  `--tor-proxy <addr>`, and `NULLDROP_TOR_PROXY` (accepts `socks5h://host:port`
  or bare `host:port`), powered by `ureq`'s `socks-proxy` feature (`socks`
  crate); ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` remain ignored.
- Fail-closed semantics: unreachable proxy exits `3` with zero direct TCP
  fallback; `socks5://` (local DNS) and all non-`socks5h` schemes rejected with
  exit `2`; `.onion` URLs rejected pre-DNS with exit `2` unless Tor mode is
  active; `.onion` hosts exempt from cleartext `http://` warning; Tor timeouts
  `45s` connect / `120s` read / `120s` write.
- Relay `NULLDROP_DISABLE_IP_RATE_LIMIT` (`bool`, default `false`) for `.onion`
  deployments where all requests arrive from the local Tor sidecar; PoW remains
  mandatory; `relay_started` log adds allowlisted `rate_limit_disabled` boolean.
- Docker Compose `tor` profile (`docker compose --profile tor up -d`) using
  pinned `osminogin/tor-simple:0.4.8.16`, persistent `tor-data` volume, zero
  host ports, forwarding hidden service port `80 -> relay:8080`.
- Pure-`std::net` fake SOCKS5 integration tests verifying `ATYP = 0x03` remote
  DNS resolution, full `send`/`receive`/`cancel` round-trip, fail-closed exit
  `3` with zero direct relay connections, and `.onion` / scheme rejections.

### Security
- Independent security review passes completed and signed off for Phases 01
  (`phase-01-complete`), 02 (`phase-02-complete`), 03 (`phase-03-complete`),
  04 (`phase-04-complete`), and 05 (`phase-05-complete`), with targeted
  follow-up fixes applied in `phase-01.1`, `phase-03.1`, `phase-04.1`, and
  `phase-05.1`.
- Supply-chain gate (`cargo audit --deny warnings`) clean across all workspace
  dependencies; every dependency addition governed by normative allowlists in
  `docs/FORMAT.md §9`.

### Deferred (out of v1.0.0 MVP)
- **Post-quantum key exchange (ML-KEM-768 / PQXDH):** Deferred per
  `docs/THREAT_MODEL.md §1`. NullDrop v1 encrypts file content with AES-256-GCM
  keyed by a 32-byte out-of-band DEK (about 128-bit security under Grover's
  algorithm) with no interactive key-exchange handshake; receiver-addressed PQ
  drops would be a v2 wire-format change.
- **Payments / Pro licenses (Phase 06):** Formally closed / out of scope for
  v1.x. NullDrop stays free to use, self-hosted, and Apache-2.0 licensed with
  no payments, accounts, Pro tier, license codes, or paywalled features.
- **Mobile apps, group transfers, I2P, embedded Tor (`arti`).**
