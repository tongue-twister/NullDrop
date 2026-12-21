# Phase 05 — Tor transport

## Task: Add opt-in Tor SOCKS5h transport to the CLI and `.onion` deployment support to the relay

### Read first
- `AGENTS.md`
- `docs/THREAT_MODEL.md` (all, especially §1, §4, §5, §6)
- `docs/FORMAT.md` (§8 URL fragment, §9.4 dependencies)
- `docs/API.md` (§1, §4.1 env vars, §6.4)
- `docs/ABUSE.md` (§2 Tor caveat)
- `BOOTSTRAP.md` (Part 7)

### Instruction

#### A. CLI Tor flags and environment
- Global flag `--tor` (opt-in; default disabled).
- Global flag `--tor-proxy <addr>` (takes precedence over `NULLDROP_TOR_PROXY`).
- Environment variable `NULLDROP_TOR_PROXY`; accepts `socks5h://host:port` or bare `host:port` (normalized to `socks5h://host:port`).
- `--tor` without `--tor-proxy` or `NULLDROP_TOR_PROXY` defaults to `socks5h://127.0.0.1:9050`.
- Passing `--tor-proxy <addr>` (or setting a non-empty `NULLDROP_TOR_PROXY`) implies Tor mode is active even if `--tor` is not passed.
- Non-`socks5h` schemes (`socks5://`, `http://`, `https://`, `socks4://`, etc.) MUST be rejected with exit code `2` and a clear `stderr` message (do not echo raw env var values verbatim if they could contain control characters; sanitize per Phase 04 rules).
- Ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` environment variables MUST remain ignored (`try_proxy_from_env(false)` kept unchanged).

#### B. Fail-closed semantics
- When Tor mode is active, every HTTP request MUST go through the configured `socks5h://` proxy. No silent fallback to direct connections.
- When Tor mode is active and the proxy is unreachable, exit with code `3` and a `stderr` message that names the proxy address and states `"Tor proxy unreachable"`. Do NOT attempt any direct TCP connection to the relay.
- When Tor mode is NOT active and any URL's host ends with `.onion` (case-insensitive): exit with code `2` and `stderr` message `"*.onion URLs require Tor (--tor)"`. Do NOT resolve the host and do NOT attempt any DNS lookup or TCP connection.
- When Tor mode is active and the host ends with `.onion`: allowed; the `socks5h://` proxy resolves the hostname (`ATYP = 0x03`). No cleartext `http://` warning.
- When Tor mode is active and the host is NOT `.onion`: normal `warn_if_cleartext_http` applies for `http://` on non-loopback non-`.onion` hosts.

#### C. Timeouts under Tor
- In Tor mode: connect `45s`, read `120s`, write `120s`.
- In non-Tor mode: existing `10s` connect / `60s` read / `60s` write remain unchanged.
- These are constants (no new env vars) unless later requested.

#### D. `.onion` URL rules
- `.onion` hosts (case-insensitive) are exempt from the `http://` cleartext warning (Tor v3 onion services are end-to-end authenticated and encrypted).
- Verify `parse_share_url` (and `normalize_base_host` / `parse_cancel_target`) accept `.onion` hostnames cleanly.
- `.onion` without Tor mode is rejected before cleartext-warning logic runs.
- `validate_drop_id` is unaffected.

#### E. Relay `NULLDROP_DISABLE_IP_RATE_LIMIT`
- Add `NULLDROP_DISABLE_IP_RATE_LIMIT` (`bool`, default `false`) to `RelayConfig`.
- When `true`: Control bucket and Challenge bucket are bypassed for all requests. PoW remains mandatory (challenge still required, adaptive difficulty still applies).
- Startup validation is unchanged (e.g., `NULLDROP_GRACE_SECS > 300` still fails startup; `NULLDROP_DISABLE_IP_RATE_LIMIT=true` does not relax PoW difficulty or any other validation).
- Startup log adds a new allowlisted boolean field `rate_limit_disabled` to the `relay_started` event. No other new log fields.
- When `false`: existing per-IP rate limiting is unchanged.
- Tests:
  - Request volume beyond the bucket limit succeeds when `NULLDROP_DISABLE_IP_RATE_LIMIT=true` (e.g., `> 20` challenges in a tight loop succeed) while PoW is still enforced on `POST /v1/drops`.
  - Default (`false`) preserves existing `429 RATE_LIMITED` behavior.

#### F. Docker Compose `tor` profile
- Add a `tor` service in `docker-compose.yml` under `profiles: ["tor"]` (Compose v2+ profile mechanism).
- Use a pinned image version (e.g., `thewh1teagle/tor` or `rsearwatson/tor` or equivalent pinned tag; document the chosen image and version in a comment).
- Mount a named volume for the Tor data directory so hidden service keys persist across restarts.
- Configure `torrc` to publish a v3 hidden service forwarding to `relay:8080`.
- The `tor` container exposes NO ports to the host by default.
- Document the exact command to retrieve the `.onion` hostname (e.g., `docker compose --profile tor logs tor` or reading `hostname` from the container/volume).
- Document both hybrid mode (relay exposed on host AND `.onion` via `tor`) and `.onion`-only mode (setting `NULLDROP_BIND=127.0.0.1:8080` or removing host port mapping so the relay is reachable only by the `tor` sidecar, with `NULLDROP_DISABLE_IP_RATE_LIMIT=true` per `docs/ABUSE.md §2`).
- Existing `relay` service and `relay-data` volume remain unchanged by default when the `tor` profile is not enabled.

#### G. Tests
- In-process `std::net` fake SOCKS5 server in `crates/cli/tests/` (no new crate):
  - Asserts the SOCKS5 `CONNECT` request uses `ATYP = 0x03` (domain-name resolution over proxy) for both `.onion` and clearnet hostnames when Tor mode is active.
  - Full `send` / `receive` / `cancel` round-trip through the fake SOCKS5 proxy to the in-process `nulldrop-relay`.
  - Fail-closed test: fake SOCKS5 proxy port closed -> CLI exits with code `3` and makes zero direct TCP connections to the relay (asserted by the test).
  - `.onion` without Tor -> CLI exits with code `2` with zero connection attempts.
- Relay tests:
  - `NULLDROP_DISABLE_IP_RATE_LIMIT=true` bypasses IP rate limits while PoW remains mandatory.
  - Default (`false`) preserves existing `429 RATE_LIMITED` behavior.
- All existing Phase 01–04 tests remain green.
- `wasm-pack build crates/crypto --target web --features wasm` remains green (Phase 03 regression).

### Constraints
- `crates/crypto` untouched.
- No new crates beyond `docs/FORMAT.md §9.4` `ureq` feature addition (`socks-proxy`, which pulls in the transitive synchronous `socks` crate); no `arti`, no embedded Tor.
- No async runtime in `crates/cli` `[dependencies]`.
- No new env vars other than `NULLDROP_TOR_PROXY` and `NULLDROP_DISABLE_IP_RATE_LIMIT`.
- No `--verbose` flag (unchanged).
- No external Tor verification endpoints (e.g., `check.torproject.org`).
- No `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` reading.
- No silent fallback from Tor to direct connection.
- No `.onion` access without Tor mode.
- Do not modify `crates/relay` web serving or CORS from Phase 03.

### Environment notes
- Host Windows lacks `link.exe` and `cargo-audit`. Use Docker `rust:1.89.0-bookworm` for all `cargo` commands; install `cargo-audit` `0.23.0` static musl inside the container.
- CLI integration tests spawn `CARGO_BIN_EXE_nulldrop` against an in-process `nulldrop-relay` with a temp SQLite DB; they do NOT require Docker inside tests.
- The fake SOCKS5 server uses `std::net` only (no new crate).
- Docker Compose `tor` profile smoke test: `docker compose --profile tor config` must validate; `docker compose --profile tor up -d` should start `relay` + `tor` and produce an `.onion` hostname in the `tor` logs; tear down with `docker compose --profile tor down -v`.

### Out of scope
- Post-quantum crypto (deferred per `docs/THREAT_MODEL.md`; v1 file content is already PQ-safe).
- Addressed ML-KEM-768 drops (v2 wire format).
- Embedded Tor / `arti` in the CLI.
- Mobile apps, group transfers, payments / Pro licenses (Phase 06+).
- I2P.
- Config file for CLI.
- `--verbose` CLI flag.
- `check.torproject.org` or any external Tor verification service.
- Web client changes (Phase 03 closed; Tor Browser provides routing).
- Relay binary changes for `.onion` serving (handled by the `tor` sidecar; relay stays plain HTTP on `NULLDROP_BIND`).

### Done means
- [ ] `--tor` / `--tor-proxy` / `NULLDROP_TOR_PROXY` behavior per §A.
- [ ] Non-`socks5h` schemes rejected with exit `2`.
- [ ] Fail-closed per §B (proxy unreachable exits `3`; zero direct TCP attempts).
- [ ] `.onion` without Tor exits `2` with no DNS/TCP; with Tor routes via SOCKS5h (`ATYP = 0x03`) without cleartext warning.
- [ ] Tor-mode timeouts `45s` / `120s` / `120s` (non-Tor `10s` / `60s` / `60s` unchanged).
- [ ] Relay `NULLDROP_DISABLE_IP_RATE_LIMIT=true` bypasses IP buckets while PoW remains enforced; default `false` preserves `429`s; `relay_started` log adds allowlisted `rate_limit_disabled` field.
- [ ] Docker Compose `tor` profile: `docker compose --profile tor config` validates; `docker compose --profile tor up -d` starts `relay` + `tor`; `.onion` hostname retrievable from logs; teardown with `docker compose --profile tor down -v` works cleanly.
- [ ] Fake SOCKS5 server tests: `ATYP = 0x03` assertion, full `send`/`receive`/`cancel` round-trip, fail-closed, `.onion` rules.
- [ ] All Phase 01–04 tests remain green.
- [ ] `wasm-pack build crates/crypto --target web --features wasm` green (Phase 03 regression).
- [ ] `cargo fmt --check`, `cargo clippy --workspace -- -D warnings`, and `cargo audit --deny warnings` all clean.
