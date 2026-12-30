# Phase 22 — Web UI & UX Polish (`v2.4.0`)

Spec: `docs/vault/03-Specs/v2-4-0-web-ux-polish.md`
Baseline: `833b035` (`v2.3.1`)

## Acceptance Checklist

### Design System, Theme Toggle & Accessibility
- [ ] Exact CSP `<meta>` tag in `web/src/index.html` untouched (`style-src 'self'`, zero inline `<style>`, zero inline `style="..."` attributes, zero external assets).
- [ ] `--ok-tint` and `--warn-tint` tokens added for light and dark palettes; explicit `html[data-theme="light"]` and `html[data-theme="dark"]` override `@media (prefers-color-scheme: dark)`.
- [ ] In-memory `#theme-toggle` in header flips `html[data-theme]`, updates label/ARIA in EN and HU, uses zero browser storage/cookies (Rule 7), and causes zero horizontal overflow at `320x568` and `375x667`.
- [ ] Nav tabs set `aria-current="page"` on the active tab.
- [ ] `#file-input` has `tabindex="-1"` (no duplicate Tab stop); `.input:focus-visible` shows a visible keyboard focus ring.
- [ ] `#upload-progress` and `#download-progress` carry `role="progressbar"`, `aria-valuemin="0"`, `aria-valuemax="100"`, and live `aria-valuenow`.
- [ ] `#receive-kdf-progress` renders a CSS-only indeterminate KDF bar during `#p1.` Argon2id unwrap and respects `prefers-reduced-motion`.

### Interactive UX Flows
- [ ] Full-window drag-and-drop overlay (`#window-drop-overlay`) tracks `dragDepth`, ignores non-file drags and locked/hidden states, switches from Text to File mode on drop, and stages files.
- [ ] `Ctrl+V` / `Cmd+V` paste-to-send ignores pastes inside `<input>`, `<textarea>`, or `contentEditable`; stages clipboard files and synthesizes `clipboard-image.<ext>` when unnamed.
- [ ] `Ctrl/Cmd+Enter` submits `#send-form` from `#secret-textarea` and `#send-password` when enabled.
- [ ] Live `#text-counter` updates chars & bytes; `#file-add-more-btn` (merges up to 20 files) and `#file-clear-all-btn` work when 2+ files are staged.
- [ ] Pause-aware `createThroughputTracker(initialDoneBytes)` + `formatEta` + `#upload-engine-badge` / `#download-engine-badge` reflect WebCrypto vs WASM cleanly without post-resume spikes.
- [ ] `.btn--copied` confirmation state, `--warn` accent on `#send-password-warning`, `#copy-cli-btn` (`buildCliReceiveCommand` with POSIX single-quote escaping, never embedding passwords), and 30s live `#receipt-expires` countdown.
- [ ] Local-only `#receive-link-form` validates same-origin URLs, rejects cross-origin URLs cleanly, clears `#receive-link-input` immediately, strips fragment via `history.replaceState`, and never calls `POST /v1/drops/:id/claim` before explicit `#claim-btn` click.
- [ ] Post-receive `#receive-send-another-btn`, `#text-preview` top copy toolbar, and per-row `"Saved"` badge in `#bundle-manifest`.

### Verification Gates
- [ ] `cd web && npm run typecheck && npm run build && npm run test && npm run test:e2e`
- [ ] `cargo fmt --check && cargo clippy --workspace -- -D warnings && cargo test --workspace && cargo audit --deny warnings`
- [ ] Static Rule 7 / CSP grep across `web/src/**`: 0 violations.
- [ ] Fresh-session security review against `harness/review-security.md` returns `SHIP`.
