# NullDrop Web UI — Design Contract v1.3.0

Aesthetic: privacy-first technical minimal (Mullvad × Tor).
Dark only, high contrast, monospace for technical data.

## Design tokens (copy verbatim into web/src/styles.css :root)

--bg-base:#0d0e12; --bg-surface:#16181f; --bg-surface-2:#1f2229;
--bg-input:#12141a; --border:#2a2d38; --border-strong:#3a3d48;
--border-focus:#a855f7; --text-primary:#e8eaf0;
--text-secondary:#9aa3b2; --text-tertiary:#6b7280;
--text-on-accent:#ffffff; --accent:#a855f7;
--accent-hover:#c084fc; --accent-dim:#7c3aed; --success:#22c55e;
--warning:#f59e0b; --error:#ef4444; --info:#06b6d4;
--font-body:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
--font-mono:'JetBrains Mono','Courier New',monospace;
--fs-xs:12px; --fs-sm:14px; --fs-base:16px; --fs-lg:18px;
--fs-xl:24px; --fs-2xl:32px;
--fw-regular:400; --fw-medium:500; --fw-semibold:600;
--space-1:4px; --space-2:8px; --space-3:12px; --space-4:16px;
--space-5:20px; --space-6:24px; --space-8:32px; --space-10:40px;
--space-12:48px; --radius-sm:6px; --radius-md:10px;
--radius-lg:16px; --radius-full:9999px;
--transition-fast:150ms ease; --transition-base:250ms ease;

## Layout structure

Header (sticky): .app-header > .app-header__brand (logo + name) +
.app-header__tabs (two .tab buttons: Send, Receive; Send is default)

Send view (main): .hero (h1 title + p subtitle) + .drop-zone
(#drop-zone with hidden #file-input) + .trust-bar (3 .badge spans:
badge--e2ee, badge--relay, badge--onetime) + .upload-result (hidden;
#share-url input + #copy-url-btn + #qr-container + #download-qr-btn)
+ #upload-progress (hidden; .progress__fill + .progress__label)

Receive view (shown for /d/<id> path): .receive-card with
#receive-title, #receive-subtitle, .form-row with <label for="save-as">
"Save as" + #save-as input, #claim-btn button, #download-progress
(hidden), #result-success (hidden; title + #result-hash-row with
#result-hash + #copy-hash-btn), #result-error (hidden; two p's with
#result-error-title and #result-error-detail).

Footer: .app-footer with p.app-footer__a3 (A3 disclosure) +
p.app-footer__meta (version, license, docs link).

## DOM IDs main.ts MUST bind to (preserved from v1.0.2)

#file-input, #share-url, #qr-container, #save-as, #claim-btn,
#upload-progress, #upload-progress-fill, #upload-progress-label,
#download-progress, #download-progress-fill, #download-progress-label

## New DOM IDs in v1.3.0

#drop-zone, #copy-url-btn, #copy-hash-btn, #upload-result,
#download-qr-btn, #receive-title, #receive-subtitle,
#result-success, #result-error, #result-error-title,
#result-error-detail, #result-hash, #result-hash-row,
#tab-send, #tab-receive

## main.ts function contracts (PRESERVE these names)

bootstrap, parseFragment, sendFile, receiveFile, sanitizeFilename,
buildApiUrl, showError, showSuccess

## CSS class conventions (BEM-ish)

Component: .app-header, .app-main, .app-footer, .hero, .drop-zone,
.trust-bar, .badge, .receive-card, .form-row, .progress,
.result-success, .result-error, .hash-row, .share-url-row,
.qr-container, .tab.
Element: .drop-zone__inner, .drop-zone__icon, .drop-zone__title,
.drop-zone__hint.
Modifiers: .btn--primary, .btn--ghost, .btn--tiny, .btn--full,
.badge--e2ee, .badge--relay, .badge--onetime, .tab--active,
.input--mono.

## Security invariants (MUST NOT change)

- CSP meta EXACTLY:
  default-src 'none'; script-src 'self' 'wasm-unsafe-eval';
  style-src 'self'; img-src 'self'; font-src 'self';
  connect-src 'self'; worker-src 'self'; base-uri 'none';
  form-action 'none'; frame-ancestors 'none'; object-src 'none'
  (font-src 'self' is NEW in v1.3.0 for self-hosted fonts)
- Referrer-Policy meta: no-referrer
- No localStorage / sessionStorage / IndexedDB / cookies / service worker
- No console.log/info/warn/error/debug calls (grep-verifiable)
- No <canvas> (QR via inline SVG, DOMParser)
- No external requests (no CDN, no Google Fonts, no analytics)
- Fragment stripped via history.replaceState before any network call
- "Save as" pre-filled from &n= fragment param, sanitized
- Fragment #<key> never in any fetch URL/header/body

## Assets

- web/src/assets/logo.svg — small geometric mark, 32×32 viewBox,
  purple accent (#a855f7), suggested: diamond/rhombus with empty
  center
- web/src/assets/favicon.svg — same mark, browser-ready
- web/src/assets/fonts/Inter.woff2 — variable font, weights 400-700
- web/src/assets/fonts/JetBrainsMono.woff2 — variable font, weights 400-700
- web/src/assets/fonts/OFL-Inter.txt + OFL-JetBrainsMono.txt —
  SIL OFL 1.1 license texts

## Fonts @font-face pattern

@font-face {
  font-family:'Inter';
  src:url('/assets/fonts/Inter.woff2') format('woff2');
  font-weight:100 900; font-display:swap;
}
@font-face {
  font-family:'JetBrains Mono';
  src:url('/assets/fonts/JetBrainsMono.woff2') format('woff2');
  font-weight:100 800; font-display:swap;
}
