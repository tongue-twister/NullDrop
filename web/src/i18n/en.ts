// English (source of truth) UI strings for NullDrop web client.
// Admin panel stays English-only and is intentionally not localized.

export const en = {
  "brand.name": "NullDrop",
  "brand.home_aria": "NullDrop home",

  "header.nav_aria": "Primary navigation",
  "header.tab.send": "Send",
  "header.tab.receive": "Receive",
  "header.language.toggle": "Language",

  "clearnet.banner.prefix": "This relay is not served over Tor (.onion). For strong anonymity, use ",
  "clearnet.banner.torBrowser": "Tor Browser",
  "clearnet.banner.suffix": " with an .onion relay, or self-host a relay you trust.",

  "unsupported.title": "Browser not supported",
  "unsupported.text":
    "NullDrop requires JavaScript, WebAssembly, and WebCrypto (crypto.subtle). In Tor Browser, please use Standard security level. Safer and Safest levels are not supported.",

  "send.section_aria": "Send a file",
  "send.title": "One-time encrypted drop",
  "send.subtitle":
    "Encrypted in your browser before upload. The decryption key lives only in the share link fragment and never reaches the relay.",
  "send.dropzone.aria": "Choose or drop a file to encrypt and upload",
  "send.dropzone.input_aria": "Choose a file",
  "send.dropzone.title": "Drop a file here or click to browse",
  "send.dropzone.hint": "Client-side AEAD encryption · Blind relay",
  "send.file.remove_aria": "Remove selected file",
  "send.multifile.label": "{count} files selected",
  "send.multifile.total": "{size} total",
  "send.multifile.remove": "Remove",
  "send.multifile.license_notice":
    "This relay requires a license code. Multi-file sends need one license per file — send files one at a time.",
  "send.multifile.cap_notice":
    "Only the first {max} files will be processed. Send the rest in another batch.",
  "send.multifile.uploading_item": "Uploading {current}/{total}: {name}",
  "send.license.label": "License code",
  "send.license.placeholder.required": "Required — paste your license blob",
  "send.license.placeholder.optional":
    "Optional — paste a license blob for larger files or longer retention",
  "send.ttl.label": "Drop retention",
  "send.ttl.default": "Default (free tier)",
  "send.ttl.days": "{n} days",
  "send.password.label": "Password (optional)",
  "send.password.placeholder": "Leave empty for unprotected link",
  "send.password.toggle.show": "Show",
  "send.password.toggle.hide": "Hide",
  "send.password.toggle.show_aria": "Show password",
  "send.password.toggle.hide_aria": "Hide password",
  "send.button.encrypt": "Encrypt & upload",
  "send.button.cancel": "Cancel upload",
  "send.keep_open": "Keep this tab open until the upload finishes.",

  "send.success.title": "One-time share link",
  "send.success.notice":
    "Anyone with this link can download the file once. The decryption key is in the # fragment and never leaves your device.",
  "send.success.url_aria": "Share URL",
  "send.success.copy_aria": "Copy share URL",
  "send.success.copy": "Copy",
  "send.success.copied": "Copied ✓",
  "send.success.password_warning":
    "Password-protected link. Share the password separately (not via the same URL/QR channel if possible). If lost, the file cannot be decrypted.",
  "send.success.copy_password": "Copy password",
  "send.success.download_qr": "Download QR (SVG)",
  "send.success.download_qr_aria": "Download QR code as SVG",
  "send.success.send_another": "Send another file",
  "send.success.title_multi": "Share these links with your recipient",
  "send.success.hint_multi":
    "Each file is a separate one-time drop. Share each link with its recipient.",
  "send.success.copy_all": "Copy all links",
  "send.success.copy_all_copied": "Copied all ✓",

  "send.pause.title": "Upload interrupted",
  "send.pause.text":
    "Check your connection and try again. Or click Cancel to abandon this upload.",
  "send.pause.resume": "Resume upload",
  "send.pause.cancel": "Cancel",
  "send.pause.reloading":
    "Reloading or closing this tab discards upload progress. The CLI supports resume across restarts.",

  "send.result.file_row": "{filename} · {size}",
  "send.result.row_ok": "Uploaded",
  "send.result.row_error": "Failed",
  "send.result.row_copy": "Copy",
  "send.result.row_copied": "Copied ✓",
  "send.result.row_qr": "QR",

  "send.warning.title": "This link only works while the relay is running",
  "send.warning.text":
    "If you close this terminal or the relay stops, the link becomes unreachable until you start it again — and only if the drop has not expired yet.",
  "send.warning.expiry_prefix": "Drop expires: ",
  "send.warning.options_title":
    "To keep the link available after closing this window:",
  "send.warning.label_bg": "Background:",
  "send.warning.label_docker": "Recommended (survives reboot):",
  "send.warning.more_prefix": "Full setup: ",
  "send.expiry.days_hours": "in {d}d {h}h",
  "send.expiry.hours_mins": "in {h}h {m}m",

  "trust.aria": "Security guarantees",
  "trust.e2ee_aria": "End-to-end encrypted",
  "trust.relay": "Blind relay",
  "trust.onetime": "One-time",
  "trust.onetime_aria": "One-time drop",

  "receive_info.aria": "Receive instructions",
  "receive_info.title": "Receive a file",
  "receive_info.text":
    "Open a NullDrop link to receive a file. Share links carry the drop path and the decryption key in the URL fragment (/d/<id>#<key>) and are decrypted locally in your browser.",
  "receive_info.back": "Back to Send",

  "receive.section_aria": "Receive a file",
  "receive.title": "Encrypted file drop",
  "receive.subtitle":
    "This is a one-time encrypted drop. Clicking below claims the link, decrypts in your browser, and burns the drop on the relay.",
  "receive.password_prompt": "This link is password-protected.",
  "receive.password.label": "Password",
  "receive.button.unlock": "Unlock",
  "receive.password.status": "Verifying...",
  "receive.password.error": "Invalid password or corrupted link",
  "receive.saveas.label": "Save as",
  "receive.saveas.hint": "Local filename only — never sent to the relay.",
  "receive.button.claim": "Download & decrypt",
  "receive.warning.claimed":
    "Drop claimed. Do not reload this tab until the download finishes.",
  "receive.warning.large_file":
    "This file is large. For best results, use the CLI (nulldrop receive) or Chrome/Edge. This browser will buffer the file in memory and may run out of RAM.",
  "receive.success.saved": "File saved. This link is now dead.",
  "receive.success.saved_unconfirmed":
    "File saved. Could not confirm immediate deletion; this link expires at {ts}.",
  "receive.success.copy_hash_aria": "Copy SHA-256 hash",

  "progress.initializing": "Initializing encryption...",
  "progress.pow_request": "Requesting proof-of-work challenge...",
  "progress.pow_solving": "Solving proof-of-work (difficulty {n})...",
  "progress.pow_retrying": "Proof-of-work expired, retrying once...",
  "progress.creating_drop": "Creating drop...",
  "progress.deriving_pw": "Deriving password protection key...",
  "progress.claiming": "Claiming drop...",
  "progress.cancelled": "Upload cancelled.",
  "progress.rate_limited_retry": "Rate limited. Retrying in {s}s...",
  "progress.transient_retry": "Transient relay error ({status}). Retrying...",
  "progress.network_retry": "Network error. Retrying...",

  "error.invalid_link": "Invalid drop link.",
  "error.missing_key": "Missing decryption key in link fragment.",
  "error.malformed_key": "Malformed decryption key in link fragment.",
  "error.unsupported_version": "Unsupported link version.",
  "error.fragment_detail":
    "Check that you opened the complete share link including the #key fragment.",
  "error.reload_link_detail": "Reload the original share link to retry.",
  "error.expired": "Link expired.",
  "error.expired_detail":
    "This drop has already been claimed, deleted, or expired.",
  "error.not_ready": "Upload is still in progress.",
  "error.not_ready_detail":
    "The sender's upload has not finished yet. Wait a few seconds and try again.",
  "error.rate_limited": "Rate limited. Please wait and try again.",
  "error.rate_limited_secs":
    "Rate limited. Please wait {seconds} seconds and try again.",
  "error.rate_limited_detail":
    "Wait before retrying, or route through Tor to change your exit IP.",
  "error.too_large": "File exceeds the relay size limit.",
  "error.too_large_detail":
    "Ask the relay operator to raise NULLDROP_MAX_DROP_BYTES, or use a license with a higher limit.",
  "error.storage_full":
    "Relay storage is full. Try again later or use a different relay.",
  "error.storage_full_detail":
    "The relay's disk quota is full. Try again later or choose another relay.",
  "error.upload_interrupted": "Upload interrupted. Start a new drop.",
  "error.upload_interrupted_detail":
    "The upload state was interrupted. Please start a fresh upload.",
  "error.pow_failed": "Proof-of-work verification failed. Please try again.",
  "error.pow_failed_detail":
    "Try again. Repeated failures may indicate system clock skew.",
  "error.license_required":
    "This relay requires a license code. Enter your license above, or use a free relay.",
  "error.license_required_detail":
    "Enter your license code above, buy one at nulldrop.com, or use a free relay.",
  "error.license_invalid": "License code is invalid or malformed.",
  "error.license_invalid_detail":
    "Check that you pasted the entire ndl1.... string without truncation.",
  "error.license_expired": "License code has expired.",
  "error.license_expired_detail":
    "The validity window has ended. Request a new license from the operator.",
  "error.license_not_yet_valid": "License code is not yet valid.",
  "error.license_not_yet_valid_detail": "Check your system clock.",
  "error.license_used": "This license code has already been used.",
  "error.license_used_detail":
    "Each license is single-use. Request a new one from the operator.",
  "error.network": "Network error. Check your connection and try again.",
  "error.network_detail":
    "Could not reach the relay. Check your connection and try again.",
  "error.relay": "Relay error. Try again.",
  "error.relay_detail":
    "Verify your connection and try again if the drop has not expired.",
  "error.retry": "Please try again.",
  "error.decryption_failed": "Decryption failed",
  "error.decryption_failed_detail":
    "Check your password and that the full link including #... is intact. The key may be invalid or the file corrupted.",

  "footer.a3_label": "Threat model notice (A3):",
  "footer.a3_text":
    " A global passive observer watching both sender and receiver can correlate traffic timing. Tor raises the cost of traffic correlation, but does not solve it.",
  "footer.font_licenses": "Font licenses (SIL OFL 1.1)",
  "footer.docs_link": "Docs",
} as const;

export type MessageKey = keyof typeof en;
