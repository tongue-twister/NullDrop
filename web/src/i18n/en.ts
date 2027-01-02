// English (source of truth) UI strings for NullDrop web client.
// Admin panel stays English-only and is intentionally not localized.

export const en = {
  "brand.name": "NullDrop",
  "brand.home_aria": "NullDrop home",

  "header.nav_aria": "Primary navigation",
  "header.tab.send": "Send",
  "header.tab.receive": "Receive",
  "header.theme.to_dark": "Dark",
  "header.theme.to_light": "Light",
  "header.theme.to_dark_aria": "Switch to dark theme",
  "header.theme.to_light_aria": "Switch to light theme",
  "header.language.toggle": "Language",
  "header.relay.unreachable": "unreachable",

  "clearnet.banner.text":
    "This relay is not over Tor. It can see your IP address.",

  "unsupported.title": "Browser not supported",
  "unsupported.text":
    "This browser lacks required encryption support. In Tor Browser, use Standard security level (Safer and Safest disable required browser features).",

  "send.section_aria": "Send a file",
  "send.title": "Send",
  "send.subtitle":
    "Files are encrypted in this browser. The relay stores ciphertext only.",
  "send.mode.file": "File",
  "send.mode.text": "Text",
  "send.text.label": "Secret content",
  "send.text.placeholder":
    "Paste the secret here. It is encrypted in your browser before upload.",
  "send.text.name_label": "Filename (encrypted inside the drop)",
  "send.text.counter": "{chars} chars ({size})",
  "send.diceware.button": "Generate strong passphrase",
  "send.diceware.entropy": "{bits} bits of entropy",
  "send.drop_overlay.text": "Drop files anywhere to encrypt",
  "send.dropzone.aria": "Choose or drop files to encrypt and upload",
  "send.dropzone.input_aria": "Choose files",
  "send.dropzone.title": "No files staged. Drop files or select.",
  "send.dropzone.hint": "Drop multiple files to bundle, or paste (Ctrl+V / Cmd+V).",
  "send.file.remove_aria": "Remove selected file",
  "send.multifile.label": "{count} files selected",
  "send.multifile.total": "{size} total",
  "send.multifile.remove": "Remove",
  "send.multifile.add_more": "Add files",
  "send.multifile.clear_all": "Clear all",
  "send.multifile.license_notice":
    "This relay requires a license code. Multi-file sends need one license per file, so send files one at a time.",
  "send.multifile.cap_notice":
    "Only the first {max} files will be processed. Send the rest in another batch.",
  "send.multifile.uploading_item": "Uploading {current}/{total}: {name}",
  "send.license.label": "License code",
  "send.license.placeholder.required": "Required: paste your license blob",
  "send.license.placeholder.optional":
    "Optional: paste a license blob for larger files or longer retention",
  "send.ttl.label": "Drop retention",
  "send.ttl.default": "Default (free tier)",
  "send.ttl.days": "{n} days",
  "send.password.label": "Password (optional)",
  "send.password.placeholder": "Leave empty for unprotected link",
  "send.password.toggle.show": "Show",
  "send.password.toggle.hide": "Hide",
  "send.password.toggle.show_aria": "Show password",
  "send.password.toggle.hide_aria": "Hide password",
  "send.omit_filename.label": "Omit filename from encrypted metadata",
  "send.button.encrypt": "Encrypt and upload",
  "send.button.cancel": "Cancel upload",
  "send.keep_open": "Keep this tab open until the upload finishes.",

  "send.receipt.file": "File",
  "send.receipt.size": "Size",
  "send.receipt.expires": "Expires",
  "send.receipt.unnamed": "unnamed",
  "send.receipt.bundle": "{count} files (bundle)",

  "split_url.sent_to_relay": "sent to relay",
  "split_url.never_sent": "never sent to relay",
  "split_url.password_locked": "password-locked key",
  "split_url.redacted": "[held in memory]",
  "split_url.redacted_pw": "p1.[password-locked]",

  "send.success.title": "Receipt",
  "send.success.url_aria": "Share URL",
  "send.success.copy_aria": "Copy share URL",
  "send.success.copy_link": "Copy link",
  "send.success.copy_cli": "Copy CLI",
  "send.success.copy_cli_aria": "Copy CLI receive command",
  "send.success.copy": "Copy",
  "send.success.copied": "Copied",
  "send.success.show_qr": "Show QR",
  "send.success.hide_qr": "Hide QR",
  "send.success.qr_scan_hint": "Scan to open on mobile",
  "send.success.qr_pw_caption": "Password not included in QR",
  "send.success.password_warning":
    "Password-protected link. Share the password separately. If lost, the file cannot be decrypted.",
  "send.success.copy_password": "Copy password",
  "send.success.download_qr": "Download QR (SVG)",
  "send.success.download_qr_aria": "Download QR code as SVG",
  "send.success.send_another": "Send another file",
  "send.success.title_multi": "Receipts",
  "send.success.hint_multi":
    "Each file is an independent one-time drop.",
  "send.success.copy_all": "Copy all links",
  "send.success.copy_all_copied": "Copied all",

  "send.pause.title": "Upload interrupted",
  "send.pause.text":
    "Check your connection and resume, or cancel to discard this upload.",
  "send.pause.resume": "Resume upload",
  "send.pause.cancel": "Cancel",
  "send.pause.reloading":
    "Reloading or closing this tab discards upload progress. The CLI supports resume across restarts.",

  "send.result.file_row": "{filename} ({size})",
  "send.result.row_ok": "Uploaded",
  "send.result.row_error": "Failed",
  "send.result.row_copy": "Copy link",
  "send.result.row_qr": "Show QR",

  "send.warning.title": "This link only works while this relay is running",
  "send.warning.text":
    "If the relay stops, this link is unreachable until it starts again before expiry.",
  "send.warning.expiry_prefix": "Drop expires: ",
  "send.warning.options_title":
    "To keep the link available after closing this window:",
  "send.warning.label_bg": "Background:",
  "send.warning.label_docker": "Recommended (survives reboot):",
  "send.warning.more_prefix": "Full setup: ",
  "send.expiry.days_hours": "in {d}d {h}h",
  "send.expiry.hours_mins": "in {h}h {m}m",

  "receive_info.aria": "Receive instructions",
  "receive_info.title": "Receive",
  "receive_info.text":
    "Open a NullDrop link (/d/<id>#<key>) to decrypt and download a file locally.",
  "receive_info.input_label": "Paste a NullDrop link",
  "receive_info.input_placeholder": "https://.../d/<id>#<key>",
  "receive_info.open": "Open",
  "receive_info.error.invalid": "Enter a valid NullDrop link (/d/<id>#<key>).",
  "receive_info.error.cross_origin":
    "This link belongs to a different relay. Open it directly in your browser address bar.",
  "receive_info.back": "Back to Send",

  "receive.section_aria": "Receive a file",
  "receive.title": "Receive",
  "receive.subtitle":
    "Files are encrypted in this browser. The relay stores ciphertext only.",
  "receive.manifest.file": "File",
  "receive.manifest.protection": "Protection",
  "receive.manifest.lifecycle": "Lifecycle",
  "receive.manifest.protection_plain": "AES-256-GCM",
  "receive.manifest.protection_pw": "AES-256-GCM, password protected (Argon2id)",
  "receive.manifest.lifecycle_val":
    "Unrecoverable from relay after one successful claim",
  "receive.password_prompt": "Password required to unwrap the key.",
  "receive.password.note": "Wrong password does not burn this link.",
  "receive.password.label": "Password",
  "receive.button.unlock": "Unlock",
  "receive.password.status": "Deriving key (Argon2id m=64 MiB, t=3, p=4)...",
  "receive.password.error":
    "Invalid password or corrupted link. The link is still intact.",
  "receive.saveas.label": "Save as",
  "receive.saveas.hint": "Local filename only, never sent to the relay.",
  "receive.button.claim": "Unlock and download",
  "receive.warning.claimed":
    "Drop claimed. Do not reload this tab until the download finishes.",
  "receive.warning.large_file":
    "This file is large. For best results, use the CLI (nulldrop receive) or Chrome/Edge. This browser buffers the file in memory.",
  "receive.success.saved": "File saved. This link is now dead.",
  "receive.success.saved_unconfirmed":
    "File saved. Could not confirm immediate deletion; this link expires at {ts}.",
  "receive.success.bundle_ready":
    "Bundle decrypted ({count} files). This link is now dead.",
  "receive.success.bundle_ready_unconfirmed":
    "Bundle decrypted ({count} files). Could not confirm immediate deletion; this link expires at {ts}.",
  "receive.bundle.summary": "{count} files, {size} total",
  "receive.bundle.col_file": "File",
  "receive.bundle.col_size": "Size",
  "receive.bundle.download": "Download",
  "receive.bundle.saved": "Saved",
  "receive.bundle.download_all": "Download all",
  "receive.success.copy_hash_aria": "Copy SHA-256 hash",
  "receive.success.send_another": "Send a file",
  "receive.view_as_text": "View as text",
  "receive.text_preview.copy": "Copy text",

  "crypto.engine.webcrypto": "WebCrypto AES-256-GCM",
  "crypto.engine.wasm": "WASM AES-256-GCM",

  "progress.initializing": "Initializing encryption...",
  "progress.pow_request": "Requesting proof-of-work challenge...",
  "progress.pow_solving": "Solving proof-of-work (difficulty {n})...",
  "progress.pow_retrying": "Proof-of-work expired, retrying once...",
  "progress.creating_drop": "Creating drop...",
  "progress.deriving_pw": "Deriving key (Argon2id m=64 MiB, t=3, p=4)...",
  "progress.claiming": "Claiming drop...",
  "progress.cancelled": "Upload cancelled.",
  "progress.rate_limited_retry": "Rate limited. Retrying in {s}s...",
  "progress.transient_retry": "Transient relay error ({status}). Retrying...",
  "progress.network_retry": "Network error. Retrying...",

  "error.invalid_link": "This drop link is invalid.",
  "error.missing_key": "The decryption key is missing from this link.",
  "error.malformed_key": "The decryption key in this link is malformed.",
  "error.unsupported_version": "Unsupported link version.",
  "error.fragment_detail":
    "Open the complete link including the # fragment.",
  "error.reload_link_detail": "Reload the original share link to retry.",
  "error.expired": "This drop is no longer available.",
  "error.expired_detail":
    "It was already claimed, deleted, or expired.",
  "error.not_ready": "Upload is still in progress.",
  "error.not_ready_detail":
    "Wait a few seconds for the sender to finish and try again.",
  "error.rate_limited": "Rate limited. Wait and try again.",
  "error.rate_limited_secs":
    "Rate limited. Wait {seconds} seconds and try again.",
  "error.rate_limited_detail":
    "Wait before retrying, or route through Tor to change your exit IP.",
  "error.too_large": "File exceeds the relay size limit.",
  "error.too_large_detail":
    "Ask the relay operator to raise NULLDROP_MAX_DROP_BYTES, or use a license with a higher limit.",
  "error.storage_full":
    "Relay storage is full. Try again later or use a different relay.",
  "error.storage_full_detail":
    "The relay disk quota is full.",
  "error.upload_interrupted": "Upload interrupted. Start a new drop.",
  "error.upload_interrupted_detail":
    "The upload state was interrupted.",
  "error.pow_failed": "Proof-of-work verification failed. Try again.",
  "error.pow_failed_detail":
    "Repeated failures may indicate system clock skew.",
  "error.license_required":
    "This relay requires a license code. Enter a license above, or use a free relay.",
  "error.license_required_detail":
    "Enter your license code above or use a free relay.",
  "error.license_invalid": "License code is invalid or malformed.",
  "error.license_invalid_detail":
    "Check that the entire ndl1.... string was pasted without truncation.",
  "error.license_expired": "License code has expired.",
  "error.license_expired_detail":
    "Request a new license from the operator.",
  "error.license_not_yet_valid": "License code is not yet valid.",
  "error.license_not_yet_valid_detail": "Check your system clock.",
  "error.license_used": "This license code has already been used.",
  "error.license_used_detail":
    "Each license is single-use. Request a new one from the operator.",
  "error.credit_used": "Quota credit has already been spent.",
  "error.credit_used_detail":
    "Halted without auto-skipping to prevent cross-drop linkability. Get a fresh Tor circuit and remove the spent credit before retrying.",
  "error.credit_invalid": "Quota credit is invalid or malformed.",
  "error.credit_invalid_detail":
    "Check that the ndc1. credit token or .ndcredits passbook was not corrupted.",
  "error.credit_expired": "Quota credit epoch has expired.",
  "error.credit_expired_detail":
    "Credits are valid for 90 days from the start of their epoch month.",
  "error.credit_limit_exceeded": "Drop exceeds the relay's maximum credit size limit.",
  "error.credit_limit_exceeded_detail":
    "Choose a smaller file or split into multiple drops.",
  "error.epoch_unknown": "Credit epoch key is not pinned on this relay.",
  "error.epoch_unknown_detail":
    "Include the # epoch_cert:<kid>:<cert> line from your .ndcredits passbook.",
  "error.epoch_cert_invalid": "Epoch certificate is invalid or untrusted.",
  "error.epoch_cert_invalid_detail":
    "The relay rejected the epoch certificate signature or key fingerprint.",
  "error.insufficient_credits": "Not enough quota credits loaded.",
  "error.insufficient_credits_detail":
    "Load more .ndcredits or buy a credit pack before uploading.",
  "error.network": "Network error. Check your connection and try again.",
  "error.network_detail": "Could not reach the relay.",
  "error.relay": "Relay error. Try again.",
  "error.relay_detail":
    "Verify your connection and try again if the drop has not expired.",
  "error.retry": "Try again.",
  "error.decryption_failed": "Decryption failed.",
  "error.decryption_failed_detail":
    "Check the password and that the full link including #p1. or the key fragment is intact.",
  "error.newer_version": "Newer NullDrop version required.",
  "error.newer_version_detail":
    "This drop was created by a newer version of NullDrop. Please update to decrypt.",
  "error.text_empty": "Enter some text to encrypt first.",
  "error.text_too_large":
    "Text content is too large ({size}). Use a file instead, or raise the relay size limit.",
  "error.bundle_invalid_filename": "Invalid filename in bundle: {name}",
  "error.bundle_invalid_filename_detail":
    "Rename the file to a valid non-empty filename without reserved names or forbidden characters.",
  "error.bundle_duplicate_filename": "Duplicate filename in bundle: {name}",
  "error.bundle_duplicate_filename_detail":
    "All files in a bundle must have unique names (case-insensitive).",
  "error.bundle_metadata_too_large":
    "Bundle metadata exceeds 4 KiB limit; send fewer files or shorter filenames.",
  "error.bundle_metadata_too_large_detail":
    "Reduce the number of files or shorten their filenames and try again.",
  "error.bundle_invalid_manifest": "Bundle manifest is invalid or corrupted.",
  "error.bundle_invalid_manifest_detail":
    "The decrypted bundle metadata failed validation. No files were exposed.",

  "footer.a3_label": "Threat model notice (A3):",
  "footer.a3_text":
    " A global passive observer watching both sender and receiver can correlate traffic timing. Tor raises the cost of traffic correlation, but does not solve it.",
  "footer.font_licenses": "Font licenses (SIL OFL 1.1)",
  "footer.docs_link": "Docs",
  "footer.status_transparency": "Status & Transparency",

  "send.success.share_link": "Share",
  "send.success.revoke_btn": "Burn / Revoke now",
  "send.success.revoke_confirm": "Click again to permanently delete",
  "send.success.revoked_notice":
    "Drop permanently deleted from relay. This link is no longer valid.",

  "status.modal.title": "Relay Status & Epoch Transparency",
  "status.modal.subtitle":
    "Public zero-PII relay metadata and active monthly RSA-2048 epoch key fingerprints for independent anti-key-tagging verification.",
  "status.modal.loading": "Loading relay status...",
  "status.modal.version": "Version",
  "status.modal.uptime": "Uptime",
  "status.modal.credits": "Blind credits",
  "status.modal.credits_on": "Enabled",
  "status.modal.credits_off": "Disabled",
  "status.modal.no_epochs": "No active monthly epoch keys pinned yet.",
  "status.modal.epoch_label": "Epoch",
  "status.modal.copy_fp": "Copy SHA-256",
  "status.modal.error": "Could not load relay status. Try again.",

  "admin.auth.title": "Admin authentication",
  "admin.auth.label": "Admin token",
  "admin.auth.unlock": "Unlock",
  "admin.auth.lock": "Lock / Clear token",

  "payment.header_btn": "Upgrade",
  "payment.buy_license_btn": "Buy a license",
  "payment.upgrade_btn": "Buy license",
  "payment.upgrade_banner_fit":
    "Selected files ({size}) exceed the free limit ({limit}). Unlock {tier} ({price}) for this drop.",
  "payment.upgrade_banner_generic":
    "Selected files ({size}) exceed the free limit ({limit}). Buy a single-use license to raise the limit.",
  "payment.modal.title": "Buy a single-use license",
  "payment.modal.subtitle":
    "No account or email required. Each license unlocks one larger or longer-lived encrypted drop.",
  "payment.modal.close_aria": "Close",
  "payment.modal.tier_meta": "Up to {size}, {days}d retention",
  "payment.modal.continue": "Continue to payment",
  "payment.modal.creating": "Creating invoice...",
  "payment.modal.waiting": "Waiting for payment confirmation...",
  "payment.modal.open_checkout": "Open payment page",
  "payment.modal.cancel": "Cancel",
  "payment.modal.ready_title":
    "Payment confirmed. Your single-use license is ready.",
  "payment.modal.use_license": "Use this license",
  "payment.modal.copy_license": "Copy license",
  "payment.modal.error_load": "Could not load payment tiers. Try again.",
  "payment.modal.error_checkout": "Could not start checkout. Try again.",
  "payment.modal.error_expired": "This payment order has expired.",
  "payment.modal.error_poll": "Could not verify payment status. Try again.",
  "payment.buy_credits_btn": "Buy quota",
  "payment.modal.title_credits": "Buy blind-signed quota",
  "payment.modal.subtitle_credits":
    "No account or email required. Quota is billed in 256 MiB (0.25 GiB) increments (<= 30d retention; 2× for 31–90d) and is cryptographically unlinkable.",
  "payment.modal.tier_meta_credits": "{gib} · up to {size}",
  "payment.modal.mint_title":
    "Payment confirmed. Mint your blind-signed quota credits.",
  "payment.modal.mint_redirect_note":
    "Returned from checkout. You can return to your original tab or mint your credits directly here.",
  "payment.modal.mint_btn": "Payment Confirmed — Mint & Download Passbook",
  "payment.modal.mint_btn_redirect": "Mint Credits Here",
  "payment.modal.minting": "Blinding, minting, and verifying credits...",
  "payment.modal.mint_done_title":
    "{gib} loaded and ready to use — no pasting needed.",
  "payment.modal.mint_done_hint":
    "A backup passbook ({filename}) was saved to your Downloads folder. Drag it onto NullDrop anytime to restore quota on another browser or device.",
  "payment.modal.mint_done_close": "Start uploading →",
  "payment.modal.mint_done_redownload": "Download backup again",
  "payment.modal.error_already_minted":
    "This order was already minted in another tab or session. Check your downloaded .ndcredits passbook or return to the original tab.",
  "payment.modal.error_mint":
    "Could not mint quota credits. Retry to send the exact same blinded request safely.",
  "payment.modal.error_epoch_mismatch":
    "Epoch key mismatch between vending and relay (possible key-tagging). Minting aborted.",

  "send.credits.label": "Quota",
  "send.credits.buy_btn": "Buy quota",
  "send.credits.balance": "{gib} available",
  "send.credits.balance_empty": "No quota loaded",
  "send.credits.load_file": "Load",
  "send.credits.open_inplace": "Link file",
  "send.credits.clear": "Clear",
  "send.credits.remember": "Remember quota in this browser",
  "send.quota.advanced_summary": "Paste code or legacy license",
  "send.credits.download_remaining":
    "Download {gib} passbook (.ndcredits)",
  "send.credits.save_inplace": "Save passbook in place",
  "send.credits.saved_inplace": "Saved",
  "send.credits.paste_placeholder":
    "Paste ndc1. passbook or ndl1. license...",
  "send.credits.parse_error": "Invalid credit token or passbook format.",
  "send.credits.cost_estimate":
    "Estimated cost: {gib} ({mult}× retention)",
  "send.credits.cost_insufficient":
    "Insufficient quota: need {gib} ({mult}×), have {available}.",
  "send.credits.unpinned_conflict":
    "Cannot combine two unpinned epoch keys in initial drop creation; mint or load same-epoch credits, or pin an epoch first.",
  "send.credits.mutual_exclusion_license":
    "Credits and single-use license codes are mutually exclusive.",
  "send.credits.receipt_remaining":
    "Remaining quota: {gib}",
  "send.credits.credit_used_title":
    "Upload halted: credit already spent (403 CREDIT_USED)",
  "send.credits.credit_used_body":
    "Stopped immediately without trying another credit. Auto-skipping could link this drop to a previous drop on the relay. Open a fresh Tor circuit before retrying, or explicitly remove the spent credit below.",
  "send.credits.credit_used_skip_btn": "Remove spent credit & continue",
} as const;

export type MessageKey = keyof typeof en;
