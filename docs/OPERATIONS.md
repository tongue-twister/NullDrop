# NullDrop — Day-to-Day Operations Guide

This guide covers routine operations for hosted NullDrop relay operators.
For initial deployment, see [`docs/HOSTED.md`](HOSTED.md).

## Admin token

- **Entropy:** MUST be at least 32 random bytes (256-bit). Generate with:
  ```sh
  openssl rand -hex 32
  ```
- **Storage:** Environment variable only (`NULLDROP_ADMIN_TOKEN`). Never store
  the admin token in `{data_dir}/relay.json` or commit it to version control.
- **Rate limiting note:** Admin auth endpoints do not enforce per-IP rate
  limiting in v1.8.0; security relies on high-entropy tokens (>= 256-bit) and
  TLS termination in front of the relay.
- **Rotation:** Update `NULLDROP_ADMIN_TOKEN` in the service unit / environment
  and restart the relay.
- **If leaked:** Restart immediately with a fresh token and review logs for
  `admin_*` events during the exposure window.

## License signing key

- **Location:** `{data_dir}/privkey.pem` (`0600` on Unix). Self-hosters who do
  not use the web admin panel for issuance may keep the private key offline and
  configure only `license_pubkey`.
- **Backup:** Back up `{data_dir}/privkey.pem` to encrypted external storage.
  If the private key is lost, you can no longer issue new licenses for that
  public key (though existing licenses remain verifiable until rotation).
- **Rotation:** Click **Regenerate keypair** in the Admin panel (which moves
  the existing key to `privkey.pem.bak-<unix_ts>` and updates `relay.json`), or
  replace `privkey.pem` and update `relay.json`. All previously issued licenses
  become invalid immediately.
- **Compromise:** Rotate immediately, notify active buyers, and reissue
  replacement licenses as needed.

## Selling licenses (manual workflow)

1. Buyer contacts the operator (e.g. via Signal) with desired tier and payment
   method.
2. Operator sends a Lightning invoice or Monero payment address + amount.
3. After payment confirms, operator issues a single-use license via the Admin
   panel (**Issue license**) or CLI (`nulldrop license issue ...`) and sends
   the `ndl1.<payload>.<sig>` blob back to the buyer.
4. Terms: all sales final. Single-use licenses remain redeemable for
   `valid_days` (default 30) after issuance; once used to create a drop, the
   drop retains the license's `max_ttl_secs` (e.g. 90 days) until claimed.

## Support & refund policy

- **All sales final**, except: if a license code fails due to a relay bug, or
  a drop is deleted prematurely due to a relay bug, reissue a fresh license at
  the operator's discretion.
- **Undecryptable file:** Ask the user to confirm they opened the complete
  share URL including the `#<key>` fragment (the most common support issue is
  copying the link without `#...`).
- **No refunds for "changed my mind":** A license is consumed only on drop
  creation (`POST /v1/drops`), not on failed download attempts; an unused
  license remains valid for its full `valid_days` window.

## Monitoring

- **Logs:** Watch `relay.log` (or `journalctl -u nulldrop` under systemd) for:
  - `license_rejected` events (expired/invalid/reused license attempts)
  - `admin_auth_failed` events (unauthorized admin access attempts)
  - `429` responses (rate-limit spikes)
- **Disk:** Monitor `{data_dir}` usage against `NULLDROP_MAX_TOTAL_BYTES`.
  Alert at 80%.
- **Bandwidth:** Monitor VPS provider dashboards. Alert at 80% of monthly cap.
- **Privacy invariant:** No PII, file content, DEKs, raw drop IDs, or license
  blobs are ever logged. Monitoring MUST operate strictly on the existing
  structured event allowlist.

## Incident response template

1. **Detect:** Alert fires or user/abuse report arrives.
2. **Isolate:** Block abusive IP at firewall, rotate/disable
   `NULLDROP_ADMIN_TOKEN`, or rotate license keypair if compromised.
3. **Assess:** Determine exposed scope (by design, the relay holds only
   ciphertext and drop metadata — never plaintext, filenames, or DEKs).
4. **Notify:** Contact affected users if applicable.
5. **Fix:** Patch, verify, and redeploy.
6. **Post-mortem:** Publish a factual summary if user-facing.
