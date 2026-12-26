# Hosting NullDrop — deployment recipe

This document covers running a public NullDrop relay (like `nulldrop.com`)
for other people to use. For a personal relay on your own machine, see
[`docs/INSTALL.md`](INSTALL.md#hosting-modes) ("Hosting modes").

## Sizing

- **VPS:** Hetzner CX22 (~5 EUR/month) is enough for 5,000–10,000 drops per
  month. Upgrade to CX32 (7 EUR) or CX42 (15 EUR) if disk exceeds 20 GB or
  bandwidth approaches 20 TB.
- **Domain:** any. Recommended: `nulldrop.com` (or your own).
- **TLS:** automatic via Caddy reverse proxy.

## Free tier (`nulldrop.com`)

Same binary as self-host. The differences are configuration and infra.

### Env vars

```sh
NULLDROP_BIND=0.0.0.0:8080
NULLDROP_DATA_DIR=/data
NULLDROP_MAX_DROP_BYTES=1073741824      # 1 GiB per drop
NULLDROP_UNCLAIMED_TTL_SECS=172800      # 48h
NULLDROP_MAX_TOTAL_BYTES=214748364800   # 200 GiB free pool
NULLDROP_GRACE_SECS=300
NULLDROP_UPLOAD_IDLE_SECS=14400         # 4h idle = abandoned upload expires
```

Rate limits, PoW, and CORS stay at defaults.

### Systemd unit

Save as `/etc/systemd/system/nulldrop.service`:

```ini
[Unit]
Description=NullDrop relay
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/nulldrop relay serve
Restart=on-failure
RestartSec=5
Environment="NULLDROP_BIND=0.0.0.0:8080"
Environment="NULLDROP_DATA_DIR=/data"
Environment="NULLDROP_MAX_DROP_BYTES=1073741824"
Environment="NULLDROP_UNCLAIMED_TTL_SECS=172800"
Environment="NULLDROP_MAX_TOTAL_BYTES=214748364800"

[Install]
WantedBy=multi-user.target
```

Enable and start:

```sh
systemctl daemon-reload
systemctl enable --now nulldrop
```

### Caddy reverse proxy

```caddyfile
nulldrop.com {
    reverse_proxy 127.0.0.1:8080
}
```

Caddy handles TLS automatically and has no default request body size limit,
so no extra configuration is needed for batched chunk transfers.

### Nginx reverse proxy (optional)

Nginx body size: if you front NullDrop with nginx, raise
`client_max_body_size` to at least `10m`. The default is `1m`, which will
reject batch requests (up to ~4.2 MiB with default
`NULLDROP_MAX_BATCH_CHUNKS=64`) with an HTML 413 page.

### Monitoring

- Disk usage alert at 80% (`prometheus_node_exporter` or a cron script)
- Bandwidth alert at 80% of VPS cap
- Log rotation for `{data_dir}/relay.log` (e.g. `logrotate` with `copytruncate`)

### Abuse handling

- Report channel: `abuse@yourdomain`
- Per-IP rate limits (default): 10/min, 100/h on control bucket
- If abuse spikes: raise `NULLDROP_POW_DIFFICULTY` (e.g. `18`), or add
  firewall rules to block specific IPs (external to NullDrop)
- Manual cleanup: `nulldrop relay admin gc` (removes expired drops)
- For severe abuse: temporarily lower `NULLDROP_MAX_TOTAL_BYTES` to force
  expiry of old drops

## Web admin panel (v1.8.0+)

The relay includes a built-in web admin panel for keypair generation, license
issuance, live configuration updates, and drop management:

- **Localhost access:** Open `http://localhost:8080` on the same machine and
  click the **Admin** tab (shown automatically on loopback when
  `NULLDROP_TRUST_PROXY=false` and `NULLDROP_ADMIN_TOKEN` is unset).
- **Setup flow:** Click **Generate keypair** (writes `{data_dir}/privkey.pem`
  with `0600` permissions and persists `license_pubkey` to
  `{data_dir}/relay.json`), issue licenses from the **Issue license** form, and
  toggle `require_license` or `licensed_max_ttl_secs` live under
  **Configuration** (no restart required).
- **Remote admin access:** Set `NULLDROP_ADMIN_TOKEN` to a random token with at
  least 32 bytes of entropy (e.g., `openssl rand -hex 32`). Paste it into the
  Admin tab prompt when requested (stored in JS memory only, cleared on reload).
- **Behind a reverse proxy (Caddy/nginx):** Localhost auto-allow is **disabled**
  whenever `NULLDROP_TRUST_PROXY=true` or proxy headers (`X-Forwarded-For`,
  `Forwarded`, `X-Real-IP`) are present. `NULLDROP_ADMIN_TOKEN` is **mandatory**
  for admin access behind any proxy.
- **Backup the private key:** Copy `{data_dir}/privkey.pem` to encrypted
  off-box storage. If lost, existing issued licenses cannot be re-verified
  after regenerating.
- **Rotate keypair:** Click **Regenerate keypair** in the Admin tab (moves the
  existing key to `privkey.pem.bak-<unix_ts>` and updates `relay.json`). All
  previously issued licenses become invalid and must be reissued to active
  buyers.

See [`docs/OPERATIONS.md`](OPERATIONS.md) for the day-to-day operator runbook.

## Licenses (v1.7.0+)

Hosted relays can accept Ed25519-signed single-use licenses (`ndl1.<payload>.<sig>`)
for paid tiers (larger drops and up to 90-day unclaimed retention), while
self-hosted relays remain license-free by default.

### Keypair generation

Generate a dedicated Ed25519 keypair with `nulldrop license keygen`:

```sh
nulldrop license keygen --out-priv privkey.pem --out-pub pubkey.txt
```

- Keep `privkey.pem` offline or on a separate issuance host (`chmod 0600`).
  Never commit private keys to git.
- **Environment separation:** Operators MUST generate and use distinct Ed25519
  keypairs per environment (e.g., staging vs. production) so staging or test
  licenses cannot be redeemed on production.

### Relay configuration

Set the public key and optional enforcement env vars on the relay (or persist
them in `{data_dir}/relay.json` via the Admin panel; precedence:
flag > env > file > default):

```sh
NULLDROP_LICENSE_PUBKEY=@/etc/nulldrop/pubkey.txt   # or raw 43-char base64url string
NULLDROP_REQUIRE_LICENSE=false                      # true to require licenses for all drops
NULLDROP_LICENSED_MAX_TTL_SECS=7776000              # 90 days max (range 1..=31536000)
```

Equivalent CLI flags are also available on `nulldrop start`,
`nulldrop relay serve`, and `relay serve`:
`--license-pubkey`, `--require-license`, and `--licensed-max-ttl-secs`.

### Issuing a license

```sh
nulldrop license issue \
  --privkey privkey.pem \
  --tier pro \
  --max-ttl 90d \
  --max-drop-bytes 26843545600 \
  --valid-days 30 \
  --out mylicense.txt
```

Verify a license offline before distributing it:

```sh
nulldrop license check @mylicense.txt --pubkey @pubkey.txt
```

Distribute the license blob out-of-band (e.g., Signal/Monero). See
[`docs/OPERATIONS.md`](OPERATIONS.md) for the full sales and support workflow.
