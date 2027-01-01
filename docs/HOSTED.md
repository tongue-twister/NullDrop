# Hosting NullDrop — deployment recipe

This document covers running a public NullDrop relay (like `nulldrop.com`)
for other people to use. For a personal relay on your own machine, see
[`docs/INSTALL.md`](INSTALL.md#hosting-modes) ("Hosting modes").

## Sizing

- **VPS:** Hetzner CX22 (~5 EUR/month) is enough for 5,000–10,000 drops per
  month. Upgrade to CX32 (7 EUR) or CX42 (15 EUR) if disk exceeds 20 GB or
  bandwidth approaches 20 TB.
- **Domain:** any. Recommended: `nulldrop.com` (or your own).
- **TLS:** automatic via Caddy reverse proxy (or nginx + certbot).

## Free tier (`nulldrop.com`)

Same binary as self-host. The differences are configuration and infra.

### Dedicated system user and env file

Run the relay as an unprivileged user (`nulldrop`), bound strictly to loopback
(`127.0.0.1:8080`) behind your reverse proxy, with secrets stored in an
owner-only `0600` file (`/etc/nulldrop/env`):

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin nulldrop
sudo install -d -o nulldrop -g nulldrop -m 0700 /data
sudo install -d -o root -g nulldrop -m 0750 /etc/nulldrop
sudo install -o nulldrop -g nulldrop -m 0600 /dev/null /etc/nulldrop/env
```

Populate `/etc/nulldrop/env` (`chmod 0600`, readable only by `nulldrop`):

```sh
NULLDROP_BIND=127.0.0.1:8080
NULLDROP_DATA_DIR=/data
NULLDROP_TRUST_PROXY=true
NULLDROP_MAX_DROP_BYTES=1073741824      # 1 GiB per drop
NULLDROP_UNCLAIMED_TTL_SECS=172800      # 48h
NULLDROP_MAX_TOTAL_BYTES=214748364800   # 200 GiB free pool
NULLDROP_GRACE_SECS=300
NULLDROP_UPLOAD_IDLE_SECS=14400         # 4h idle = abandoned upload expires
# Generate with: openssl rand -hex 32
NULLDROP_ADMIN_TOKEN=<64-hex-char-random-token>
```

> **Security note on `NULLDROP_TRUST_PROXY=true`:** Only enable
> `NULLDROP_TRUST_PROXY=true` when `NULLDROP_BIND=127.0.0.1:8080` (never
> `0.0.0.0:8080`) AND your reverse proxy overwrites `X-Forwarded-For` with the
> real client socket address. Otherwise external clients can spoof
> `X-Forwarded-For` to bypass per-IP rate limiting.

Rate limits, PoW, and CORS stay at defaults.

### Hardened systemd unit

Save as `/etc/systemd/system/nulldrop.service`:

```ini
[Unit]
Description=NullDrop blind relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=nulldrop
Group=nulldrop
EnvironmentFile=/etc/nulldrop/env
ExecStart=/usr/local/bin/nulldrop relay serve
Restart=on-failure
RestartSec=5

# Sandboxing & least privilege
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/data
PrivateTmp=true
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictNamespaces=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
```

Enable and start:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now nulldrop
```

### Caddy reverse proxy

```caddyfile
nulldrop.com {
    # Optional: route automated license vending sidecar on the same origin
    # handle /buy/* {
    #     reverse_proxy 127.0.0.1:8090 {
    #         header_up X-Forwarded-For {remote_host}
    #     }
    # }
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Forwarded-For {remote_host}
    }
}
```

Caddy handles TLS automatically and has no default request body size limit,
so no extra configuration is needed for batched chunk transfers.

### Automated payments (optional, `v2.6.0+`)

To let users purchase single-use paid-tier licenses directly from the web UI
without accounts or emails, run the isolated vending sidecar
(`nulldrop vending serve`, bound to `127.0.0.1:8090`), uncomment the `/buy/*`
reverse-proxy block above, and set `NULLDROP_PAYMENT_URL=/buy` alongside
`NULLDROP_LICENSE_PUBKEY` in `/etc/nulldrop/env`. The relay never holds
`privkey.pem` or payment credentials. See [`docs/PAYMENTS.md`](PAYMENTS.md)
for full BTCPay Server and Docker Compose `--profile payments` instructions.

### Nginx reverse proxy (optional)

If you front NullDrop with nginx, bind NullDrop to `127.0.0.1:8080`, set
`NULLDROP_TRUST_PROXY=true`, overwrite `X-Forwarded-For` with `$remote_addr`
(do **not** use `$proxy_add_x_forwarded_for`, which preserves spoofed client
headers), and raise `client_max_body_size` to at least `10m` (nginx's default
`1m` rejects default 64-chunk batches of ~4.2 MiB with an HTML 413 page):

```nginx
server {
    listen 443 ssl http2;
    server_name nulldrop.com;

    # ssl_certificate / ssl_certificate_key managed by certbot or ACME

    client_max_body_size 10m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
        proxy_request_buffering off;
    }
}
```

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
  atomically with `0600` permissions and persists `license_pubkey` to
  `{data_dir}/relay.json`), issue licenses from the **Issue license** form, and
  toggle `require_license` or `licensed_max_ttl_secs` live under
  **Configuration** (no restart required).
- **Remote admin access:** Set `NULLDROP_ADMIN_TOKEN` in `/etc/nulldrop/env`
  to a random token with at least 32 bytes of entropy (`openssl rand -hex 32`).
  Enter it in the inline password form inside the **Admin** tab (stored in JS
  memory only; cleared when clicking **Lock / Clear token**, leaving the Admin
  tab, or reloading). Failed auth attempts are rate-limited (`429`).
- **Behind a reverse proxy (Caddy/nginx):** Localhost auto-allow is **disabled**
  whenever `NULLDROP_TRUST_PROXY=true` or proxy headers (`X-Forwarded-For`,
  `Forwarded`, `X-Real-IP`, `Via`, `X-Forwarded-Proto`, `X-Forwarded-Host`,
  `CF-Connecting-IP`, `True-Client-IP`) are present. `NULLDROP_ADMIN_TOKEN` is
  **mandatory** for admin access behind any proxy.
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
