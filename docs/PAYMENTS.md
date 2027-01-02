# Automated Payments & License Vending (`v2.6.0+`)

NullDrop includes an optional, isolated payment and license vending server
(`nulldrop vending serve`) that lets public relay operators sell single-use
paid-tier licenses automatically without accounts, emails, or subscriptions.

## Security Architecture (Key & Database Isolation)

The payment vending server runs as a **separate process** from the blind relay:

- **Blind relay (`nulldrop relay serve`):** holds **only** the Ed25519 public
  key (`NULLDROP_LICENSE_PUBKEY`) to verify incoming `ndl1.` license blobs. It
  never holds `privkey.pem`, payment API keys, webhook secrets, or billing data.
- **Vending server (`nulldrop vending serve`):** holds the Ed25519 signing
  private key (`privkey.pem`, `0600`), payment provider credentials, and its
  own SQLite database (`vending.db`, `0600`). It never sees files, drop IDs, or
  decryption keys.
- **Auto-purge:** settled and unpaid orders are automatically deleted from
  `vending.db` 24 hours after settlement/creation by a background sweeper.
- **Same-origin CSP:** mount `/buy/*` on the same origin as the relay behind
  your reverse proxy (Caddy or nginx). The web client's strict CSP
  (`connect-src 'self'`) stays untouched.
- **Fragment claim handoff:** if a buyer returns via redirect, the one-time
  `claim_secret` is passed in the URL `#buy-claim=<invoice_id>.<claim_secret>`
  fragment (never a query string), stripped immediately via
  `history.replaceState`, and sent only via `Authorization: Bearer`.

---

## Quick Local Test (`demo` Provider)

The built-in `demo` provider lets you test the full purchase -> settle ->
auto-fill -> encrypted upload flow locally in 30 seconds without BTCPay Server.

> **Safety guard:** `NULLDROP_VENDING_PROVIDER=demo` **refuses to start**
> unless `NULLDROP_VENDING_BIND` resolves strictly to a loopback address
> (`127.0.0.1` or `[::1]`).

```sh
# 1. Generate a dedicated Ed25519 license keypair
mkdir -p ./vending-data ./relay-data
nulldrop license keygen --out ./vending-data/privkey.pem --pub ./relay-data/pubkey.txt

# 2. Start the vending server in demo mode (loopback only)
NULLDROP_VENDING_PROVIDER=demo \
NULLDROP_VENDING_BIND=127.0.0.1:8090 \
NULLDROP_VENDING_DATA_DIR=./vending-data \
NULLDROP_VENDING_PRIVKEY=./vending-data/privkey.pem \
NULLDROP_VENDING_PUBLIC_URL=http://127.0.0.1:8080 \
nulldrop vending serve

# 3. Start the relay with pubkey + payment URL advertised
NULLDROP_BIND=127.0.0.1:8080 \
NULLDROP_DATA_DIR=./relay-data \
NULLDROP_LICENSE_PUBKEY=@./relay-data/pubkey.txt \
NULLDROP_PAYMENT_URL=/buy \
nulldrop relay serve
```

Front both on `http://127.0.0.1:8080` (e.g., Caddy routing `/buy/*` to
`127.0.0.1:8090` and everything else to `127.0.0.1:8080`), then open the web
UI, click **Upgrade**, choose a tier, and click **Simulate Payment Settled** on
the local demo checkout page.

---

## Production Setup with BTCPay Server

[BTCPay Server](https://btcpayserver.org/) provides non-custodial Bitcoin and
Lightning payments with zero buyer PII and zero third-party payment SDKs.

### 1. Generate the Ed25519 Keypair

```sh
sudo install -d -o nulldrop-vending -g nulldrop-vending -m 0700 /var/lib/nulldrop-vending
sudo -u nulldrop-vending nulldrop license keygen \
  --out /var/lib/nulldrop-vending/privkey.pem \
  --pub /etc/nulldrop/pubkey.txt
```

Keep `privkey.pem` readable **only** by the `nulldrop-vending` user (`0600`).
Give the relay user read access **only** to `/etc/nulldrop/pubkey.txt`.

### 2. Configure BTCPay Server (Greenfield API & Webhook)

1. In BTCPay Server -> **Account -> Manage Account -> API Keys**, create an
   API key with the **`btcpay.store.cancreateinvoice`** permission for your
   store.
2. In BTCPay Server -> **Store -> Settings -> Webhooks**, add a webhook:
   - **Payload URL:** `https://nulldrop.example/buy/webhooks/btcpay`
   - **Secret:** copy the generated webhook secret (`NULLDROP_BTCPAY_WEBHOOK_SECRET`).
   - **Events:** select **A payment has been settled (`InvoiceSettled`)**.

### 3. Configure Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `NULLDROP_VENDING_BIND` | No | `127.0.0.1:8090` | Listen address |
| `NULLDROP_VENDING_DATA_DIR` | No | `./vending-data` | Directory for `vending.db` (`0600`) |
| `NULLDROP_VENDING_PRIVKEY` | Yes | *(none)* | Path to Ed25519 `privkey.pem` (`0600`) |
| `NULLDROP_VENDING_PROVIDER` | No | `btcpay` | `btcpay` or `demo` (loopback only) |
| `NULLDROP_VENDING_PUBLIC_URL` | No | `http://127.0.0.1:8080` | Public relay origin for post-checkout redirect |
| `NULLDROP_VENDING_TIERS_FILE` | No | *(built-in defaults)* | Optional JSON file overriding tiers & prices |
| `NULLDROP_VENDING_TRUST_PROXY` | No | `false` | Trust `X-Forwarded-For` from loopback reverse proxy |
| `NULLDROP_BTCPAY_URL` | If `btcpay` | *(none)* | BTCPay Server base URL (`https://...`) |
| `NULLDROP_BTCPAY_STORE_ID` | If `btcpay` | *(none)* | BTCPay store ID |
| `NULLDROP_BTCPAY_API_KEY` | If `btcpay` | *(none)* | BTCPay Greenfield API key |
| `NULLDROP_BTCPAY_WEBHOOK_SECRET` | If `btcpay` | *(none)* | Webhook HMAC-SHA256 secret (`BTCPay-Sig`) |

### 4. Default Tiers & Custom `--tiers-file`

Built-in default tiers:

| Tier ID | Label | Price | Max Drop Size | Max Retention | License Validity |
| --- | --- | --- | --- | --- | --- |
| `plus` | Plus | €1.00 | 5 GiB | 7 days | 30 days |
| `pro` | Pro | €3.00 | 25 GiB | 30 days | 30 days |
| `vault` | Vault | €10.00 | 50 GiB | 90 days | 30 days |
| `enterprise` | Enterprise | €30.00 | 100 GiB | 90 days | 60 days |

To customize prices, currency, or limits without recompiling, pass
`--tiers-file /etc/nulldrop-vending/tiers.json` (or `NULLDROP_VENDING_TIERS_FILE`):

```json
[
  {
    "id": "plus",
    "label": "Plus",
    "price_cents": 100,
    "currency": "EUR",
    "max_drop_bytes": 5368709120,
    "max_ttl_secs": 604800,
    "valid_days": 30
  }
]
```

### 5. Reverse Proxy Routing (Caddy & Nginx)

Route `/buy/*` to `127.0.0.1:8090` and everything else to `127.0.0.1:8080`,
and set `NULLDROP_PAYMENT_URL=/buy` on the relay.

**Caddy:**

```caddyfile
nulldrop.example {
    handle /buy/* {
        reverse_proxy 127.0.0.1:8090 {
            header_up X-Forwarded-For {remote_host}
        }
    }
    handle {
        reverse_proxy 127.0.0.1:8080 {
            header_up X-Forwarded-For {remote_host}
        }
    }
}
```

**Nginx:**

```nginx
location /buy/ {
    proxy_pass http://127.0.0.1:8090;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

### 6. Docker Compose (`--profile payments`)

```sh
docker compose --profile payments up -d
```

Place `privkey.pem` in the `vending-data` volume and configure the `NULLDROP_BTCPAY_*`
and `NULLDROP_VENDING_PUBLIC_URL` environment variables (see `docker-compose.yml`).

### 7. Backups & Operations

- **Key backup:** back up `privkey.pem` **and `{vending_data_dir}/epochs/`**
  (monthly RSA-2048 `YYYY-MM.pem` epoch signing keys, `0600`) offline in an
  encrypted vault. Losing `privkey.pem` prevents issuing new licenses and
  signing new epoch certificates; losing `{vending_data_dir}/epochs/` during an
  active month would force an emergency epoch reset on the relay and break
  in-flight blind-mint retries for that month. Existing signed licenses and
  already-minted `ndc1.` credits continue to verify against pinned relay keys
  until they expire.
- **Database:** `vending.db` stores only ephemeral 24-hour orders (no buyer PII).
  Backups are optional; standard SQLite online backup (`sqlite3 vending.db ".backup backup.db"`)
  works cleanly in WAL mode.
