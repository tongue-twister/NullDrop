//! Axum HTTP handlers for `/buy/*` payment & license vending endpoints.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_license::{
    generate_license_id, load_keypair_from_pkcs8_der, sign_blob, LicensePayload,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration as TimeDuration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::config::{PaymentTier, VendingConfig};
use crate::provider::{PaymentProvider, ProviderError};
use crate::ratelimit::{VendingBucket, VendingRateLimiter};
use crate::store::{
    hash_claim_secret, NewOrder, OrderMeta, SettleOutcome, StoreError, VendingStore,
};

const MAX_BODY_BYTES: usize = 64 * 1024; // 64 KiB
const MAX_FORM_BODY_BYTES: usize = 4 * 1024; // 4 KiB
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);
const CLAIM_SECRET_BYTES: usize = 32;

#[derive(Clone)]
pub struct VendingState {
    pub config: Arc<VendingConfig>,
    pub store: VendingStore,
    pub provider: Arc<dyn PaymentProvider>,
    pub privkey_der: Arc<Zeroizing<Vec<u8>>>,
    pub rate_limiter: VendingRateLimiter,
}

#[derive(Serialize)]
struct Envelope<T: Serialize> {
    data: Option<T>,
    error: Option<ErrorBody>,
    meta: EmptyMeta,
}

#[derive(Serialize)]
struct ErrorBody {
    code: &'static str,
    message: String,
}

#[derive(Serialize)]
struct EmptyMeta {}

fn ok_json<T: Serialize>(data: T) -> Response {
    (
        StatusCode::OK,
        Json(Envelope {
            data: Some(data),
            error: None,
            meta: EmptyMeta {},
        }),
    )
        .into_response()
}

fn err_json(status: StatusCode, code: &'static str, message: impl Into<String>) -> Response {
    (
        status,
        Json(Envelope::<serde_json::Value> {
            data: None,
            error: Some(ErrorBody {
                code,
                message: message.into(),
            }),
            meta: EmptyMeta {},
        }),
    )
        .into_response()
}

fn now_unix() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn format_rfc3339(unix_secs: i64) -> String {
    OffsetDateTime::from_unix_timestamp(unix_secs)
        .unwrap_or_else(|_| OffsetDateTime::now_utc())
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

fn extract_peer_ip(
    headers: &HeaderMap,
    connect_info: Option<&ConnectInfo<SocketAddr>>,
    trust_proxy: bool,
) -> IpAddr {
    if trust_proxy {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(last) = xff.rsplit(',').next() {
                if let Ok(ip) = last.trim().parse::<IpAddr>() {
                    return ip;
                }
            }
        }
    }
    connect_info
        .map(|ci| ci.0.ip())
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
}

fn mint_license_for_order(
    privkey_der: &[u8],
    meta: &OrderMeta,
) -> Result<Zeroizing<String>, String> {
    let keypair = load_keypair_from_pkcs8_der(privkey_der)
        .map_err(|e| format!("failed to load signing keypair: {e}"))?;
    let id = generate_license_id().map_err(|e| format!("failed to generate license id: {e}"))?;
    let now = OffsetDateTime::now_utc();
    let not_before = now
        .format(&Rfc3339)
        .map_err(|e| format!("time format error: {e}"))?;
    let valid_days_i64 = i64::try_from(meta.valid_days).unwrap_or(30).max(1);
    let expires_at = (now + TimeDuration::days(valid_days_i64))
        .format(&Rfc3339)
        .map_err(|e| format!("time format error: {e}"))?;

    let payload = LicensePayload {
        v: 1,
        id,
        tier: meta.tier.clone(),
        max_ttl_secs: meta.max_ttl_secs,
        max_drop_bytes: meta.max_drop_bytes,
        max_uses: 1,
        not_before,
        expires_at,
    };
    sign_blob(&payload, &keypair)
        .map(Zeroizing::new)
        .map_err(|e| format!("failed to sign license: {e}"))
}

async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    resp
}

pub fn build_router(state: VendingState) -> Router {
    let mut router = Router::new()
        .route("/buy", get(get_buy_landing))
        .route("/buy/", get(get_buy_landing))
        .route("/buy/styles.css", get(get_styles_css))
        .route("/buy/tiers", get(get_tiers))
        .route("/buy/checkout", post(post_checkout))
        .route("/buy/checkout-form", post(post_checkout_form))
        .route("/buy/orders/:invoice_id", get(get_order));

    if state.provider.is_demo() {
        router = router
            .route("/buy/demo-checkout/:invoice_id", get(get_demo_checkout))
            .route("/buy/demo-settle/:invoice_id", post(post_demo_settle));
    } else {
        router = router.route("/buy/webhooks/btcpay", post(post_btcpay_webhook));
    }

    router
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn format_price_display(price_cents: u64, currency: &str) -> String {
    let whole = price_cents / 100;
    let rem = price_cents % 100;
    let amount = if rem == 0 {
        format!("{whole}")
    } else {
        format!("{whole}.{rem:02}")
    };
    match currency.trim().to_ascii_uppercase().as_str() {
        "EUR" => format!("€{amount}"),
        "USD" => format!("${amount}"),
        "GBP" => format!("£{amount}"),
        cur => format!("{amount} {cur}"),
    }
}

fn format_size_display(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= GIB && bytes % GIB == 0 {
        format!("{} GiB", bytes / GIB)
    } else if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{} MiB", bytes / MIB)
    } else {
        format!("{bytes} B")
    }
}

const PAPER_MANIFEST_CSS: &str = r#"/* NullDrop Vending — Paper Manifest (zero-JS, strict CSP) */
:root {
  --bg: #F1F0EA;
  --surface: #FAF9F5;
  --surface-2: #E6E4DC;
  --ink: #111110;
  --ink-muted: #5B5952;
  --rule: #C8C5BC;
  --rule-strong: #8F8C83;
  --accent: #BD2B24;
  --ok: #2F6B3A;
  --ok-tint: #EAF3EC;
  --warn: #8A5A12;
  --warn-tint: #FAF2E1;
  --font-ui: 'IBM Plex Sans', system-ui, -apple-system, BlinkMacSystemFont, sans-serif;
  --font-mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, monospace;
}

@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0E0E0D;
    --surface: #151513;
    --surface-2: #1D1D1A;
    --ink: #E9E7DF;
    --ink-muted: #8E8B82;
    --rule: #2B2A26;
    --rule-strong: #4D4B44;
    --accent: #E25C53;
    --ok: #6FBF7A;
    --ok-tint: #142618;
    --warn: #D9A441;
    --warn-tint: #261E10;
  }
}

*, *::before, *::after {
  box-sizing: border-box;
}

body {
  margin: 0;
  min-height: 100vh;
  background: var(--bg);
  color: var(--ink);
  font-family: var(--font-ui);
  font-size: 15px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}

.site-header {
  border-bottom: 1px solid var(--rule);
  background: var(--surface);
}

.site-header__inner {
  max-width: 760px;
  margin: 0 auto;
  padding: 14px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.brand {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  color: var(--ink);
  text-decoration: none;
  font-weight: 600;
  font-size: 16px;
  letter-spacing: -0.01em;
}

.brand-mark {
  display: block;
  flex-shrink: 0;
}

.header-back {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--ink-muted);
  text-decoration: none;
  border: 1px solid var(--rule);
  border-radius: 2px;
  padding: 5px 10px;
}

.header-back:hover {
  color: var(--ink);
  border-color: var(--rule-strong);
}

.page-main {
  max-width: 760px;
  margin: 0 auto;
  padding: 28px 20px 48px;
}

.manifest-card {
  background: var(--surface);
  border: 1px solid var(--rule);
  padding: 24px;
}

.page-title {
  margin: 0 0 6px;
  font-size: 22px;
  font-weight: 600;
  letter-spacing: -0.01em;
}

.page-subtitle {
  margin: 0 0 18px;
  color: var(--ink-muted);
  font-size: 14px;
}

.notice {
  margin: 0 0 20px;
  padding: 12px 14px;
  border: 1px solid var(--rule-strong);
  font-size: 13px;
}

.notice--demo {
  background: var(--warn-tint);
  border-left: 3px solid var(--warn);
}

.notice--ok {
  background: var(--ok-tint);
  border-left: 3px solid var(--ok);
}

.tier-grid {
  list-style: none;
  margin: 0;
  padding: 0;
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.tier-card {
  background: var(--surface-2);
  border: 1px solid var(--rule);
  padding: 16px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 14px;
}

.tier-card__head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  border-bottom: 1px solid var(--rule);
  padding-bottom: 8px;
  margin-bottom: 8px;
}

.tier-card__name {
  margin: 0;
  font-size: 16px;
  font-weight: 600;
}

.tier-card__price {
  font-family: var(--font-mono);
  font-size: 20px;
  font-weight: 600;
  color: var(--accent);
}

.tier-card__specs {
  margin: 0;
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--ink-muted);
  line-height: 1.65;
}

.btn {
  display: inline-block;
  font-family: var(--font-ui);
  font-size: 14px;
  font-weight: 600;
  text-decoration: none;
  text-align: center;
  padding: 10px 16px;
  border-radius: 2px;
  cursor: pointer;
}

.btn--primary {
  width: 100%;
  background: var(--ink);
  color: var(--surface);
  border: 1px solid var(--ink);
}

.btn--primary:hover {
  background: var(--accent);
  border-color: var(--accent);
  color: #FAF9F5;
}

.btn--ghost {
  background: transparent;
  color: var(--ink);
  border: 1px solid var(--rule-strong);
}

.btn--ghost:hover {
  border-color: var(--ink);
}

.checkout-meta {
  margin: 0 0 18px;
  padding: 12px 14px;
  background: var(--surface-2);
  border: 1px solid var(--rule);
  font-family: var(--font-mono);
  font-size: 13px;
}

.license-label {
  display: block;
  margin: 0 0 6px;
  font-size: 13px;
  font-weight: 600;
}

.license-textarea {
  width: 100%;
  min-height: 96px;
  padding: 10px 12px;
  background: var(--surface-2);
  color: var(--ink);
  border: 1px solid var(--rule-strong);
  border-radius: 2px;
  font-family: var(--font-mono);
  font-size: 13px;
  line-height: 1.45;
  resize: vertical;
}

.actions-row {
  margin-top: 18px;
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
}

@media (max-width: 600px) {
  .tier-grid {
    grid-template-columns: 1fr;
  }
  .manifest-card {
    padding: 16px;
  }
}
"#;

const BRAND_MARK_SVG: &str = r##"<svg class="brand-mark" width="22" height="22" viewBox="0 0 100 100" aria-hidden="true"><polygon points="12,10 88,10 88,62 50,92 12,62" fill="#111110" stroke="#3A3935" stroke-width="1.2" stroke-linejoin="miter"/><polygon points="12,10 88,10 50,40" fill="#111110"/><polygon points="12,22 50,52 12,53" fill="#262624"/><polygon points="88,22 88,53 50,52" fill="#262624"/><polygon points="12,62 50,52 50,92" fill="#111110"/><polygon points="88,62 50,92 50,52" fill="#111110"/><polygon points="50,52 69,77 50,92 31,77" fill="#2E2E2B"/><polygon points="41,45 50,52 12,62 12,53" fill="#C8C7C1"/><polygon points="59,45 50,52 88,62 88,53" fill="#B8B7B1"/><polygon points="12,10 50,40 50,52 12,22" fill="#E5E4DE"/><polygon points="88,10 50,40 50,52 88,22" fill="#D4D3CD"/></svg>"##;

async fn get_styles_css() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        PAPER_MANIFEST_CSS,
    )
        .into_response()
}

fn render_manifest_page(title: &str, back_url: &str, body_html: &str) -> Response {
    let escaped_title = html_escape(title);
    let escaped_back = html_escape(back_url);
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"referrer\" content=\"no-referrer\">\
         <title>{escaped_title}</title>\
         <link rel=\"stylesheet\" href=\"/buy/styles.css\"></head>\
         <body>\
         <header class=\"site-header\"><div class=\"site-header__inner\">\
         <a class=\"brand\" href=\"{escaped_back}\">{BRAND_MARK_SVG}<span>NullDrop</span></a>\
         <a class=\"header-back\" href=\"{escaped_back}\">Back to NullDrop</a>\
         </div></header>\
         <main class=\"page-main\"><section class=\"manifest-card\">{body_html}</section></main>\
         </body></html>"
    );
    (StatusCode::OK, Html(html)).into_response()
}

async fn get_buy_landing(State(state): State<VendingState>) -> Response {
    let mut items = String::new();
    for tier in &state.config.tiers {
        let id = html_escape(&tier.id);
        let label = html_escape(&tier.label);
        let price = html_escape(&format_price_display(tier.price_cents, &tier.currency));
        let size = format_size_display(tier.max_drop_bytes);
        let days = (tier.max_ttl_secs / 86_400).max(1);
        let valid_days = tier.valid_days;
        items.push_str(&format!(
            "<li class=\"tier-card\">\
             <div>\
             <div class=\"tier-card__head\">\
             <h2 class=\"tier-card__name\">{label}</h2>\
             <span class=\"tier-card__price\">{price}</span>\
             </div>\
             <p class=\"tier-card__specs\">Up to {size}<br>{days}d drop retention<br>Single-use · valid {valid_days}d</p>\
             </div>\
             <form method=\"POST\" action=\"/buy/checkout-form\">\
             <input type=\"hidden\" name=\"tier\" value=\"{id}\">\
             <button class=\"btn btn--primary\" type=\"submit\">Buy {label} ({price})</button>\
             </form></li>"
        ));
    }
    let mode_note = if state.provider.is_demo() {
        "<p class=\"notice notice--demo\"><strong>Local demo mode (loopback only).</strong> No real payment is collected.</p>"
    } else {
        ""
    };
    let content = format!(
        "<h1 class=\"page-title\">Buy a single-use license</h1>\
         <p class=\"page-subtitle\">No account or email required. Each license unlocks one larger or longer-lived encrypted drop.</p>\
         {mode_note}\
         <ul class=\"tier-grid\">{items}</ul>"
    );
    render_manifest_page(
        "NullDrop — Buy a single-use license",
        &state.config.public_url,
        &content,
    )
}

struct CreatedOrderInfo {
    invoice_id: String,
    claim_secret_b64: Zeroizing<String>,
    checkout_url: String,
    expires_at: i64,
}

async fn create_order_for_tier(
    state: &VendingState,
    tier: &PaymentTier,
    now: i64,
) -> Result<CreatedOrderInfo, Response> {
    let mut claim_secret_bytes = Zeroizing::new([0u8; CLAIM_SECRET_BYTES]);
    if SystemRandom::new()
        .fill(claim_secret_bytes.as_mut())
        .is_err()
    {
        return Err(err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "CSPRNG failure",
        ));
    }
    let claim_secret_b64 = Zeroizing::new(URL_SAFE_NO_PAD.encode(*claim_secret_bytes));
    let claim_hash = hash_claim_secret(&*claim_secret_bytes);

    let provider = Arc::clone(&state.provider);
    let public_url = state.config.public_url.clone();
    let tier_for_call = tier.clone();
    let secret_for_call = claim_secret_b64.clone();

    let created = match tokio::task::spawn_blocking(move || {
        provider.create_invoice(&tier_for_call, &public_url, &secret_for_call)
    })
    .await
    {
        Ok(Ok(inv)) => inv,
        Ok(Err(ProviderError::InvalidCheckoutUrl)) => {
            tracing::warn!("provider returned invalid checkout URL");
            return Err(err_json(
                StatusCode::BAD_GATEWAY,
                "PROVIDER_ERROR",
                "payment provider returned invalid checkout URL",
            ));
        }
        Ok(Err(_)) | Err(_) => {
            tracing::warn!("failed to create invoice with payment provider");
            return Err(err_json(
                StatusCode::BAD_GATEWAY,
                "PROVIDER_ERROR",
                "failed to create payment invoice",
            ));
        }
    };

    let expires_at =
        now.saturating_add(i64::try_from(state.config.order_ttl_secs).unwrap_or(86_400));
    let new_order = NewOrder {
        invoice_id: created.invoice_id.clone(),
        tier: tier.id.clone(),
        max_drop_bytes: tier.max_drop_bytes,
        max_ttl_secs: tier.max_ttl_secs,
        valid_days: tier.valid_days,
        claim_hash,
        created_at: now,
        expires_at,
    };

    match state.store.create_order(&new_order) {
        Ok(()) => {}
        Err(StoreError::CapacityExceeded) => {
            return Err(err_json(
                StatusCode::SERVICE_UNAVAILABLE,
                "SERVICE_UNAVAILABLE",
                "vending order capacity reached; try again later",
            ));
        }
        Err(_) => {
            return Err(err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "failed to store order",
            ));
        }
    }

    tracing::info!(tier = %tier.id, "vending order created");
    Ok(CreatedOrderInfo {
        invoice_id: created.invoice_id,
        claim_secret_b64,
        checkout_url: created.checkout_url,
        expires_at,
    })
}

async fn post_checkout_form(
    State(state): State<VendingState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let now = now_unix();
    let peer_ip = extract_peer_ip(&headers, connect_info.as_ref(), state.config.trust_proxy);
    if let Err(retry_after) = state
        .rate_limiter
        .check(VendingBucket::Checkout, peer_ip, now)
    {
        let mut resp = err_json(
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            "too many checkout requests; try again shortly",
        );
        if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        return resp;
    }

    let bytes = match tokio::time::timeout(
        BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, MAX_FORM_BODY_BYTES),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => {
            return err_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                "PAYLOAD_TOO_LARGE",
                "form body exceeds 4 KiB limit",
            );
        }
        Err(_) => {
            return err_json(
                StatusCode::REQUEST_TIMEOUT,
                "REQUEST_TIMEOUT",
                "request body read timed out",
            );
        }
    };

    let form_str = match std::str::from_utf8(&bytes) {
        Ok(s) => s,
        Err(_) => {
            return err_json(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "invalid UTF-8 form body",
            );
        }
    };
    let tier_id = form_str
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == "tier")
        .map(|(_, v)| v.trim())
        .unwrap_or("");

    let Some(tier) = state.config.find_tier(tier_id).cloned() else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "UNKNOWN_TIER",
            "requested payment tier does not exist",
        );
    };

    let created = match create_order_for_tier(&state, &tier, now).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let location = if state.provider.is_demo() {
        format!("/buy/demo-checkout/{}", created.invoice_id)
    } else {
        created.checkout_url
    };
    let Ok(loc_val) = HeaderValue::from_str(&location) else {
        return err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "invalid redirect location",
        );
    };

    let mut resp = StatusCode::SEE_OTHER.into_response();
    resp.headers_mut().insert(header::LOCATION, loc_val);
    resp
}

#[derive(Serialize)]
struct TiersResponse {
    tiers: Vec<PaymentTier>,
    provider: &'static str,
}

async fn get_tiers(State(state): State<VendingState>) -> Response {
    ok_json(TiersResponse {
        tiers: state.config.tiers.clone(),
        provider: state.config.provider.as_str(),
    })
}

#[derive(Deserialize)]
struct CheckoutRequest {
    tier: String,
}

#[derive(Serialize)]
struct CheckoutResponse {
    invoice_id: String,
    claim_secret: String,
    checkout_url: String,
    expires_at: String,
}

async fn post_checkout(
    State(state): State<VendingState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let now = now_unix();
    let peer_ip = extract_peer_ip(&headers, connect_info.as_ref(), state.config.trust_proxy);
    if let Err(retry_after) = state
        .rate_limiter
        .check(VendingBucket::Checkout, peer_ip, now)
    {
        let mut resp = err_json(
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            "too many checkout requests; try again shortly",
        );
        if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        return resp;
    }

    let bytes = match tokio::time::timeout(
        BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, MAX_BODY_BYTES),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => {
            return err_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                "PAYLOAD_TOO_LARGE",
                "request body exceeds 64 KiB limit",
            );
        }
        Err(_) => {
            return err_json(
                StatusCode::REQUEST_TIMEOUT,
                "REQUEST_TIMEOUT",
                "request body read timed out",
            );
        }
    };

    let req: CheckoutRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(_) => {
            return err_json(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "invalid JSON checkout request",
            );
        }
    };

    let Some(tier) = state.config.find_tier(req.tier.trim()).cloned() else {
        return err_json(
            StatusCode::BAD_REQUEST,
            "UNKNOWN_TIER",
            "requested payment tier does not exist",
        );
    };

    let created = match create_order_for_tier(&state, &tier, now).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    ok_json(CheckoutResponse {
        invoice_id: created.invoice_id,
        claim_secret: (*created.claim_secret_b64).clone(),
        checkout_url: created.checkout_url,
        expires_at: format_rfc3339(created.expires_at),
    })
}

#[derive(Serialize)]
struct WebhookAck {
    received: bool,
}

async fn post_btcpay_webhook(
    State(state): State<VendingState>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let raw_bytes = match tokio::time::timeout(
        BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, MAX_BODY_BYTES),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(_)) => {
            return err_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                "PAYLOAD_TOO_LARGE",
                "webhook body exceeds 64 KiB limit",
            );
        }
        Err(_) => {
            return err_json(
                StatusCode::REQUEST_TIMEOUT,
                "REQUEST_TIMEOUT",
                "webhook body read timed out",
            );
        }
    };

    let sig_header = headers.get("btcpay-sig").and_then(|v| v.to_str().ok());

    let event = match state
        .provider
        .verify_and_parse_webhook(&raw_bytes, sig_header)
    {
        Ok(ev) => ev,
        Err(ProviderError::InvalidSignature) => {
            return err_json(
                StatusCode::UNAUTHORIZED,
                "INVALID_SIGNATURE",
                "invalid webhook signature",
            );
        }
        Err(ProviderError::Unsupported) => {
            return err_json(
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                "webhook endpoint not enabled for active provider",
            );
        }
        Err(ProviderError::MalformedWebhook(_)) => {
            return err_json(
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
                "malformed webhook payload",
            );
        }
        Err(_) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "webhook verification failed",
            );
        }
    };

    if !event.is_settled {
        return ok_json(WebhookAck { received: true });
    }

    let now = now_unix();
    let new_expires =
        now.saturating_add(i64::try_from(state.config.order_ttl_secs).unwrap_or(86_400));
    let privkey_der = Arc::clone(&state.privkey_der);

    match state
        .store
        .settle_order_idempotent(&event.invoice_id, new_expires, |meta| {
            mint_license_for_order(privkey_der.as_slice(), meta)
        }) {
        Ok(SettleOutcome::SettledNow) => {
            tracing::info!("vending order settled and license minted");
            ok_json(WebhookAck { received: true })
        }
        Ok(SettleOutcome::AlreadyPaid) | Ok(SettleOutcome::NotFound) => {
            ok_json(WebhookAck { received: true })
        }
        Err(_) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "failed to settle order",
        ),
    }
}

#[derive(Serialize)]
struct OrderStatusResponse {
    invoice_id: String,
    tier: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    license_blob: Option<String>,
    expires_at: String,
}

async fn get_order(
    State(state): State<VendingState>,
    connect_info: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Path(invoice_id): Path<String>,
) -> Response {
    let now = now_unix();
    let peer_ip = extract_peer_ip(&headers, connect_info.as_ref(), state.config.trust_proxy);
    if let Err(retry_after) = state.rate_limiter.check(VendingBucket::Poll, peer_ip, now) {
        let mut resp = err_json(
            StatusCode::TOO_MANY_REQUESTS,
            "RATE_LIMITED",
            "too many polling requests",
        );
        if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        return resp;
    }

    if invoice_id.is_empty() || invoice_id.len() > 128 {
        return err_json(StatusCode::NOT_FOUND, "ORDER_NOT_FOUND", "order not found");
    }

    let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return err_json(StatusCode::NOT_FOUND, "ORDER_NOT_FOUND", "order not found");
    };

    let Some(token) = auth.strip_prefix("Bearer ") else {
        return err_json(StatusCode::NOT_FOUND, "ORDER_NOT_FOUND", "order not found");
    };
    let secret_bytes = match URL_SAFE_NO_PAD.decode(token.trim()) {
        Ok(b) if b.len() == CLAIM_SECRET_BYTES => Zeroizing::new(b),
        _ => {
            return err_json(StatusCode::NOT_FOUND, "ORDER_NOT_FOUND", "order not found");
        }
    };

    match state
        .store
        .get_order_for_claim(&invoice_id, &secret_bytes, now)
    {
        Ok(Some(order)) => ok_json(OrderStatusResponse {
            invoice_id: order.invoice_id,
            tier: order.tier,
            status: order.status,
            license_blob: order.license_blob.map(|z| (*z).clone()),
            expires_at: format_rfc3339(order.expires_at),
        }),
        Ok(None) => err_json(StatusCode::NOT_FOUND, "ORDER_NOT_FOUND", "order not found"),
        Err(_) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "failed to read order",
        ),
    }
}

fn is_valid_demo_invoice_id(id: &str) -> bool {
    id.starts_with("demo_")
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

async fn get_demo_checkout(
    State(state): State<VendingState>,
    Path(invoice_id): Path<String>,
) -> Response {
    if !state.provider.is_demo() || !is_valid_demo_invoice_id(&invoice_id) {
        return err_json(StatusCode::NOT_FOUND, "ORDER_NOT_FOUND", "order not found");
    }
    let now = now_unix();
    let Ok(Some((tier, status))) = state.store.order_exists_pending(&invoice_id, now) else {
        return err_json(StatusCode::NOT_FOUND, "ORDER_NOT_FOUND", "order not found");
    };

    let escaped_tier = html_escape(&tier);
    let escaped_inv = html_escape(&invoice_id);
    let content = if status == "paid" {
        format!(
            "<h1 class=\"page-title\">Demo Payment Settled</h1>\
             <p class=\"notice notice--ok\">This local demo order has already been settled.</p>\
             <div class=\"checkout-meta\">Tier: {escaped_tier} · Order: {escaped_inv}</div>\
             <p class=\"page-subtitle\">You may close this tab and return to NullDrop.</p>"
        )
    } else {
        format!(
            "<h1 class=\"page-title\">Local Demo Checkout</h1>\
             <p class=\"notice notice--demo\"><strong>Loopback testing only.</strong> Click below to simulate a settled payment and mint a real Ed25519-signed license.</p>\
             <div class=\"checkout-meta\">Tier: {escaped_tier} · Order: {escaped_inv}</div>\
             <form method=\"POST\" action=\"/buy/demo-settle/{escaped_inv}\">\
             <button class=\"btn btn--primary\" type=\"submit\">Simulate Payment Settled</button>\
             </form>"
        )
    };
    render_manifest_page(
        "NullDrop — Local Demo Checkout",
        &state.config.public_url,
        &content,
    )
}

async fn post_demo_settle(
    State(state): State<VendingState>,
    Path(invoice_id): Path<String>,
) -> Response {
    if !state.provider.is_demo() || !is_valid_demo_invoice_id(&invoice_id) {
        return err_json(StatusCode::NOT_FOUND, "ORDER_NOT_FOUND", "order not found");
    }
    let now = now_unix();
    let new_expires =
        now.saturating_add(i64::try_from(state.config.order_ttl_secs).unwrap_or(86_400));
    let privkey_der = Arc::clone(&state.privkey_der);

    match state
        .store
        .settle_order_idempotent(&invoice_id, new_expires, |meta| {
            mint_license_for_order(privkey_der.as_slice(), meta)
        }) {
        Ok(SettleOutcome::SettledNow | SettleOutcome::AlreadyPaid) => {
            let blob = state
                .store
                .get_demo_license_blob(&invoice_id, now)
                .ok()
                .flatten();
            let back_url = html_escape(&state.config.public_url);
            let license_section = match blob {
                Some(b) => {
                    let escaped = html_escape(b.as_str());
                    format!(
                        "<label class=\"license-label\" for=\"minted-license\">Single-use license code</label>\
                         <textarea id=\"minted-license\" class=\"license-textarea\" readonly rows=\"4\">{escaped}</textarea>"
                    )
                }
                None => "<p class=\"page-subtitle\">Return to NullDrop to claim your license.</p>"
                    .to_string(),
            };
            let content = format!(
                "<h1 class=\"page-title\">Payment Settled</h1>\
                 <p class=\"notice notice--ok\">Your single-use Ed25519 license is ready. Paste it into NullDrop before uploading.</p>\
                 {license_section}\
                 <div class=\"actions-row\"><a class=\"btn btn--ghost\" href=\"{back_url}\">Return to NullDrop</a></div>"
            );
            render_manifest_page(
                "NullDrop — Payment Settled",
                &state.config.public_url,
                &content,
            )
        }
        Ok(SettleOutcome::NotFound) => {
            err_json(StatusCode::NOT_FOUND, "ORDER_NOT_FOUND", "order not found")
        }
        Err(_) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "INTERNAL_ERROR",
            "failed to settle demo order",
        ),
    }
}
