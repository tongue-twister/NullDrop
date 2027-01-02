//! End-to-end integration tests for `crates/vending` using real temp SQLite,
//! real Ed25519 keypairs, and `nulldrop_license::verify_blob`.

use std::fs;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use nulldrop_license::{der_to_pem, generate_keypair, verify_blob};
use nulldrop_vending::config::{default_tiers, ProviderKind, VendingConfig, VendingConfigError};
use nulldrop_vending::handlers::{build_router, VendingState};
use nulldrop_vending::provider::{
    BtcPayProvider, CreatedInvoice, PaymentProvider, ProviderError, WebhookEvent,
};
use nulldrop_vending::ratelimit::VendingRateLimiter;
use nulldrop_vending::store::VendingStore;
use ring::hmac;
use serde_json::Value;
use tempfile::TempDir;
use time::OffsetDateTime;
use tower::ServiceExt;
use zeroize::Zeroizing;

struct FakeBtcPayProvider {
    inner: BtcPayProvider,
    fixed_invoice_id: String,
    fixed_checkout_url: String,
}

impl FakeBtcPayProvider {
    fn new(webhook_secret: &str, invoice_id: &str) -> Self {
        let base = "https://btcpay.example.org".to_string();
        Self {
            inner: BtcPayProvider::new(
                base.clone(),
                "store_1".to_string(),
                Zeroizing::new("api_key_secret".to_string()),
                Zeroizing::new(webhook_secret.to_string()),
            ),
            fixed_invoice_id: invoice_id.to_string(),
            fixed_checkout_url: format!("{base}/i/{invoice_id}"),
        }
    }
}

impl PaymentProvider for FakeBtcPayProvider {
    fn create_invoice(
        &self,
        _tier: &nulldrop_vending::config::PaymentTier,
        _public_url: &str,
        _claim_secret_b64: &str,
    ) -> Result<CreatedInvoice, ProviderError> {
        Ok(CreatedInvoice {
            invoice_id: self.fixed_invoice_id.clone(),
            checkout_url: self.fixed_checkout_url.clone(),
        })
    }

    fn verify_and_parse_webhook(
        &self,
        raw_body: &[u8],
        sig_header: Option<&str>,
    ) -> Result<WebhookEvent, ProviderError> {
        self.inner.verify_and_parse_webhook(raw_body, sig_header)
    }
}

fn sign_btcpay_body(secret: &str, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, body);
    format!("sha256={}", hex::encode(tag.as_ref()))
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json")
}

#[test]
fn demo_provider_refuses_non_loopback_bind() {
    let mut cfg = VendingConfig::default();
    cfg.provider = ProviderKind::Demo;
    cfg.bind = "0.0.0.0:8090".to_string();
    let err = cfg.validate().expect_err("non-loopback demo must fail");
    assert!(matches!(err, VendingConfigError::DemoRequiresLoopback(_)));

    cfg.bind = "127.0.0.1:8090".to_string();
    assert!(cfg.validate().is_ok());

    cfg.bind = "[::1]:8090".to_string();
    assert!(cfg.validate().is_ok());
}

#[tokio::test]
async fn btcpay_webhook_hmac_idempotent_settlement_and_constant_time_claim() {
    let dir = TempDir::new().expect("tempdir");
    let (priv_der, pubkey) = generate_keypair().expect("keygen");
    let priv_pem = der_to_pem("PRIVATE KEY", &priv_der);
    let priv_path = dir.path().join("privkey.pem");
    fs::write(&priv_path, priv_pem.as_bytes()).expect("write privkey");

    let webhook_secret = "whsec_test_super_secret_0123456789";
    let cfg = VendingConfig {
        bind: "127.0.0.1:8090".to_string(),
        data_dir: dir.path().to_path_buf(),
        privkey_path: priv_path,
        provider: ProviderKind::BtcPay,
        public_url: "https://nulldrop.example".to_string(),
        tiers: default_tiers(),
        order_ttl_secs: 3600,
        trust_proxy: false,
        btcpay_url: Some("https://btcpay.example.org".to_string()),
        btcpay_store_id: Some("store_1".to_string()),
        btcpay_api_key: Some(Zeroizing::new("api_key".to_string())),
        btcpay_webhook_secret: Some(Zeroizing::new(webhook_secret.to_string())),
    };
    cfg.validate().expect("valid config");

    let store = VendingStore::open(dir.path()).expect("open store");
    let priv_arc = Arc::new(priv_der);
    let epochs = nulldrop_vending::epochs::EpochManager::open(
        dir.path(),
        Arc::clone(&priv_arc),
        OffsetDateTime::now_utc().unix_timestamp(),
    )
    .expect("open epochs");
    let state = VendingState {
        config: Arc::new(cfg),
        store: store.clone(),
        provider: Arc::new(FakeBtcPayProvider::new(webhook_secret, "inv_btcpay_001")),
        privkey_der: priv_arc,
        epochs,
        rate_limiter: VendingRateLimiter::new(),
    };
    let app = build_router(state);

    // 1. GET /buy/tiers returns 4 default tiers + security headers
    let tiers_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/buy/tiers")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tiers_resp.status(), StatusCode::OK);
    assert_eq!(
        tiers_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        tiers_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    let tiers_json = body_json(tiers_resp).await;
    let tiers_arr = tiers_json["data"]["tiers"].as_array().unwrap();
    assert_eq!(tiers_arr.len(), 4);
    assert_eq!(tiers_arr[0]["label"], "Plus");
    assert!(tiers_arr[0].get("name").is_none());

    // 2. POST /buy/checkout creates pending order and returns claim_secret
    let checkout_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/buy/checkout")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"tier":"pro","mode":"license"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(checkout_resp.status(), StatusCode::OK);
    let checkout_json = body_json(checkout_resp).await;
    let invoice_id = checkout_json["data"]["invoice_id"]
        .as_str()
        .unwrap()
        .to_string();
    let claim_secret = checkout_json["data"]["claim_secret"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(invoice_id, "inv_btcpay_001");
    assert_eq!(URL_SAFE_NO_PAD.decode(&claim_secret).unwrap().len(), 32);

    // 3. Forged BTCPay-Sig rejected with 401 BEFORE JSON parsing (even malformed JSON!)
    let forged_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/buy/webhooks/btcpay")
                .header(
                    "BTCPay-Sig",
                    "sha256=0000000000000000000000000000000000000000000000000000000000000000",
                )
                .body(Body::from(b"{not even valid json".to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(forged_resp.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid HMAC for non-settled event does NOT mint a license
    let created_body = br#"{"type":"InvoiceCreated","invoiceId":"inv_btcpay_001"}"#;
    let created_sig = sign_btcpay_body(webhook_secret, created_body);
    let created_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/buy/webhooks/btcpay")
                .header("BTCPay-Sig", created_sig)
                .body(Body::from(created_body.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created_resp.status(), StatusCode::OK);

    // Poll with valid Bearer claim_secret -> still pending, no license_blob
    let pending_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/buy/orders/{invoice_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {claim_secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pending_resp.status(), StatusCode::OK);
    let pending_json = body_json(pending_resp).await;
    assert_eq!(pending_json["data"]["status"], "pending");
    assert!(pending_json["data"].get("license_blob").is_none());

    // 5. Valid HMAC for InvoiceSettled mints 1 Ed25519-signed license
    let settled_body = br#"{"type":"InvoiceSettled","invoiceId":"inv_btcpay_001"}"#;
    let settled_sig = sign_btcpay_body(webhook_secret, settled_body);
    let settled_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/buy/webhooks/btcpay")
                .header("BTCPay-Sig", &settled_sig)
                .body(Body::from(settled_body.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(settled_resp.status(), StatusCode::OK);

    // Claim with valid Bearer -> returns paid + verifiable ndl1. blob
    let paid_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/buy/orders/{invoice_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {claim_secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(paid_resp.status(), StatusCode::OK);
    let paid_json = body_json(paid_resp).await;
    assert_eq!(paid_json["data"]["status"], "paid");
    let blob1 = paid_json["data"]["license_blob"]
        .as_str()
        .unwrap()
        .to_string();
    let now_u64 = u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap();
    let verified = verify_blob(&blob1, &pubkey, now_u64).expect("license must verify");
    assert_eq!(verified.tier, "pro");
    assert_eq!(verified.max_uses, 1);
    assert_eq!(verified.max_drop_bytes, 26_977_763_328);

    // 6. Idempotent webhook retry returns 200 and MUST NOT mint a different license blob
    let retry_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/buy/webhooks/btcpay")
                .header("BTCPay-Sig", &settled_sig)
                .body(Body::from(settled_body.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retry_resp.status(), StatusCode::OK);

    let paid_resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/buy/orders/{invoice_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {claim_secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let paid_json2 = body_json(paid_resp2).await;
    assert_eq!(paid_json2["data"]["license_blob"].as_str().unwrap(), blob1);

    // 7. Wrong or missing Bearer claim_secret returns 404 (no enumeration)
    let wrong_secret = URL_SAFE_NO_PAD.encode([0xAAu8; 32]);
    let wrong_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/buy/orders/{invoice_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {wrong_secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_resp.status(), StatusCode::NOT_FOUND);

    // 8. Expiry purge deletes the order cleanly
    let future_unix = OffsetDateTime::now_utc().unix_timestamp() + 100_000;
    let deleted = store.sweep_expired(future_unix).expect("sweep");
    assert_eq!(deleted, 1);

    let after_purge = app
        .oneshot(
            Request::builder()
                .uri(format!("/buy/orders/{invoice_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {claim_secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_purge.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn demo_provider_checkout_settle_and_claim_roundtrip() {
    let dir = TempDir::new().expect("tempdir");
    let (priv_der, pubkey) = generate_keypair().expect("keygen");
    let priv_pem = der_to_pem("PRIVATE KEY", &priv_der);
    let priv_path = dir.path().join("privkey.pem");
    fs::write(&priv_path, priv_pem.as_bytes()).expect("write privkey");

    let cfg = VendingConfig {
        bind: "127.0.0.1:8090".to_string(),
        data_dir: dir.path().to_path_buf(),
        privkey_path: priv_path,
        provider: ProviderKind::Demo,
        public_url: "http://127.0.0.1:8080".to_string(),
        tiers: default_tiers(),
        order_ttl_secs: 3600,
        trust_proxy: false,
        btcpay_url: None,
        btcpay_store_id: None,
        btcpay_api_key: None,
        btcpay_webhook_secret: None,
    };
    let state = nulldrop_vending::build_state(cfg).expect("build_state");
    let app = build_router(state);

    let co_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/buy/checkout")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"tier":"plus","mode":"license"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(co_resp.status(), StatusCode::OK);
    let co_json = body_json(co_resp).await;
    let inv_id = co_json["data"]["invoice_id"].as_str().unwrap().to_string();
    let secret = co_json["data"]["claim_secret"]
        .as_str()
        .unwrap()
        .to_string();

    // Demo checkout HTML page has strict CSP and zero inline scripts/styles
    let page_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/buy/demo-checkout/{inv_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(page_resp.status(), StatusCode::OK);
    let csp = page_resp
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'none'"));

    // Settle demo order
    let settle_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/buy/demo-settle/{inv_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(settle_resp.status(), StatusCode::OK);

    // Claim and verify signed license
    let claim_resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/buy/orders/{inv_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(claim_resp.status(), StatusCode::OK);
    let claim_json = body_json(claim_resp).await;
    let blob = claim_json["data"]["license_blob"].as_str().unwrap();
    let now_u64 = u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap();
    let verified = verify_blob(blob, &pubkey, now_u64).expect("demo license verifies");
    assert_eq!(verified.tier, "plus");
    assert_eq!(verified.max_drop_bytes, 5_402_263_552);

    // BTCPay webhook route MUST NOT be registered in demo mode (404)
    let wh_resp = build_router(
        nulldrop_vending::build_state(VendingConfig {
            bind: "127.0.0.1:8090".to_string(),
            data_dir: dir.path().to_path_buf(),
            privkey_path: dir.path().join("privkey.pem"),
            provider: ProviderKind::Demo,
            public_url: "http://127.0.0.1:8080".to_string(),
            tiers: default_tiers(),
            order_ttl_secs: 3600,
            trust_proxy: false,
            btcpay_url: None,
            btcpay_store_id: None,
            btcpay_api_key: None,
            btcpay_webhook_secret: None,
        })
        .expect("build_state"),
    )
    .oneshot(
        Request::builder()
            .method("POST")
            .uri("/buy/webhooks/btcpay")
            .body(Body::from("{}"))
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(wh_resp.status(), StatusCode::NOT_FOUND);
}

#[test]
fn origin_validation_rejects_spoofed_ipv6_bad_ports_and_backslash() {
    use nulldrop_vending::config::is_valid_http_or_https_origin;
    assert!(is_valid_http_or_https_origin("https://pay.nulldrop.com"));
    assert!(is_valid_http_or_https_origin(
        "https://pay.nulldrop.com:8443"
    ));
    assert!(is_valid_http_or_https_origin("http://127.0.0.1:8090"));
    assert!(is_valid_http_or_https_origin("http://[::1]:8090"));
    assert!(!is_valid_http_or_https_origin("http://[::1].evil.com/buy"));
    assert!(!is_valid_http_or_https_origin("http://localhost:99999/buy"));
    assert!(!is_valid_http_or_https_origin("http://localhost:0/buy"));
    assert!(!is_valid_http_or_https_origin(
        "https://pay.nulldrop.com\\evil"
    ));
}

#[test]
fn store_enforces_active_order_cap_and_sweeps_expired_before_rejecting() {
    use nulldrop_vending::store::{NewOrder, StoreError};
    let dir = TempDir::new().expect("tempdir");
    let store = VendingStore::open(dir.path()).expect("open");

    let mk = |id: &str, created_at: i64, expires_at: i64| NewOrder {
        invoice_id: id.to_string(),
        tier: "plus".to_string(),
        units: 5,
        fulfillment_mode: "credits".to_string(),
        max_drop_bytes: 1024,
        max_ttl_secs: 3600,
        valid_days: 30,
        claim_hash: [7u8; 32],
        created_at,
        expires_at,
    };

    store.create_order_with_cap(&mk("o1", 100, 200), 2).unwrap();
    store.create_order_with_cap(&mk("o2", 100, 200), 2).unwrap();
    let err = store
        .create_order_with_cap(&mk("o3", 150, 250), 2)
        .expect_err("cap must reject active overflow");
    assert!(matches!(err, StoreError::CapacityExceeded));

    // Once o1 & o2 expire (now = 250 >= 200), on-demand sweep frees room cleanly
    store.create_order_with_cap(&mk("o3", 250, 350), 2).unwrap();
}

#[test]
fn rate_limiter_fails_closed_at_max_tracked_keys() {
    use nulldrop_vending::ratelimit::VendingBucket;
    use std::net::{IpAddr, Ipv4Addr};
    let rl = VendingRateLimiter::new();
    let now = 1_700_000_000i64;
    for i in 0u32..10_000 {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i));
        assert!(rl.check(VendingBucket::Checkout, ip, now).is_ok());
    }
    let overflow_ip = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
    assert!(
        rl.check(VendingBucket::Checkout, overflow_ip, now).is_err(),
        "new IP at capacity must fail closed instead of clearing table"
    );
}

#[tokio::test]
async fn standalone_buy_landing_form_checkout_and_demo_settle_renders_valid_license() {
    let dir = TempDir::new().expect("tempdir");
    let (priv_der, pubkey) = generate_keypair().expect("keygen");
    let priv_pem = der_to_pem("PRIVATE KEY", &priv_der);
    let priv_path = dir.path().join("privkey.pem");
    fs::write(&priv_path, priv_pem.as_bytes()).expect("write privkey");

    let cfg = VendingConfig {
        bind: "127.0.0.1:8090".to_string(),
        data_dir: dir.path().to_path_buf(),
        privkey_path: priv_path,
        provider: ProviderKind::Demo,
        public_url: "http://127.0.0.1:8080".to_string(),
        tiers: default_tiers(),
        order_ttl_secs: 3600,
        trust_proxy: false,
        btcpay_url: None,
        btcpay_store_id: None,
        btcpay_api_key: None,
        btcpay_webhook_secret: None,
    };
    let state = nulldrop_vending::build_state(cfg).expect("build_state");
    let app = build_router(state);

    // 1. GET /buy returns 200 HTML with all 4 tiers and strict CSP (style-src 'self', script-src 'none')
    let landing = app
        .clone()
        .oneshot(Request::builder().uri("/buy").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(landing.status(), StatusCode::OK);
    let csp = landing
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'none'"));
    assert!(csp.contains("style-src 'self'"));

    // 1b. GET /buy/styles.css returns 200 text/css with Paper Manifest tokens
    let css_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/buy/styles.css")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(css_resp.status(), StatusCode::OK);
    assert!(css_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("text/css"));
    let css_text = String::from_utf8(
        axum::body::to_bytes(css_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(css_text.contains("#F1F0EA"));
    assert!(css_text.contains("prefers-color-scheme: dark"));
    let landing_html = String::from_utf8(
        axum::body::to_bytes(landing.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    for label in ["Plus", "Pro", "Vault", "Enterprise"] {
        assert!(landing_html.contains(label), "missing tier {label}");
    }

    // 2. POST /buy/checkout-form creates order and returns 303 to /buy/demo-checkout/<id>
    let form_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/buy/checkout-form")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("tier=plus"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(form_resp.status(), StatusCode::SEE_OTHER);
    let loc = form_resp
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let inv_id = loc
        .strip_prefix("/buy/demo-checkout/")
        .expect("redirect to demo-checkout");

    // 3. POST /buy/demo-settle/<id> renders HTML containing a valid verifiable ndl1. license
    let settle_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/buy/demo-settle/{inv_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(settle_resp.status(), StatusCode::OK);
    let settle_html = String::from_utf8(
        axum::body::to_bytes(settle_resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let start = settle_html
        .find("ndl1.")
        .expect("settled HTML must contain ndl1. license");
    let end = settle_html[start..]
        .find("</textarea>")
        .expect("license inside textarea");
    let blob = &settle_html[start..start + end];
    let now_u64 = u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap();
    let verified = verify_blob(blob, &pubkey, now_u64).expect("rendered license must verify");
    assert_eq!(verified.tier, "plus");
    assert_eq!(verified.max_uses, 1);
}
