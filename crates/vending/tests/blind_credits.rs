//! End-to-end blind quota credit (`ndc1.`) tests for `crates/vending`:
//! - Full vending blind-sign -> unblind -> `ring 0.17` RSA-PSS-SHA384 verify KAT
//! - Negative tests: `0`, `1`, `>= n`, duplicates in `/mint`, `PSSZero` rejected by `ring`
//! - Concurrency & idempotency: dual-client `/mint` race (`200` + `409 ALREADY_MINTED`)
//!   and identical retry returning cached `200` blind signatures
//! - Monthly epoch key rollover pre-generation (7 days before rollover) & `0600` perms

use std::fs;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use blind_rsa_signatures::{
    BlindSignature, DefaultRng, KeyPair, PSSZero, PublicKey, Randomized, Sha384, PSS,
};
use nulldrop_license::{der_to_pem, generate_keypair};
use nulldrop_vending::config::{default_tiers, ProviderKind, VendingConfig};
use nulldrop_vending::epochs::{
    start_of_month_unix, EpochManager, EPOCH_CERT_DOMAIN, EPOCH_CERT_PREFIX,
};
use nulldrop_vending::handlers::build_router;
use ring::signature::{UnparsedPublicKey, ED25519, RSA_PSS_2048_8192_SHA384};
use serde_json::{json, Value};
use tempfile::TempDir;
use time::Month;
use tower::ServiceExt;

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json")
}

fn setup_demo_vending() -> (TempDir, axum::Router, [u8; 32]) {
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
    (dir, build_router(state), pubkey)
}

async fn create_and_settle_demo_order(app: &axum::Router, tier: &str) -> (String, String) {
    let co_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/buy/checkout")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "tier": tier }).to_string()))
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
    (inv_id, secret)
}

#[test]
fn default_tiers_are_monotonic_volume_priced_credit_packs() {
    let tiers = default_tiers();
    let expected = [
        ("plus", 20u32, 100u64),
        ("pro", 100u32, 300u64),
        ("vault", 400u32, 1000u64),
        ("enterprise", 1_200u32, 3000u64),
    ];
    let mut prev_cents_per_credit = f64::INFINITY;
    for (id, credits, cents) in expected {
        let t = tiers.iter().find(|t| t.id == id).expect("tier exists");
        assert_eq!(t.credits, credits);
        assert_eq!(t.price_cents, cents);
        let rate = cents as f64 / credits as f64;
        assert!(
            rate <= prev_cents_per_credit,
            "tier {id} is not monotonic: {rate} > {prev_cents_per_credit}"
        );
        prev_cents_per_credit = rate;
    }
}

#[tokio::test]
async fn e2e_vending_blind_sign_unblind_and_ring_verify_kat() {
    let (_dir, app, ed_pubkey) = setup_demo_vending();

    // 1. GET /buy/epochs returns active EpochKeyCert with Cache-Control: no-store
    let epochs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/buy/epochs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(epochs_resp.status(), StatusCode::OK);
    assert_eq!(
        epochs_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    let epochs_json = body_json(epochs_resp).await;
    let epochs_arr = epochs_json["data"]["epochs"].as_array().unwrap();
    assert!(!epochs_arr.is_empty());

    let epoch = &epochs_arr[0];
    let kid = epoch["kid"].as_str().unwrap().to_string();
    let spki_b64 = epoch["rsa_spki_b64"].as_str().unwrap();
    let cert = epoch["cert"].as_str().unwrap();

    // Verify EpochKeyCert Ed25519 signature over domain || "ndec1." || payload_b64
    let cert_parts: Vec<&str> = cert.split('.').collect();
    assert_eq!(cert_parts.len(), 3);
    assert_eq!(cert_parts[0], "ndec1");
    let mut signing_input = Vec::new();
    signing_input.extend_from_slice(EPOCH_CERT_DOMAIN);
    signing_input.extend_from_slice(EPOCH_CERT_PREFIX.as_bytes());
    signing_input.extend_from_slice(cert_parts[1].as_bytes());
    let sig_bytes = URL_SAFE_NO_PAD.decode(cert_parts[2]).unwrap();
    UnparsedPublicKey::new(&ED25519, &ed_pubkey)
        .verify(&signing_input, &sig_bytes)
        .expect("EpochKeyCert Ed25519 signature must verify");

    // Verify canonical 294 B SPKI DER -> 270 B PKCS#1 DER
    let spki_der = URL_SAFE_NO_PAD.decode(spki_b64).unwrap();
    assert_eq!(spki_der.len(), 294);
    let pkcs1_der = &spki_der[24..];
    assert_eq!(pkcs1_der.len(), 270);

    let rsa_pk = PublicKey::<Sha384, PSS, Randomized>::from_der(&spki_der).expect("parse SPKI");

    // 2. Buy & settle a Plus pack (20 credits = 5 GiB @ 256 MiB/credit)
    let (inv_id, secret) = create_and_settle_demo_order(&app, "plus").await;

    // 3. Blind 20 random 32-byte messages
    let mut raw_msgs = Vec::new();
    let mut blinding_results = Vec::new();
    let mut blinded_b64 = Vec::new();
    for i in 0u8..20 {
        let mut msg = [0u8; 32];
        msg[0] = i + 1;
        msg[31] = 0xA5 ^ i;
        let br = rsa_pk.blind(&mut DefaultRng, msg).expect("blind");
        blinded_b64.push(URL_SAFE_NO_PAD.encode(&br.blind_message.0));
        raw_msgs.push(msg);
        blinding_results.push(br);
    }

    // 4. POST /buy/orders/:id/mint
    let mint_body = json!({
        "kid": kid,
        "blinded_messages": blinded_b64,
    })
    .to_string();
    let mint_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/buy/orders/{inv_id}/mint"))
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(mint_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mint_resp.status(), StatusCode::OK);
    let mint_json = body_json(mint_resp).await;
    let blind_sigs = mint_json["data"]["blind_signatures"].as_array().unwrap();
    assert_eq!(blind_sigs.len(), 20);

    // 5. Unblind each signature and verify with ring 0.17 RSA_PSS_2048_8192_SHA384!
    let ring_pk = UnparsedPublicKey::new(&RSA_PSS_2048_8192_SHA384, pkcs1_der);
    for i in 0..20 {
        let bsig_bytes = URL_SAFE_NO_PAD
            .decode(blind_sigs[i].as_str().unwrap())
            .unwrap();
        assert_eq!(bsig_bytes.len(), 256);
        let unblinded = rsa_pk
            .finalize(
                &BlindSignature(bsig_bytes),
                &blinding_results[i],
                raw_msgs[i],
            )
            .expect("unblind & finalize");

        // Construct RFC 9474 64-byte prepared_msg = msg_randomizer(32) || msg(32)
        let randomizer = blinding_results[i].msg_randomizer.expect("randomized");
        let mut prepared_msg = [0u8; 64];
        prepared_msg[..32].copy_from_slice(&randomizer.0);
        prepared_msg[32..].copy_from_slice(&raw_msgs[i]);

        ring_pk
            .verify(&prepared_msg, unblinded.as_ref())
            .expect("ring 0.17 RSA_PSS_2048_8192_SHA384 MUST verify vending unblinded credit");
    }

    // 6. Identical retry returns 200 OK with exact same cached blind_signatures
    let retry_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/buy/orders/{inv_id}/mint"))
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(mint_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retry_resp.status(), StatusCode::OK);
    let retry_json = body_json(retry_resp).await;
    assert_eq!(
        retry_json["data"]["blind_signatures"],
        mint_json["data"]["blind_signatures"]
    );
}

#[tokio::test]
async fn mint_rejects_zero_one_ge_n_and_duplicates() {
    let (_dir, app, _ed_pubkey) = setup_demo_vending();
    let epochs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/buy/epochs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let epochs_json = body_json(epochs_resp).await;
    let epoch = &epochs_json["data"]["epochs"][0];
    let kid = epoch["kid"].as_str().unwrap().to_string();
    let spki_der = URL_SAFE_NO_PAD
        .decode(epoch["rsa_spki_b64"].as_str().unwrap())
        .unwrap();
    let rsa_pk = PublicKey::<Sha384, PSS, Randomized>::from_der(&spki_der).unwrap();
    let n_bytes = rsa_pk.components().n();

    let (inv_id, secret) = create_and_settle_demo_order(&app, "plus").await;

    let mut valid_19: Vec<String> = (0u8..19)
        .map(|i| {
            let br = rsa_pk.blind(&mut DefaultRng, [i + 10; 32]).unwrap();
            URL_SAFE_NO_PAD.encode(&br.blind_message.0)
        })
        .collect();

    // Case 1: all-zero
    let mut with_zero = valid_19.clone();
    with_zero.push(URL_SAFE_NO_PAD.encode([0u8; 256]));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/buy/orders/{inv_id}/mint"))
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "kid": kid, "blinded_messages": with_zero }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Case 2: value 1
    let mut one = [0u8; 256];
    one[255] = 1;
    let mut with_one = valid_19.clone();
    with_one.push(URL_SAFE_NO_PAD.encode(one));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/buy/orders/{inv_id}/mint"))
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "kid": kid, "blinded_messages": with_one }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Case 3: >= n
    let mut with_ge_n = valid_19.clone();
    with_ge_n.push(URL_SAFE_NO_PAD.encode(&n_bytes));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/buy/orders/{inv_id}/mint"))
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "kid": kid, "blinded_messages": with_ge_n }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Case 4: duplicate in batch
    let dup = valid_19[0].clone();
    valid_19.push(dup);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/buy/orders/{inv_id}/mint"))
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "kid": kid, "blinded_messages": valid_19 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn ring_rejects_psszero_blind_signature() {
    let kp = KeyPair::<Sha384, PSSZero, Randomized>::generate(&mut DefaultRng, 2048).unwrap();
    let msg = [0x42u8; 32];
    let br = kp.pk.blind(&mut DefaultRng, msg).unwrap();
    let bsig = kp.sk.blind_sign(&br.blind_message).unwrap();
    let sig = kp.pk.finalize(&bsig, &br, msg).unwrap();

    let spki_der = kp.pk.to_der().unwrap();
    let pkcs1_der = &spki_der[24..];
    let mut prepared_msg = [0u8; 64];
    prepared_msg[..32].copy_from_slice(&br.msg_randomizer.unwrap().0);
    prepared_msg[32..].copy_from_slice(&msg);

    let ring_pk = UnparsedPublicKey::new(&RSA_PSS_2048_8192_SHA384, pkcs1_der);
    assert!(
        ring_pk.verify(&prepared_msg, sig.as_ref()).is_err(),
        "ring RSA_PSS_2048_8192_SHA384 must reject PSSZero (sLen = 0)"
    );
}

#[tokio::test]
async fn dual_client_mint_race_returns_200_and_409_already_minted() {
    let (_dir, app, _ed_pubkey) = setup_demo_vending();
    let epochs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/buy/epochs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let epochs_json = body_json(epochs_resp).await;
    let epoch = &epochs_json["data"]["epochs"][0];
    let kid = epoch["kid"].as_str().unwrap().to_string();
    let spki_der = URL_SAFE_NO_PAD
        .decode(epoch["rsa_spki_b64"].as_str().unwrap())
        .unwrap();
    let rsa_pk = PublicKey::<Sha384, PSS, Randomized>::from_der(&spki_der).unwrap();

    let (inv_id, secret) = create_and_settle_demo_order(&app, "plus").await;

    let make_batch = |seed: u8| -> String {
        let msgs: Vec<String> = (0u8..20)
            .map(|i| {
                let br = rsa_pk
                    .blind(&mut DefaultRng, [seed.wrapping_add(i); 32])
                    .unwrap();
                URL_SAFE_NO_PAD.encode(&br.blind_message.0)
            })
            .collect();
        json!({ "kid": kid, "blinded_messages": msgs }).to_string()
    };

    let body_a = make_batch(1);
    let body_b = make_batch(100);

    let app_a = app.clone();
    let app_b = app.clone();
    let uri = format!("/buy/orders/{inv_id}/mint");
    let auth = format!("Bearer {secret}");

    let req_a = Request::builder()
        .method("POST")
        .uri(&uri)
        .header(header::AUTHORIZATION, &auth)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body_a))
        .unwrap();
    let req_b = Request::builder()
        .method("POST")
        .uri(&uri)
        .header(header::AUTHORIZATION, &auth)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body_b))
        .unwrap();

    let (resp_a, resp_b) = tokio::join!(app_a.oneshot(req_a), app_b.oneshot(req_b));
    let status_a = resp_a.unwrap().status();
    let status_b = resp_b.unwrap().status();
    let mut statuses = [status_a, status_b];
    statuses.sort_by_key(|s| s.as_u16());
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
}

#[test]
fn epoch_manager_pregenerates_next_month_7_days_before_rollover() {
    let dir = TempDir::new().expect("tempdir");
    let (priv_der, _pubkey) = generate_keypair().expect("keygen");
    let priv_arc = Arc::new(priv_der);

    // 2027-01-26T00:00:00Z is 6 days before 2027-02-01T00:00:00Z (within 7d lead)
    let feb_start = start_of_month_unix(2027, Month::February).unwrap();
    let six_days_before = feb_start - 6 * 86_400;

    let mgr = EpochManager::open(dir.path(), priv_arc, six_days_before).expect("open");
    let active = mgr.active_epochs(six_days_before).expect("active");
    let kids: Vec<&str> = active.iter().map(|e| e.kid.as_str()).collect();
    assert!(kids.contains(&"2027-01"));
    assert!(kids.contains(&"2027-02"));
    assert!(dir.path().join("epochs/2027-01.pem").exists());
    assert!(dir.path().join("epochs/2027-02.pem").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.path().join("epochs/2027-01.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn concurrent_epoch_rollover_persists_single_consistent_key() {
    let dir = TempDir::new().expect("tempdir");
    let (priv_der, _pubkey) = generate_keypair().expect("keygen");
    let priv_arc = Arc::new(priv_der);

    let jan_start = start_of_month_unix(2027, Month::January).unwrap();
    let feb_start = start_of_month_unix(2027, Month::February).unwrap();
    let rollover_ts = feb_start - 3 * 86_400; // triggers 2027-02 generation

    let mgr = EpochManager::open(dir.path(), Arc::clone(&priv_arc), jan_start).expect("open");
    assert!(!dir.path().join("epochs/2027-02.pem").exists());

    let mut handles = Vec::new();
    for _ in 0..4 {
        let m = mgr.clone();
        handles.push(std::thread::spawn(move || {
            let epochs = m.active_epochs(rollover_ts).expect("active");
            epochs
                .into_iter()
                .find(|e| e.kid == "2027-02")
                .expect("2027-02 present")
                .spki_sha256
        }));
    }
    let hashes: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    for h in &hashes[1..] {
        assert_eq!(
            h, &hashes[0],
            "all threads must observe identical 2027-02 key"
        );
    }

    // Reopen from disk and confirm the persisted PEM matches the in-memory key.
    let reopened = EpochManager::open(dir.path(), priv_arc, rollover_ts).expect("reopen");
    let disk_hash = reopened
        .active_epochs(rollover_ts)
        .unwrap()
        .into_iter()
        .find(|e| e.kid == "2027-02")
        .unwrap()
        .spki_sha256;
    assert_eq!(disk_hash, hashes[0]);
}

#[tokio::test]
async fn fulfillment_mode_enforces_mutual_exclusion_between_credits_and_license() {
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

    let epochs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/buy/epochs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let epochs_json = body_json(epochs_resp).await;
    let epoch = &epochs_json["data"]["epochs"][0];
    let kid = epoch["kid"].as_str().unwrap().to_string();
    let spki_der = URL_SAFE_NO_PAD
        .decode(epoch["rsa_spki_b64"].as_str().unwrap())
        .unwrap();
    let pk = PublicKey::<Sha384, PSS, Randomized>::from_der(&spki_der).unwrap();
    let mut blinded = Vec::new();
    for i in 0..20u8 {
        let mut msg = [0u8; 32];
        msg[0] = i;
        let br = pk.blind(&mut DefaultRng, msg).unwrap();
        blinded.push(URL_SAFE_NO_PAD.encode(&br.blind_message.0));
    }

    // (a) Default credits order -> license_blob is omitted/null after settle, and /mint succeeds
    let co_credits = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/buy/checkout")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"tier":"plus"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(co_credits.status(), StatusCode::OK);
    let co_credits_json = body_json(co_credits).await;
    let c_inv = co_credits_json["data"]["invoice_id"]
        .as_str()
        .unwrap()
        .to_string();
    let c_sec = co_credits_json["data"]["claim_secret"]
        .as_str()
        .unwrap()
        .to_string();

    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/buy/demo-settle/{c_inv}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let poll_credits = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/buy/orders/{c_inv}"))
                .header(header::AUTHORIZATION, format!("Bearer {c_sec}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(poll_credits.status(), StatusCode::OK);
    let poll_credits_json = body_json(poll_credits).await;
    assert_eq!(poll_credits_json["data"]["status"], "paid");
    assert!(
        poll_credits_json["data"].get("license_blob").is_none(),
        "credits order must NOT mint a license_blob"
    );

    let mint_credits = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/buy/orders/{c_inv}/mint"))
                .header(header::AUTHORIZATION, format!("Bearer {c_sec}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "kid": kid, "blinded_messages": blinded }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mint_credits.status(), StatusCode::OK);

    // (b) Explicit license order -> license_blob is minted and verifies, and /mint is rejected with 409
    let co_lic = app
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
    assert_eq!(co_lic.status(), StatusCode::OK);
    let co_lic_json = body_json(co_lic).await;
    let l_inv = co_lic_json["data"]["invoice_id"]
        .as_str()
        .unwrap()
        .to_string();
    let l_sec = co_lic_json["data"]["claim_secret"]
        .as_str()
        .unwrap()
        .to_string();

    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/buy/demo-settle/{l_inv}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    let poll_lic = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/buy/orders/{l_inv}"))
                .header(header::AUTHORIZATION, format!("Bearer {l_sec}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(poll_lic.status(), StatusCode::OK);
    let poll_lic_json = body_json(poll_lic).await;
    assert_eq!(poll_lic_json["data"]["status"], "paid");
    let blob = poll_lic_json["data"]["license_blob"]
        .as_str()
        .expect("license order must mint license_blob");
    let now_u64 = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap();
    nulldrop_license::verify_blob(blob, &pubkey, now_u64).expect("license verifies");

    let mint_lic = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/buy/orders/{l_inv}/mint"))
                .header(header::AUTHORIZATION, format!("Bearer {l_sec}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "kid": kid, "blinded_messages": blinded }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mint_lic.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn pro_tier_mints_100_blind_credits_in_single_request() {
    let (_dir, app, _ed_pubkey) = setup_demo_vending();
    let epochs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/buy/epochs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let epochs_json = body_json(epochs_resp).await;
    let epoch = &epochs_json["data"]["epochs"][0];
    let kid = epoch["kid"].as_str().unwrap().to_string();
    let spki_der = URL_SAFE_NO_PAD
        .decode(epoch["rsa_spki_b64"].as_str().unwrap())
        .unwrap();
    let rsa_pk = PublicKey::<Sha384, PSS, Randomized>::from_der(&spki_der).unwrap();

    let (inv_id, secret) = create_and_settle_demo_order(&app, "pro").await;

    let blinded: Vec<String> = (0u8..100)
        .map(|i| {
            let mut msg = [0u8; 32];
            msg[0] = i;
            msg[1] = 0x55;
            let br = rsa_pk.blind(&mut DefaultRng, msg).unwrap();
            URL_SAFE_NO_PAD.encode(&br.blind_message.0)
        })
        .collect();

    let mint_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/buy/orders/{inv_id}/mint"))
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "kid": kid, "blinded_messages": blinded }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mint_resp.status(), StatusCode::OK);
    let mint_json = body_json(mint_resp).await;
    assert_eq!(
        mint_json["data"]["blind_signatures"]
            .as_array()
            .unwrap()
            .len(),
        100
    );
}
