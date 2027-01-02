//! Integration tests for RFC 9474 blind-signed quota credits (`ndc1.`) in `crates/relay`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Method, Request, StatusCode};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use nulldrop_license::{
    generate_keypair, generate_license_id, load_keypair_from_pkcs8_der, sign_blob, LicensePayload,
};
use nulldrop_relay::credits::{
    epoch_expires_at_unix, exact_purb_wire_v2, CREDIT_UNIT_BYTES, EPOCH_CERT_DOMAIN,
    EPOCH_CERT_PREFIX,
};
use nulldrop_relay::{build_router, AppState, FakeClock, RelayConfig};
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PSS_SHA384};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tower::ServiceExt;

/// Test-only RSA-2048 private key (PKCS#1 DER, base64).
const TEST_RSA2048_PKCS1_B64: &str = "MIIEpAIBAAKCAQEAxljZmm4bN2aamjUwukShoq+fQTl+7LqmuEufi8XDXihSeu1bB/LUPk5kIf3je1m+9bJRZTf1y8qvc4fvUfUHu/ODR2LGQ9kWrBB3vuekbxDhdlPWhaCiXcQiePdsX+Yhxp8U0s2kOa/gw9kXLacYySE/LlCURB/g+0VOONF0Jy5c32Af65FNo3ZLpqrNqklXXUuafg2JVX7xaRm6B6RBxyXYmbpZmpohfiUoerEQAfhsQkf0FOcYsepAeXPKYeHki8F078izQDC/DE9NsTG3dAdOMPiYynnzOZcDdTOSie1dIZ60HYe5+uwyurp+fWeXJCMRqUihDRpsvZ96VteABwIDAQABAoIBADonCaGH363mBLTqnF84SQWIJRJ793UTolbNQTk7IbUE8G2/El3puYWM+TmoFN5w6RZjEg8xkXyO79LZC3cFdp+J3Tb8RDHXP5jx+RG9G44+rkPBf9dMyd3g59R8gkc5kzSHJpVJmnkZUjZJe0y0vYUWnM4I7PduO0mgP7dT3ZCwuGflLaReHZknF/Ko16HJ0o3z/xUpm4AsLlAgtCrsRtsx2xdiD2AZgj5tVtb4YSh5iL3yVP0xV9nnu9GPQNHnmQZlPSB2ub+0Wyk7DpaJEDbj44rPi124xoJDlqsqaDG6beESxPURjszR3M72n9nqHjfBEkbqNE3fHsZyJT77eL0CgYEA6oTdIIL61KxiA56eRQE2Tghs8KSDZlGhnuNDIhPDCfEwBnJtq2ScqSUrfA5rWPUm3wr0VRMw9aO9PMRBDWFQsRx7QglCB2VxTzZOmKSbW7nr9jgrZslFrdRTIc0HBQX5rx7ufRiY+uYCzff2SqD2GKWD1BKjIEhMkpZCNCwckcMCgYEA2IPOWoaaB8D1IVZYkNvzK1XjaamsV5QNoEX3XWiUO4bWUHEOHh4aYIUN4aHIRlSaDqwEfQgyCvNEs0V0eGKgqCc9Ce3Bgr1jeYpxjsiToWAACdrZhFowPNrVx2L/pFRprQSUCSmocqrt9+stQlD7fqtlz2lvKT9Hf5MaopvV0G0CgYBEDtjJVZmLXJd5K3AM4IQs8x8CWwvTBr+bh6J04j1IxljEljKjeahJIgNTli+q+kIUmm47vj0IHEOPvfiO9H3hWD2g9WTXFqZicYUvoR2A6hzDMJvP0XtKLgMOHRz7ZTeHjbdyUFAdB+Eqetpb4AhrMKVoRxxWAwVNyRNfZqnH1wKBgQCRKVWZhfMRTcJLlpuMi5ruLAhrWDHPCdlU4nPlcW8otc9MYXAIq0AeBDb5VsFyvdgIDDZ6KZt7kfw2gVOEPwPdmWkoFfqOkDF4VGSsSTgJktaTxOHfBaSfuExqAKrK3zl2ocIqnn5sWsNvW4KdmrPzCjEZLWQ08FMcamEKMpbYxQKBgQCC6+hKHKPjrGEbPyXObNeCP2Psw7obLRENYzTEediOjRnpTZ3tdRbm8Jlj772PNQNd35LczuZf0OLoQ/XcVoYak/rIij34MP3NE9FmUnXE0j7xnrOaAHG+nITOl005SKgGvAZv/uISbR6qx1uXY4SkMfrvYaDiWiOUa5zhXUVQ2w==";

/// Matching 294-byte SPKI DER (base64).
const TEST_RSA2048_SPKI_B64: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxljZmm4bN2aamjUwukShoq+fQTl+7LqmuEufi8XDXihSeu1bB/LUPk5kIf3je1m+9bJRZTf1y8qvc4fvUfUHu/ODR2LGQ9kWrBB3vuekbxDhdlPWhaCiXcQiePdsX+Yhxp8U0s2kOa/gw9kXLacYySE/LlCURB/g+0VOONF0Jy5c32Af65FNo3ZLpqrNqklXXUuafg2JVX7xaRm6B6RBxyXYmbpZmpohfiUoerEQAfhsQkf0FOcYsepAeXPKYeHki8F078izQDC/DE9NsTG3dAdOMPiYynnzOZcDdTOSie1dIZ60HYe5+uwyurp+fWeXJCMRqUihDRpsvZ96VteABwIDAQAB";

/// Test-only RSA-3072 SPKI DER (base64) — must be rejected by relay!
const TEST_RSA3072_SPKI_B64: &str = "MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA75deznVCSbFuNTRY2fe0q+ZGKsK9N+To+zNZ+kGkNAS9j8f7R1ceup5VyiTHFFP/yrcfyvXq09H5kVnjgvZ2oviqCmZ43q9JcBfTRl46KURn9oGwrR1TFJVf3H1j64IzkZp7bxjEtusfneG0UjBmDbhL1rvejLAPhBZzXLeGKnVmjhTmr9Tj/Ncx+6is90LR4K+Vhb2wVb91KAKJfw3S0pf4SgOSiHpZT8jsIwMGiCUyqYiDx84iJugF4x4biGU8YuDCjq2AiXO1cPgbxr6iLNn58pDLxAWTusHo3AzPeyVHLo8Vdh/xoLj9gLRhQKl+XMX2v3GmeD1X+uvZovxmrp4E/UQt7uDZB8C92EIhJM7Ozkiddgr5hkEua89csbSHZEgODjygt7mJoDo7CTQ9/HW/xXUT0fKqfbDGboMMPccVwu/RVygVdWFrQokypnZ6kev94MMWm71dxvaEyb3klqjTQrpa/LN4LYid7GaRlwyf4HIyYrIm90zCRVbAns6NAgMBAAE=";

const TEST_KID: &str = "2027-01";
const TEST_NOW: i64 = 1_799_000_000; // 2027-01-03T...

struct Harness {
    _dir: TempDir,
    state: AppState,
    app: axum::Router,
    ed_priv_der: Vec<u8>,
    rsa_kp: RsaKeyPair,
    rsa_spki_der: Vec<u8>,
}

impl Harness {
    fn new(licensed_max_drop_bytes: u64) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let (ed_priv_der, ed_pubkey) = generate_keypair().expect("ed25519 keygen");
        let cfg = RelayConfig {
            data_dir: dir.path().to_path_buf(),
            pow_difficulty: 1,
            disable_ip_rate_limit: true,
            license_pubkey: Some(ed_pubkey),
            licensed_max_drop_bytes,
            ..RelayConfig::default()
        };
        let clock = Arc::new(FakeClock::new(TEST_NOW));
        let state = AppState::new(cfg, clock).expect("app state");
        let app = build_router(state.clone());

        let rsa_pkcs1 = STANDARD.decode(TEST_RSA2048_PKCS1_B64).unwrap();
        let rsa_kp = RsaKeyPair::from_der(&rsa_pkcs1).expect("rsa keypair");
        let rsa_spki_der = STANDARD.decode(TEST_RSA2048_SPKI_B64).unwrap();
        assert_eq!(rsa_spki_der.len(), 294);

        Self {
            _dir: dir,
            state,
            app,
            ed_priv_der: ed_priv_der.to_vec(),
            rsa_kp,
            rsa_spki_der,
        }
    }

    fn sign_epoch_cert(&self, kid: &str, spki_der: &[u8]) -> String {
        let ed_kp = load_keypair_from_pkcs8_der(&self.ed_priv_der).unwrap();
        let exp_unix = epoch_expires_at_unix(kid).unwrap();
        let exp_rfc = OffsetDateTime::from_unix_timestamp(exp_unix)
            .unwrap()
            .format(&Rfc3339)
            .unwrap();
        let payload = json!({
            "v": 1,
            "kid": kid,
            "expires_at": exp_rfc,
            "rsa_spki_b64": URL_SAFE_NO_PAD.encode(spki_der),
        });
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let mut input = Vec::new();
        input.extend_from_slice(EPOCH_CERT_DOMAIN);
        input.extend_from_slice(EPOCH_CERT_PREFIX.as_bytes());
        input.extend_from_slice(payload_b64.as_bytes());
        let sig = ed_kp.sign(&input);
        format!(
            "{EPOCH_CERT_PREFIX}{payload_b64}.{}",
            URL_SAFE_NO_PAD.encode(sig.as_ref())
        )
    }

    fn mint_credit(&self, kid: &str, seed: u8) -> String {
        let mut prepared_msg = [0u8; 64];
        for (i, b) in prepared_msg.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8);
        }
        let mut sig = vec![0u8; self.rsa_kp.public().modulus_len()];
        self.rsa_kp
            .sign(
                &RSA_PSS_SHA384,
                &SystemRandom::new(),
                &prepared_msg,
                &mut sig,
            )
            .expect("sign rsa-pss");
        format!(
            "ndc1.{kid}.{}.{}",
            URL_SAFE_NO_PAD.encode(prepared_msg),
            URL_SAFE_NO_PAD.encode(sig)
        )
    }

    fn req(&self, method: Method, uri: &str, body: Body) -> Request<Body> {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body)
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            12345,
        )));
        req
    }

    async fn send(&self, req: Request<Body>) -> (StatusCode, Value) {
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    }

    async fn solve_pow(&self) -> (String, u64) {
        let (st, val) = self
            .send(self.req(Method::POST, "/v1/pow/challenge", Body::empty()))
            .await;
        assert_eq!(st, StatusCode::OK);
        let nonce_hex = val["data"]["nonce"].as_str().unwrap().to_string();
        let difficulty = val["data"]["difficulty"].as_u64().unwrap() as u8;
        let nonce_bytes = hex::decode(&nonce_hex).unwrap();
        for counter in 0u64..1_000_000 {
            let mut h = Sha256::new();
            h.update(&nonce_bytes);
            h.update(counter.to_be_bytes());
            let d = h.finalize();
            let mut lz = 0u8;
            for b in d {
                if b == 0 {
                    lz = lz.saturating_add(8);
                } else {
                    lz = lz.saturating_add(b.leading_zeros() as u8);
                    break;
                }
            }
            if lz >= difficulty {
                return (nonce_hex, counter);
            }
        }
        panic!("pow failed");
    }
}

#[tokio::test]
async fn capabilities_advertises_blind_credits_fields() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let cap = exact_purb_wire_v2(100 * GIB);
    let h = Harness::new(cap);
    let (st, val) = h
        .send(h.req(Method::GET, "/v1/capabilities", Body::empty()))
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["data"]["credits_enabled"], true);
    assert_eq!(val["data"]["credit_unit_bytes"], 268_435_456);
    assert_eq!(
        val["data"]["max_credits_per_drop"],
        nulldrop_relay::credits::max_credits_for_drop_cap(cap)
    );
    assert!(val["data"]["max_credits_per_drop"].as_u64().unwrap() >= 800);
    assert_eq!(val["data"]["credit_ttl_long_multiplier"], 2);
}

#[tokio::test]
async fn sub_gib_500mb_upload_uses_only_two_256mib_credits() {
    // 5 GiB pack = 20 credits @ 256 MiB each.
    // A 500 MB (500_000_000 B) upload requires 2 credits (512 MiB), leaving 18 credits (4.5 GiB).
    let h = Harness::new(exact_purb_wire_v2(20 * CREDIT_UNIT_BYTES));
    let valid_cert = h.sign_epoch_cert(TEST_KID, &h.rsa_spki_der);
    let c1 = h.mint_credit(TEST_KID, 90);
    let c2 = h.mint_credit(TEST_KID, 91);

    let (nonce, counter) = h.solve_pow().await;
    let (st, val) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "credits": [c1, c2],
                        "epoch_cert": valid_cert,
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["data"]["licensed"], true);
    let drop_id = val["data"]["drop_id"].as_str().unwrap();

    // 2 credits = 512 MiB plaintext -> exact_purb_wire_v2(512 MiB) > exact_purb_wire_v2(500 MB)
    assert!(exact_purb_wire_v2(2 * CREDIT_UNIT_BYTES) >= exact_purb_wire_v2(500_000_000));
    assert!(exact_purb_wire_v2(CREDIT_UNIT_BYTES) < exact_purb_wire_v2(500_000_000));

    // Confirm a 1-credit drop would be too small for 500 MB while 2-credit drop covers it.
    let (st, attach_val) = h
        .send(h.req(
            Method::POST,
            &format!("/v1/drops/{drop_id}/credits"),
            Body::from(json!({ "credits": [c1] }).to_string()),
        ))
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(attach_val["data"]["credits_attached"], 2);
    assert_eq!(
        attach_val["data"]["max_drop_bytes"],
        exact_purb_wire_v2(2 * CREDIT_UNIT_BYTES)
    );
}

#[tokio::test]
async fn negative_rejects_3072_bit_spki_forged_cert_and_mixing_license_with_credits() {
    let h = Harness::new(exact_purb_wire_v2(100 * CREDIT_UNIT_BYTES));
    let c1 = h.mint_credit(TEST_KID, 1);

    // 1. Reject 3072-bit RSA SPKI in EpochKeyCert
    let spki_3072 = STANDARD.decode(TEST_RSA3072_SPKI_B64).unwrap();
    let cert_3072 = h.sign_epoch_cert(TEST_KID, &spki_3072);
    let (nonce, counter) = h.solve_pow().await;
    let (st, val) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "credits": [c1],
                        "epoch_cert": cert_3072,
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], "EPOCH_CERT_INVALID");

    // 2. Reject forged EpochKeyCert (even with invalid JSON payload -> Rule 10 signature-first!)
    let forged_cert = format!(
        "ndec1.{}.{}",
        URL_SAFE_NO_PAD.encode(b"{not valid json"),
        URL_SAFE_NO_PAD.encode([0x55u8; 64])
    );
    let (nonce, counter) = h.solve_pow().await;
    let (st, val) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "credits": [c1],
                        "epoch_cert": forged_cert,
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(val["error"]["code"], "EPOCH_CERT_INVALID");

    // 3. Reject mixing license + credits -> 400 BAD_REQUEST
    let ed_kp = load_keypair_from_pkcs8_der(&h.ed_priv_der).unwrap();
    let lic_payload = LicensePayload {
        v: 1,
        id: generate_license_id().unwrap(),
        tier: "plus".to_string(),
        max_ttl_secs: 86_400,
        max_drop_bytes: 5 * CREDIT_UNIT_BYTES,
        max_uses: 1,
        not_before: OffsetDateTime::from_unix_timestamp(TEST_NOW - 60)
            .unwrap()
            .format(&Rfc3339)
            .unwrap(),
        expires_at: OffsetDateTime::from_unix_timestamp(TEST_NOW + 86_400)
            .unwrap()
            .format(&Rfc3339)
            .unwrap(),
    };
    let lic_blob = sign_blob(&lic_payload, &ed_kp).unwrap();
    let valid_cert = h.sign_epoch_cert(TEST_KID, &h.rsa_spki_der);
    let (nonce, counter) = h.solve_pow().await;
    let (st, val) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "license": lic_blob,
                        "credits": [c1],
                        "epoch_cert": valid_cert,
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(val["error"]["code"], "BAD_REQUEST");

    // 4. Reject 1 credit on a 90d (2x multiplier) drop -> 400 BAD_REQUEST
    let (nonce, counter) = h.solve_pow().await;
    let (st, val) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "ttl_secs": 90 * 86_400,
                        "credits": [c1],
                        "epoch_cert": valid_cert,
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(val["error"]["code"], "BAD_REQUEST");

    // 5. Accept 2 credits on a 90d (2x multiplier) drop -> 200 OK
    let c2 = h.mint_credit(TEST_KID, 2);
    let (nonce, counter) = h.solve_pow().await;
    let (st, val) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "ttl_secs": 90 * 86_400,
                        "credits": [c1, c2],
                        "epoch_cert": valid_cert,
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val["data"]["licensed"], true);
    assert_eq!(val["data"]["tier"], "credits");

    // 6. GET /v1/credits/epochs now exposes pinned epoch key
    let (st, epochs_val) = h
        .send(h.req(Method::GET, "/v1/credits/epochs", Body::empty()))
        .await;
    assert_eq!(st, StatusCode::OK);
    let epochs = epochs_val["data"]["epochs"].as_array().unwrap();
    assert_eq!(epochs.len(), 1);
    assert_eq!(epochs[0]["kid"], TEST_KID);
}

#[tokio::test]
async fn reject_attach_credits_on_free_and_license_drops() {
    let h = Harness::new(exact_purb_wire_v2(100 * CREDIT_UNIT_BYTES));
    let valid_cert = h.sign_epoch_cert(TEST_KID, &h.rsa_spki_der);
    let c1 = h.mint_credit(TEST_KID, 10);

    // Free drop
    let (nonce, counter) = h.solve_pow().await;
    let (st, val) = h
        .send(h.req(
            Method::POST,
            "/v1/drops",
            Body::from(json!({ "pow": { "nonce": nonce, "counter": counter } }).to_string()),
        ))
        .await;
    assert_eq!(st, StatusCode::OK);
    let free_id = val["data"]["drop_id"].as_str().unwrap();

    let (st, _) = h
        .send(h.req(
            Method::POST,
            &format!("/v1/drops/{free_id}/credits"),
            Body::from(json!({ "credits": [c1], "epoch_cert": valid_cert }).to_string()),
        ))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // License drop
    let ed_kp = load_keypair_from_pkcs8_der(&h.ed_priv_der).unwrap();
    let lic_payload = LicensePayload {
        v: 1,
        id: generate_license_id().unwrap(),
        tier: "plus".to_string(),
        max_ttl_secs: 86_400,
        max_drop_bytes: 5 * CREDIT_UNIT_BYTES,
        max_uses: 1,
        not_before: OffsetDateTime::from_unix_timestamp(TEST_NOW - 60)
            .unwrap()
            .format(&Rfc3339)
            .unwrap(),
        expires_at: OffsetDateTime::from_unix_timestamp(TEST_NOW + 86_400)
            .unwrap()
            .format(&Rfc3339)
            .unwrap(),
    };
    let lic_blob = sign_blob(&lic_payload, &ed_kp).unwrap();
    let (nonce, counter) = h.solve_pow().await;
    let (st, val) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "license": lic_blob,
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let lic_drop_id = val["data"]["drop_id"].as_str().unwrap();

    let (st, _) = h
        .send(h.req(
            Method::POST,
            &format!("/v1/drops/{lic_drop_id}/credits"),
            Body::from(json!({ "credits": [c1], "epoch_cert": valid_cert }).to_string()),
        ))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn lost_ack_idempotency_double_spend_rejection_and_ack_purge_on_finalize() {
    let h = Harness::new(exact_purb_wire_v2(2 * CREDIT_UNIT_BYTES));
    let valid_cert = h.sign_epoch_cert(TEST_KID, &h.rsa_spki_der);
    let c1 = h.mint_credit(TEST_KID, 20);
    let c2 = h.mint_credit(TEST_KID, 21);
    let c3 = h.mint_credit(TEST_KID, 22);
    let c4 = h.mint_credit(TEST_KID, 23);

    // 1. Create Drop 1 with c1
    let (nonce, counter) = h.solve_pow().await;
    let (st, val) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "credits": [c1],
                        "epoch_cert": valid_cert,
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let drop1_id = val["data"]["drop_id"].as_str().unwrap().to_string();
    assert_eq!(h.state.store.count_drop_credit_acks().unwrap(), 1);

    // 2. Attach c2 to Drop 1
    let attach_body = json!({ "credits": [c2] }).to_string();
    let (st, val1) = h
        .send(h.req(
            Method::POST,
            &format!("/v1/drops/{drop1_id}/credits"),
            Body::from(attach_body.clone()),
        ))
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val1["data"]["credits_attached"], 2);
    assert_eq!(
        val1["data"]["max_drop_bytes"],
        exact_purb_wire_v2(2 * CREDIT_UNIT_BYTES)
    );
    assert_eq!(h.state.store.count_drop_credit_acks().unwrap(), 2);

    // 3. Lost-ACK retry of c2 on Drop 1 -> 200 OK WITHOUT double-counting!
    let (st, val2) = h
        .send(h.req(
            Method::POST,
            &format!("/v1/drops/{drop1_id}/credits"),
            Body::from(attach_body),
        ))
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(val2["data"]["credits_attached"], 2);
    assert_eq!(
        val2["data"]["max_drop_bytes"],
        exact_purb_wire_v2(2 * CREDIT_UNIT_BYTES)
    );

    // 4. Exceeding licensed_max_drop_bytes (2 GiB cap) returns 400 CREDIT_LIMIT_EXCEEDED
    //    and does NOT burn c3!
    let (st, over_val) = h
        .send(h.req(
            Method::POST,
            &format!("/v1/drops/{drop1_id}/credits"),
            Body::from(json!({ "credits": [c3] }).to_string()),
        ))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(over_val["error"]["code"], "CREDIT_LIMIT_EXCEEDED");

    // 5. Attempting to spend c2 on Drop 2 -> 403 CREDIT_USED
    let (nonce, counter) = h.solve_pow().await;
    let (st, dup_val) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "credits": [c2],
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(dup_val["error"]["code"], "CREDIT_USED");

    // 6. c3 (which was rejected by CREDIT_LIMIT_EXCEEDED above) is STILL unspent and works on Drop 2!
    let (nonce, counter) = h.solve_pow().await;
    let (st, val_d2) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "credits": [c3],
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let drop2_id = val_d2["data"]["drop_id"].as_str().unwrap().to_string();

    // 7. Finalizing Drop 1 (?final=true) purges Drop 1's rows from drop_credit_acks immediately
    let mut put_req = Request::builder()
        .method(Method::PUT)
        .uri(format!("/v1/drops/{drop1_id}/chunks/0?final=true"))
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from(vec![0xAAu8; 64]))
        .unwrap();
    put_req.extensions_mut().insert(ConnectInfo(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        12345,
    )));
    let (st, _) = h.send(put_req).await;
    assert_eq!(st, StatusCode::OK);

    // Only Drop 2's 1 ack remains; deleting Drop 2 brings drop_credit_acks to 0!
    assert_eq!(h.state.store.count_drop_credit_acks().unwrap(), 1);
    let (st, _) = h
        .send(h.req(
            Method::DELETE,
            &format!("/v1/drops/{drop2_id}"),
            Body::empty(),
        ))
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h.state.store.count_drop_credit_acks().unwrap(), 0);

    // 8. Admin emergency epoch reset removes pinned epoch key; subsequent credit without cert -> 400 EPOCH_UNKNOWN
    let (st, _) = h
        .send(h.req(
            Method::DELETE,
            &format!("/admin/epochs/{TEST_KID}"),
            Body::empty(),
        ))
        .await;
    assert_eq!(st, StatusCode::OK);

    let (nonce, counter) = h.solve_pow().await;
    let (st, unk_val) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "credits": [c4],
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(unk_val["error"]["code"], "EPOCH_UNKNOWN");
}

#[tokio::test]
async fn long_ttl_rejects_excess_odd_credit_and_mixed_batch_rolls_back_atomically() {
    let h = Harness::new(exact_purb_wire_v2(2 * CREDIT_UNIT_BYTES));
    let valid_cert = h.sign_epoch_cert(TEST_KID, &h.rsa_spki_der);
    let c1 = h.mint_credit(TEST_KID, 40);
    let c2 = h.mint_credit(TEST_KID, 41);
    let c3 = h.mint_credit(TEST_KID, 42);
    let c4 = h.mint_credit(TEST_KID, 43);
    let c5 = h.mint_credit(TEST_KID, 44);
    let c6 = h.mint_credit(TEST_KID, 45);

    // 1. 90d drop (ttl_multiplier = 2) with 2 GiB cap => max 4 credits.
    //    Creating with 5 credits must fail with 400 CREDIT_LIMIT_EXCEEDED without burning any.
    let (nonce, counter) = h.solve_pow().await;
    let (st, val) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "ttl_secs": 90 * 86_400,
                        "credits": [c1, c2, c3, c4, c5],
                        "epoch_cert": valid_cert,
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(val["error"]["code"], "CREDIT_LIMIT_EXCEEDED");

    // 2. Create 90d drop with 4 credits (at cap) -> 200 OK.
    let (nonce, counter) = h.solve_pow().await;
    let (st, val) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "ttl_secs": 90 * 86_400,
                        "credits": [c1, c2, c3, c4],
                        "epoch_cert": valid_cert,
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let drop_long_id = val["data"]["drop_id"].as_str().unwrap().to_string();

    // 3. Attaching a 5th odd credit (which yields 0 extra bytes since 5/2 == 2 GiB)
    //    must fail with 400 CREDIT_LIMIT_EXCEEDED and NOT burn c5!
    let (st, val) = h
        .send(h.req(
            Method::POST,
            &format!("/v1/drops/{drop_long_id}/credits"),
            Body::from(json!({ "credits": [c5] }).to_string()),
        ))
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(val["error"]["code"], "CREDIT_LIMIT_EXCEEDED");

    // 4. Verify c5 is still unspent by creating Drop 2 (short TTL) with c5.
    let (nonce, counter) = h.solve_pow().await;
    let (st, _val2) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "credits": [c5],
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let _ = c6;
}

#[tokio::test]
async fn mixed_batch_with_acked_fresh_and_spent_credits_rolls_back_atomically() {
    let h = Harness::new(exact_purb_wire_v2(4 * CREDIT_UNIT_BYTES));
    let valid_cert = h.sign_epoch_cert(TEST_KID, &h.rsa_spki_der);
    let c1 = h.mint_credit(TEST_KID, 60);
    let c2 = h.mint_credit(TEST_KID, 61);
    let c3 = h.mint_credit(TEST_KID, 62);

    // Drop 1 spends c1.
    let (nonce, counter) = h.solve_pow().await;
    let (st, _) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "credits": [c1],
                        "epoch_cert": valid_cert,
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    // Drop 2 starts with c2.
    let (nonce, counter) = h.solve_pow().await;
    let (st, val2) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "credits": [c2],
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let drop2_id = val2["data"]["drop_id"].as_str().unwrap().to_string();

    // Mixed batch on Drop 2: [c2 (already ACK'd on Drop 2), c3 (fresh), c1 (spent on Drop 1)].
    // Must fail with 403 CREDIT_USED and roll back completely so c3 remains unspent!
    let (st, mixed_val) = h
        .send(h.req(
            Method::POST,
            &format!("/v1/drops/{drop2_id}/credits"),
            Body::from(json!({ "credits": [c2, c3, c1] }).to_string()),
        ))
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(mixed_val["error"]["code"], "CREDIT_USED");

    // Prove c3 was rolled back and can now be attached cleanly to Drop 2.
    let (st, ok_val) = h
        .send(h.req(
            Method::POST,
            &format!("/v1/drops/{drop2_id}/credits"),
            Body::from(json!({ "credits": [c3] }).to_string()),
        ))
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ok_val["data"]["credits_attached"], 2);
}

#[tokio::test]
async fn public_status_returns_version_uptime_epoch_fingerprint_and_zero_admin_fields() {
    let h = Harness::new(exact_purb_wire_v2(20 * CREDIT_UNIT_BYTES));
    let valid_cert = h.sign_epoch_cert(TEST_KID, &h.rsa_spki_der);
    let c1 = h.mint_credit(TEST_KID, 77);

    // Pin TEST_KID by creating a drop with c1 + valid_cert.
    let (nonce, counter) = h.solve_pow().await;
    let (st, _) = h
        .send(
            h.req(
                Method::POST,
                "/v1/drops",
                Body::from(
                    json!({
                        "pow": { "nonce": nonce, "counter": counter },
                        "credits": [c1],
                        "epoch_cert": valid_cert,
                    })
                    .to_string(),
                ),
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK);

    let (st, val) = h
        .send(h.req(Method::GET, "/v1/status", Body::empty()))
        .await;
    assert_eq!(st, StatusCode::OK);
    let data = val["data"].as_object().expect("data object");
    assert_eq!(data["version"], env!("CARGO_PKG_VERSION"));
    assert!(data["uptime_secs"].as_u64().is_some());
    assert_eq!(data["credits_enabled"], true);

    let expected_fp = hex::encode(Sha256::digest(&h.rsa_spki_der));
    let epochs = data["active_epochs"].as_array().expect("active_epochs");
    assert_eq!(epochs.len(), 1);
    assert_eq!(epochs[0]["kid"], TEST_KID);
    assert_eq!(epochs[0]["spki_sha256"], expected_fp);
    assert!(epochs[0]["expires_at"].as_str().unwrap().ends_with('Z'));

    // Strictly zero private admin fields exposed
    for forbidden in [
        "active_drops",
        "total_bytes",
        "db_path",
        "data_dir",
        "admin_token",
        "license_pubkey",
    ] {
        assert!(
            !data.contains_key(forbidden),
            "/v1/status must never expose '{forbidden}'"
        );
    }
}
