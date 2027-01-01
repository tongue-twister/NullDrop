//! Payment provider abstraction (`btcpay` Greenfield API + loopback-only `demo`).

use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::config::{is_valid_http_or_https_origin, PaymentTier};

#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("invalid webhook signature")]
    InvalidSignature,
    #[error("malformed webhook payload: {0}")]
    MalformedWebhook(String),
    #[error("provider upstream error: {0}")]
    Upstream(String),
    #[error("invalid checkout URL returned by provider")]
    InvalidCheckoutUrl,
    #[error("webhook endpoint not supported by active provider")]
    Unsupported,
}

#[derive(Debug, Clone)]
pub struct CreatedInvoice {
    pub invoice_id: String,
    pub checkout_url: String,
}

#[derive(Debug, Clone)]
pub struct WebhookEvent {
    pub invoice_id: String,
    pub is_settled: bool,
}

pub trait PaymentProvider: Send + Sync {
    fn create_invoice(
        &self,
        tier: &PaymentTier,
        public_url: &str,
        claim_secret_b64: &str,
    ) -> Result<CreatedInvoice, ProviderError>;

    fn verify_and_parse_webhook(
        &self,
        raw_body: &[u8],
        sig_header: Option<&str>,
    ) -> Result<WebhookEvent, ProviderError>;

    fn is_demo(&self) -> bool {
        false
    }
}

/// Extract `scheme://host[:port]` origin prefix for strict prefix validation.
pub fn extract_origin(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https://", r)
    } else {
        let r = trimmed.strip_prefix("http://")?;
        ("http://", r)
    };
    let authority = rest.split('/').next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(format!("{scheme}{authority}"))
}

pub fn validate_btcpay_checkout_url(checkout_url: &str, expected_base_url: &str) -> bool {
    if checkout_url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Some(expected_origin) = extract_origin(expected_base_url) else {
        return false;
    };
    let Some(actual_origin) = extract_origin(checkout_url) else {
        return false;
    };
    if !actual_origin.eq_ignore_ascii_case(&expected_origin) {
        return false;
    }
    is_valid_http_or_https_origin(&actual_origin)
}

pub struct BtcPayProvider {
    btcpay_url: String,
    store_id: String,
    api_key: Zeroizing<String>,
    webhook_secret: Zeroizing<String>,
}

impl BtcPayProvider {
    pub fn new(
        btcpay_url: String,
        store_id: String,
        api_key: Zeroizing<String>,
        webhook_secret: Zeroizing<String>,
    ) -> Self {
        Self {
            btcpay_url: btcpay_url.trim_end_matches('/').to_string(),
            store_id,
            api_key,
            webhook_secret,
        }
    }
}

#[derive(Serialize)]
struct BtcPayCreateInvoiceBody<'a> {
    amount: String,
    currency: &'a str,
    checkout: BtcPayCheckoutOptions<'a>,
    metadata: BtcPayInvoiceMetadata<'a>,
}

#[derive(Serialize)]
struct BtcPayCheckoutOptions<'a> {
    #[serde(rename = "redirectURL")]
    redirect_url: &'a str,
    #[serde(rename = "redirectAutomatically")]
    redirect_automatically: bool,
}

#[derive(Serialize)]
struct BtcPayInvoiceMetadata<'a> {
    tier: &'a str,
}

#[derive(Deserialize)]
struct BtcPayCreateInvoiceResp {
    id: String,
    #[serde(rename = "checkoutLink")]
    checkout_link: String,
}

#[derive(Deserialize)]
struct BtcPayWebhookPayload {
    #[serde(rename = "type")]
    event_type: String,
    #[serde(rename = "invoiceId")]
    invoice_id: String,
}

impl PaymentProvider for BtcPayProvider {
    fn create_invoice(
        &self,
        tier: &PaymentTier,
        public_url: &str,
        claim_secret_b64: &str,
    ) -> Result<CreatedInvoice, ProviderError> {
        let endpoint = format!(
            "{}/api/v1/stores/{}/invoices",
            self.btcpay_url, self.store_id
        );
        let amount = format!("{}.{:02}", tier.price_cents / 100, tier.price_cents % 100);
        let redirect_url = Zeroizing::new(format!(
            "{}/#buy-claim={{InvoiceId}}.{}",
            public_url.trim_end_matches('/'),
            claim_secret_b64
        ));

        let body = BtcPayCreateInvoiceBody {
            amount,
            currency: &tier.currency,
            checkout: BtcPayCheckoutOptions {
                redirect_url: redirect_url.as_str(),
                redirect_automatically: true,
            },
            metadata: BtcPayInvoiceMetadata { tier: &tier.id },
        };
        let body_json = Zeroizing::new(
            serde_json::to_string(&body)
                .map_err(|e| ProviderError::Upstream(format!("serialize request failed: {e}")))?,
        );

        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .try_proxy_from_env(false)
            .timeout_connect(Duration::from_secs(10))
            .timeout(Duration::from_secs(15))
            .build();

        let auth_header = Zeroizing::new(format!("token {}", self.api_key.as_str()));
        let resp = agent
            .post(&endpoint)
            .set("Authorization", &auth_header)
            .set("Content-Type", "application/json")
            .send_string(&body_json)
            .map_err(|e| ProviderError::Upstream(format!("BTCPay request failed: {e}")))?;

        let raw = resp
            .into_string()
            .map_err(|e| ProviderError::Upstream(format!("reading BTCPay response failed: {e}")))?;
        let parsed: BtcPayCreateInvoiceResp = serde_json::from_str(&raw)
            .map_err(|e| ProviderError::Upstream(format!("invalid BTCPay response JSON: {e}")))?;

        if parsed.id.trim().is_empty()
            || parsed.id.len() > 128
            || parsed
                .id
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ProviderError::Upstream(
                "BTCPay returned invalid invoice id".to_string(),
            ));
        }

        if !validate_btcpay_checkout_url(&parsed.checkout_link, &self.btcpay_url) {
            return Err(ProviderError::InvalidCheckoutUrl);
        }

        Ok(CreatedInvoice {
            invoice_id: parsed.id,
            checkout_url: parsed.checkout_link,
        })
    }

    fn verify_and_parse_webhook(
        &self,
        raw_body: &[u8],
        sig_header: Option<&str>,
    ) -> Result<WebhookEvent, ProviderError> {
        let header = sig_header.ok_or(ProviderError::InvalidSignature)?;
        let hex_sig = header
            .trim()
            .strip_prefix("sha256=")
            .ok_or(ProviderError::InvalidSignature)?;
        let sig_bytes = hex::decode(hex_sig).map_err(|_| ProviderError::InvalidSignature)?;
        if sig_bytes.len() != 32 {
            return Err(ProviderError::InvalidSignature);
        }

        // Verify HMAC-SHA256 in constant time BEFORE JSON parsing.
        let key = hmac::Key::new(hmac::HMAC_SHA256, self.webhook_secret.as_bytes());
        hmac::verify(&key, raw_body, &sig_bytes).map_err(|_| ProviderError::InvalidSignature)?;

        let payload: BtcPayWebhookPayload = serde_json::from_slice(raw_body)
            .map_err(|e| ProviderError::MalformedWebhook(e.to_string()))?;
        if payload.invoice_id.trim().is_empty() || payload.invoice_id.len() > 128 {
            return Err(ProviderError::MalformedWebhook(
                "invalid invoiceId".to_string(),
            ));
        }

        Ok(WebhookEvent {
            invoice_id: payload.invoice_id,
            is_settled: payload.event_type == "InvoiceSettled",
        })
    }
}

pub struct DemoProvider;

impl PaymentProvider for DemoProvider {
    fn create_invoice(
        &self,
        _tier: &PaymentTier,
        _public_url: &str,
        _claim_secret_b64: &str,
    ) -> Result<CreatedInvoice, ProviderError> {
        let rng = SystemRandom::new();
        let mut raw = [0u8; 16];
        rng.fill(&mut raw)
            .map_err(|_| ProviderError::Upstream("CSPRNG failure".to_string()))?;
        let invoice_id = format!("demo_{}", URL_SAFE_NO_PAD.encode(raw));
        let checkout_url = format!("/buy/demo-checkout/{invoice_id}");
        Ok(CreatedInvoice {
            invoice_id,
            checkout_url,
        })
    }

    fn verify_and_parse_webhook(
        &self,
        _raw_body: &[u8],
        _sig_header: Option<&str>,
    ) -> Result<WebhookEvent, ProviderError> {
        Err(ProviderError::Unsupported)
    }

    fn is_demo(&self) -> bool {
        true
    }
}
