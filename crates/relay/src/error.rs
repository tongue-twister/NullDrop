//! JSON response envelope and normative error codes (docs/API.md §1.1, §1.3).

use axum::http::{header, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

use crate::clock::format_rfc3339;

#[derive(Debug, Serialize)]
pub struct EmptyMeta {}

#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub code: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_index: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct Envelope<T: Serialize> {
    pub data: Option<T>,
    pub error: Option<ErrorBody>,
    pub meta: EmptyMeta,
}

impl<T: Serialize> Envelope<T> {
    pub fn ok(data: T) -> Json<Self> {
        Json(Self {
            data: Some(data),
            error: None,
            meta: EmptyMeta {},
        })
    }
}

#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    PowInvalid(String),
    PowExpired(String),
    AdminNoPrivkey,
    AdminInvalidConfig(String),
    AdminAuthRequired,
    AdminForbidden(String),
    AdminOriginMismatch,
    LicenseRequired,
    LicenseInvalid(String),
    LicenseExpired,
    LicenseNotYetValid,
    LicenseUsed,
    EpochUnknown,
    EpochCertInvalid(String),
    CreditInvalid(String),
    CreditExpired,
    CreditUsed,
    CreditLimitExceeded,
    DropNotFound,
    ChunkNotFound,
    DropNotReady(String),
    DropFinalized { expires_at: Option<i64> },
    ChunkOutOfOrder { expected_index: u32 },
    DropGone,
    ChunkTooLarge,
    ChunkCountCapReached,
    DropTooLarge,
    StorageFull,
    RateLimited { retry_after_secs: u64 },
    Internal,
}

impl ApiError {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest(_)
            | Self::PowInvalid(_)
            | Self::PowExpired(_)
            | Self::AdminNoPrivkey
            | Self::AdminInvalidConfig(_)
            | Self::EpochUnknown
            | Self::CreditLimitExceeded => StatusCode::BAD_REQUEST,
            Self::LicenseRequired | Self::AdminAuthRequired => StatusCode::UNAUTHORIZED,
            Self::LicenseInvalid(_)
            | Self::LicenseExpired
            | Self::LicenseNotYetValid
            | Self::LicenseUsed
            | Self::EpochCertInvalid(_)
            | Self::CreditInvalid(_)
            | Self::CreditExpired
            | Self::CreditUsed
            | Self::AdminForbidden(_)
            | Self::AdminOriginMismatch => StatusCode::FORBIDDEN,
            Self::DropNotFound | Self::ChunkNotFound => StatusCode::NOT_FOUND,
            Self::DropNotReady(_) | Self::DropFinalized { .. } | Self::ChunkOutOfOrder { .. } => {
                StatusCode::CONFLICT
            }
            Self::DropGone => StatusCode::GONE,
            Self::ChunkTooLarge | Self::ChunkCountCapReached | Self::DropTooLarge => {
                StatusCode::PAYLOAD_TOO_LARGE
            }
            Self::StorageFull => StatusCode::INSUFFICIENT_STORAGE,
            Self::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "BAD_REQUEST",
            Self::PowInvalid(_) => "POW_INVALID",
            Self::PowExpired(_) => "POW_EXPIRED",
            Self::AdminNoPrivkey => "ADMIN_NO_PRIVKEY",
            Self::AdminInvalidConfig(_) => "ADMIN_INVALID_CONFIG",
            Self::AdminAuthRequired | Self::AdminForbidden(_) => "ADMIN_AUTH_REQUIRED",
            Self::AdminOriginMismatch => "ADMIN_ORIGIN_MISMATCH",
            Self::LicenseRequired => "LICENSE_REQUIRED",
            Self::LicenseInvalid(_) => "LICENSE_INVALID",
            Self::LicenseExpired => "LICENSE_EXPIRED",
            Self::LicenseNotYetValid => "LICENSE_NOT_YET_VALID",
            Self::LicenseUsed => "LICENSE_USED",
            Self::EpochUnknown => "EPOCH_UNKNOWN",
            Self::EpochCertInvalid(_) => "EPOCH_CERT_INVALID",
            Self::CreditInvalid(_) => "CREDIT_INVALID",
            Self::CreditExpired => "CREDIT_EXPIRED",
            Self::CreditUsed => "CREDIT_USED",
            Self::CreditLimitExceeded => "CREDIT_LIMIT_EXCEEDED",
            Self::DropNotFound => "DROP_NOT_FOUND",
            Self::ChunkNotFound => "CHUNK_NOT_FOUND",
            Self::DropNotReady(_) => "DROP_NOT_READY",
            Self::DropFinalized { .. } => "DROP_FINALIZED",
            Self::ChunkOutOfOrder { .. } => "CHUNK_OUT_OF_ORDER",
            Self::DropGone => "DROP_GONE",
            Self::ChunkTooLarge | Self::ChunkCountCapReached => "CHUNK_TOO_LARGE",
            Self::DropTooLarge => "DROP_TOO_LARGE",
            Self::StorageFull => "STORAGE_FULL",
            Self::RateLimited { .. } => "RATE_LIMITED",
            Self::Internal => "INTERNAL_ERROR",
        }
    }

    fn message(&self) -> String {
        match self {
            Self::BadRequest(m)
            | Self::PowInvalid(m)
            | Self::PowExpired(m)
            | Self::LicenseInvalid(m)
            | Self::EpochCertInvalid(m)
            | Self::CreditInvalid(m)
            | Self::AdminInvalidConfig(m)
            | Self::AdminForbidden(m) => m.clone(),
            Self::AdminNoPrivkey => {
                "no license private key found at {data_dir}/privkey.pem".to_string()
            }
            Self::AdminAuthRequired => "admin authentication required".to_string(),
            Self::AdminOriginMismatch => "Origin header does not match Host".to_string(),
            Self::LicenseRequired => {
                "This relay requires a license. Use nulldrop v1.7.0+ with --license flag."
                    .to_string()
            }
            Self::LicenseExpired => "license has expired".to_string(),
            Self::LicenseNotYetValid => "license is not yet valid".to_string(),
            Self::LicenseUsed => "license has already been used".to_string(),
            Self::EpochUnknown => "epoch key is not pinned on this relay".to_string(),
            Self::CreditExpired => "credit epoch has expired".to_string(),
            Self::CreditUsed => "credit has already been spent".to_string(),
            Self::CreditLimitExceeded => {
                "attaching credits would exceed maximum licensed drop size".to_string()
            }
            Self::DropNotFound => "drop not found".to_string(),
            Self::ChunkNotFound => "chunk not found".to_string(),
            Self::DropNotReady(m) => m.clone(),
            Self::DropFinalized { .. } => "drop is already finalized".to_string(),
            Self::ChunkOutOfOrder { .. } => {
                "chunk index does not match next expected index".to_string()
            }
            Self::DropGone => "drop has already been claimed".to_string(),
            Self::ChunkTooLarge => "chunk must be between 1 and 65592 bytes".to_string(),
            Self::ChunkCountCapReached => "chunk count cap reached".to_string(),
            Self::DropTooLarge => "drop exceeds maximum allowed size".to_string(),
            Self::StorageFull => "relay storage full".to_string(),
            Self::RateLimited { .. } => "rate limit exceeded".to_string(),
            Self::Internal => "internal server error".to_string(),
        }
    }

    fn expected_index(&self) -> Option<u32> {
        match self {
            Self::ChunkOutOfOrder { expected_index } => Some(*expected_index),
            _ => None,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status();
        let body = Envelope::<serde_json::Value> {
            data: None,
            error: Some(ErrorBody {
                code: self.code(),
                message: self.message(),
                expected_index: self.expected_index(),
            }),
            meta: EmptyMeta {},
        };

        let mut resp = (status, Json(body)).into_response();
        match self {
            Self::RateLimited { retry_after_secs } => {
                if let Ok(val) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
                    resp.headers_mut().insert(header::RETRY_AFTER, val);
                }
            }
            Self::DropFinalized {
                expires_at: Some(ts),
            } => {
                if let Some(rfc) = format_rfc3339(ts) {
                    if let Ok(val) = HeaderValue::from_str(&rfc) {
                        resp.headers_mut()
                            .insert(HeaderName::from_static("x-drop-expires-at"), val);
                    }
                }
            }
            _ => {}
        }
        resp
    }
}
