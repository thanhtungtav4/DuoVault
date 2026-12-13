//! Kiểu dữ liệu dùng chung giữa app nghiệp vụ, token-broker, proxy, relay và app di động.
//!
//! Chỉ chứa kiểu và cách (de)serialize, không chứa logic nghiệp vụ (coding-standards §2).
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Thân phản hồi lỗi chung của mọi API: `{ "error": { "code", "message", "retryable" } }`
/// (coding-standards §4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub error: ApiError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// Mã ổn định dạng `nhom.ten`, ví dụ `space.lease_expired`; app dựa vào mã này để xử lý và dịch.
    pub code: String,
    /// Mô tả cho người phát triển. Không chứa dữ liệu người dùng.
    pub message: String,
    pub retryable: bool,
}

impl ApiError {
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>, retryable: bool) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            retryable,
        }
    }

    #[must_use]
    pub fn into_body(self) -> ApiErrorBody {
        ApiErrorBody { error: self }
    }
}

/// Phản hồi của `GET /v1/health` ở mọi dịch vụ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
    pub version: String,
}

impl HealthResponse {
    #[must_use]
    pub fn ok(service: &str, version: &str) -> Self {
        Self {
            status: "ok".to_owned(),
            service: service.to_owned(),
            version: version.to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_error_has_the_documented_shape() {
        let body = ApiError::new("space.lease_expired", "lease expired", false).into_body();
        let json = serde_json::to_value(&body).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "error": { "code": "space.lease_expired", "message": "lease expired", "retryable": false }
            })
        );
    }
}
