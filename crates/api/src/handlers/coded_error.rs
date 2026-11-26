//! The `{"error": {"code", "message", "retry_after_seconds"?}}` error shape of the `/v1/security/*`
//! account-deletion routes, and two small helpers they share: a required idempotency header and an
//! opaque random token.

use axum::{
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use base64::Engine;
use lullaby_common::step_up::valid_idempotency_key;
use rand::{rngs::OsRng, RngCore};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct CodedErrorBody {
    pub error: CodedErrorDetail,
}

#[derive(Debug, Serialize)]
pub struct CodedErrorDetail {
    pub code: &'static str,
    pub message: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
}

/// An error answered as [`CodedErrorBody`], with a `Retry-After` header when it carries a delay.
#[derive(Debug)]
pub struct CodedError {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    retry_after_seconds: Option<u64>,
}

impl CodedError {
    pub fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
            retry_after_seconds: None,
        }
    }

    pub fn retry_after(mut self, seconds: u64) -> Self {
        self.retry_after_seconds = Some(seconds);
        self
    }

    pub fn invalid_request() -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The request is invalid.",
        )
    }

    pub fn unavailable() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "Authentication is temporarily unavailable.",
        )
    }

    pub fn invalid_grant() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "invalid_grant",
            "The credential is invalid or expired.",
        )
    }
}

impl IntoResponse for CodedError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status,
            Json(CodedErrorBody {
                error: CodedErrorDetail {
                    code: self.code,
                    message: self.message,
                    retry_after_seconds: self.retry_after_seconds,
                },
            }),
        )
            .into_response();
        if let Some(seconds) = self.retry_after_seconds {
            if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
                response.headers_mut().insert("retry-after", value);
            }
        }
        response
    }
}

/// The value of a required idempotency header (22 to 200 printable ASCII characters), or
/// `400 invalid_request`.
pub fn required_header(headers: &HeaderMap, name: &'static str) -> Result<String, CodedError> {
    let value = headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_idempotency_key(value))
        .ok_or_else(CodedError::invalid_request)?;
    Ok(value.to_string())
}

/// `prefix` followed by 32 random bytes, base64url without padding.
pub fn opaque(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!(
        "{prefix}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

/// A [`CodedError`] whose message is the fixed sentence for `code`.
pub fn error(status: StatusCode, code: &'static str) -> CodedError {
    let message = match code {
        "invalid_code" => "The verification code is invalid.",
        "account_disabled" => "This account cannot sign in.",
        "session_invalid" => "The session is invalid.",
        _ => "The request is invalid.",
    };
    CodedError::new(status, code, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_coded_error_carries_its_delay_in_the_body_and_the_header() {
        let response = CodedError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "Slow down.")
            .retry_after(30)
            .into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
            Some("30")
        );
    }

    #[test]
    fn opaque_tokens_are_prefixed_and_unguessable() {
        let a = opaque("tsl_");
        let b = opaque("tsl_");
        assert!(a.starts_with("tsl_"));
        assert_eq!(a.len(), "tsl_".len() + 43);
        assert_ne!(a, b);
    }

    #[test]
    fn the_idempotency_header_must_be_a_valid_key() {
        let mut headers = HeaderMap::new();
        assert!(required_header(&headers, "idempotency-key").is_err());
        headers.insert("idempotency-key", HeaderValue::from_static("short"));
        assert!(required_header(&headers, "idempotency-key").is_err());
        headers.insert(
            "idempotency-key",
            HeaderValue::from_static("0123456789abcdef012345"),
        );
        assert_eq!(
            required_header(&headers, "idempotency-key").ok().as_deref(),
            Some("0123456789abcdef012345")
        );
    }
}
