//! SCIM's own error body (RFC 7644 §3.12): `status` is a string and `scimType` names the kind.
//!
//! This is the one rust-rules exception of phase E ("one `ApiError`"): the SCIM routes cannot
//! answer in `ApiError`'s shape, because an IdP parses `urn:ietf:params:scim:api:messages:2.0:Error`.
//! It follows the precedent `error.rs` already sets for endpoints with their own wire shapes
//! (OAuth and Health bodies). The detail text is fixed per error and never holds an attribute
//! value, an address or a token.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use scim_v2::models::errors::{ScimHttpError, ScimType};
use scim_v2::schema_urns;

/// `application/scim+json`, the media type of every SCIM answer.
pub const SCIM_JSON: &str = "application/scim+json";

/// A SCIM error answer.
#[derive(Debug, Clone)]
pub struct ScimError {
    status: StatusCode,
    scim_type: Option<ScimType>,
    detail: &'static str,
    retry_after: Option<u64>,
    www_authenticate: bool,
}

/// What a SCIM error answer carried, put on the response so `scim_middleware` can store it in
/// `scim_request_errors` without parsing a body.
#[derive(Debug, Clone)]
pub struct ScimErrorInfo {
    pub scim_type: Option<String>,
    pub detail: &'static str,
}

impl ScimError {
    pub fn new(status: StatusCode, scim_type: Option<ScimType>, detail: &'static str) -> Self {
        Self {
            status,
            scim_type,
            detail,
            retry_after: None,
            www_authenticate: false,
        }
    }

    /// A path or a resource that is not there (also the answer when SCIM is off).
    pub fn not_found(detail: &'static str) -> Self {
        Self::new(StatusCode::NOT_FOUND, None, detail)
    }

    /// `401` with `WWW-Authenticate: Bearer`.
    pub fn unauthorized() -> Self {
        let mut e = Self::new(
            StatusCode::UNAUTHORIZED,
            None,
            "Authentication failed: send the directory token as a Bearer token.",
        );
        e.www_authenticate = true;
        e
    }

    /// `429` with `Retry-After`.
    pub fn too_many(retry_after: u64) -> Self {
        let mut e = Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            Some(ScimType::TooMany),
            "Too many requests. Try again later.",
        );
        e.retry_after = Some(retry_after);
        e
    }

    /// `503` with `Retry-After`: a paused directory, or a cache that cannot count.
    pub fn unavailable(retry_after: u64, detail: &'static str) -> Self {
        let mut e = Self::new(StatusCode::SERVICE_UNAVAILABLE, None, detail);
        e.retry_after = Some(retry_after);
        e
    }

    /// `501` for what RFC 7644 §3.11 allows a provider to leave out (`/Me`, `/Bulk`, `/.search`).
    pub fn not_implemented() -> Self {
        Self::new(
            StatusCode::NOT_IMPLEMENTED,
            None,
            "This endpoint is not implemented.",
        )
    }

    pub fn bad_request(scim_type: ScimType, detail: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, Some(scim_type), detail)
    }

    pub fn conflict_uniqueness(detail: &'static str) -> Self {
        Self::new(StatusCode::CONFLICT, Some(ScimType::Uniqueness), detail)
    }

    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            "The server could not complete the request.",
        )
    }
}

impl IntoResponse for ScimError {
    fn into_response(self) -> Response {
        let body = ScimHttpError {
            schemas: vec![schema_urns::ERROR.to_string()],
            scim_type: self.scim_type.clone(),
            detail: Some(self.detail.to_string()),
            status: self.status.as_u16().to_string(),
        };
        let json = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
        let mut res = (self.status, json).into_response();
        let headers = res.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(SCIM_JSON));
        if let Some(secs) = self.retry_after {
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                headers.insert(header::RETRY_AFTER, v);
            }
        }
        if self.www_authenticate {
            headers.insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"scim\""),
            );
        }
        res.extensions_mut().insert(ScimErrorInfo {
            scim_type: self.scim_type.map(|t| t.as_str().to_string()),
            detail: self.detail,
        });
        res
    }
}

/// A success answer in the SCIM media type.
pub fn scim_json(status: StatusCode, value: &serde_json::Value) -> Response {
    let json = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let mut res = (status, json).into_response();
    res.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(SCIM_JSON));
    res
}
