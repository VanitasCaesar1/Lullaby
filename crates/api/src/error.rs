//! The API crate's single error type, and the one error shape.
//!
//! Every error body is `{"error": "<code>", "message": "<text>", "retry_after"?: <seconds>}`
//! (`docs/designs/flows-and-contracts.md` §3). `error` is an [`ErrorCode`] and its meaning
//! never changes; `message` is English for logs and developers, and nothing may branch on it;
//! `retry_after` rides on 429s and lockouts, next to the `Retry-After` header.
//! [`ApiError::from_code`] builds it, taking the status from [`ErrorCode::status`].
//!
//! Server errors (5xx) never carry caller text: a 500 always sends the fixed message
//! `Internal error`, and the underlying storage, JWT, cache or WebAuthn error is logged where it
//! is converted, never put in a body.
//!
//! Three exceptions keep their own shapes, because a standard or a path version promises them:
//! OAuth (`{"error","error_description"}`, RFC 6749), SCIM (RFC 7644), and the `/v1/security/*`
//! routes (`handlers::coded_error`'s `{"error":{"code","message"}}`).
//!
//! During Phase 1 the constructors that name a status (`new`, `coded`, `bad_request`, ...) stay
//! as hidden shims that produce today's bodies, so each batch of routes can move alone. Phase 1
//! ends by deleting them.

use std::fmt::Display;

use axum::{
    http::{HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};

pub use crate::error_code::ErrorCode;

/// The old `{"error": "<message>"}` body, kept while batches 1b and 1c still build it. Phase 1
/// ends by deleting it.
#[doc(hidden)]
#[derive(Debug, serde::Serialize)]
pub struct LegacyErrorResponse {
    pub error: String,
}

/// Fixed body text for every server-side failure.
pub const INTERNAL_MESSAGE: &str = "Internal error";

#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    /// Stable machine-readable label for logs and tests. Sent to clients only when `coded`:
    /// otherwise the wire shape is `{"error": "<message>"}`.
    code: &'static str,
    message: String,
    /// The body is `{"error": "<code>", "message": "<message>"}`.
    coded: bool,
    /// Further fields of a coded body ([`ApiError::with_field`]).
    extra: Vec<(&'static str, serde_json::Value)>,
    /// The contract code, for errors built with [`ApiError::from_code`]. It rides on the
    /// response's extensions so the counters layer reads it without parsing the body.
    error_code: Option<ErrorCode>,
    /// Seconds before a retry may succeed: the body's `retry_after` and the `Retry-After` header.
    retry_after: Option<u64>,
}

// Not every constructor and accessor is used by every build of the crate.
#[allow(dead_code)]
impl ApiError {
    /// An error in the one shape: its status is `code.status()`, its body
    /// `{"error": "<code>", "message": "<message>"}` plus any extras.
    pub fn from_code(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            status: code.status(),
            code: code.as_str(),
            message: message.into(),
            coded: true,
            extra: Vec::new(),
            error_code: Some(code),
            retry_after: None,
        }
    }

    /// Seconds before a retry may succeed: sets the body's `retry_after` and the `Retry-After`
    /// header, as `CodedError::retry_after` does for `/v1/security/*`.
    pub fn with_retry_after(mut self, seconds: u64) -> Self {
        self.retry_after = Some(seconds);
        self
    }

    /// The contract code, when the error was built with [`ApiError::from_code`].
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.error_code
    }

    #[doc(hidden)]
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            coded: false,
            extra: Vec::new(),
            error_code: None,
            retry_after: None,
        }
    }

    /// One more field in the coded body, such as a count. Ignored for a plain or 500 body.
    pub fn with_field(mut self, key: &'static str, value: impl Into<serde_json::Value>) -> Self {
        self.extra.push((key, value.into()));
        self
    }

    /// An error whose body carries its code: `{"error": "<code>", "message": "<message>"}`.
    /// A 500 still sends only the fixed text as its message.
    #[doc(hidden)]
    pub fn coded(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            coded: true,
            ..Self::new(status, code, message)
        }
    }

    /// The same error with the coded body, for a route that answers every error that way even
    /// when the code came from a shared helper.
    #[doc(hidden)]
    pub fn into_coded(mut self) -> Self {
        self.coded = true;
        self
    }

    #[doc(hidden)]
    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    #[doc(hidden)]
    pub fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, message)
    }

    #[doc(hidden)]
    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, message)
    }

    #[doc(hidden)]
    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }

    #[doc(hidden)]
    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    #[doc(hidden)]
    pub fn bad_gateway(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, code, message)
    }

    #[doc(hidden)]
    pub fn unavailable(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, code, message)
    }

    /// `500 internal_error` with the fixed message. Carries no detail about the cause. Every
    /// route answers a server failure in the one shape: the web reads either shape, and nothing
    /// branches on a 500's text.
    pub fn internal() -> Self {
        Self::from_code(ErrorCode::InternalError, INTERNAL_MESSAGE)
    }

    /// Log `err` at error level and return `internal()`. For error types that
    /// have no `From` impl here (WebAuthn, LDAP, serde, ...):
    /// `.map_err(ApiError::internal_from)`.
    pub fn internal_from<E: Display>(err: E) -> Self {
        tracing::error!(error = %err, "internal error");
        Self::internal()
    }

    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn code(&self) -> &'static str {
        self.code
    }

    /// The text clients see in `{"error": ...}`.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {}: {}",
            self.status.as_u16(),
            self.code,
            self.message
        )
    }
}

impl std::error::Error for ApiError {}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        // A 500 never carries caller-supplied text, whatever constructor made it.
        // 502/503 keep their fixed, client-safe messages ("X login is not configured").
        let message = if self.status == StatusCode::INTERNAL_SERVER_ERROR {
            INTERNAL_MESSAGE.to_string()
        } else {
            self.message
        };
        let body = if self.coded {
            let mut body = serde_json::json!({ "error": self.code, "message": message });
            if self.status != StatusCode::INTERNAL_SERVER_ERROR {
                for (key, value) in self.extra {
                    body[key] = value;
                }
                if let Some(seconds) = self.retry_after {
                    body["retry_after"] = seconds.into();
                }
            }
            body
        } else {
            serde_json::json!({ "error": message })
        };
        let mut response = (self.status, Json(body)).into_response();
        if let Some(seconds) = self.retry_after {
            if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
                response
                    .headers_mut()
                    .insert(axum::http::header::RETRY_AFTER, value);
            }
        }
        if let Some(code) = self.error_code {
            response.extensions_mut().insert(code);
        }
        response
    }
}

impl From<lullaby_common::Error> for ApiError {
    fn from(err: lullaby_common::Error) -> Self {
        use lullaby_common::Error;
        match err {
            Error::Validation(msg) => Self::from_code(ErrorCode::ValidationFailed, msg),
            Error::UserNotFound => Self::from_code(ErrorCode::UserNotFound, "User not found"),
            Error::SessionNotFound => {
                Self::from_code(ErrorCode::SessionNotFound, "Session not found")
            }
            // The key ring has no active signer (a revoked key nothing replaced): no token can
            // be minted until an operator rotates. Not the caller's fault and not a bug.
            Error::NoSigner => {
                tracing::error!("no active signing key: cannot mint a token");
                Self::from_code(
                    ErrorCode::SigningUnavailable,
                    "Sign-in is temporarily unavailable. Try again shortly.",
                )
            }
            other => {
                tracing::error!(error = %other, "internal error");
                Self::internal()
            }
        }
    }
}

/// Custom role errors (design B.3): every one with its code in the body. A role of another
/// organization and a role that does not exist are the same `404 role_not_found`.
impl From<lullaby_storage::org_custom_roles::RoleError> for ApiError {
    fn from(err: lullaby_storage::org_custom_roles::RoleError) -> Self {
        use lullaby_storage::org_custom_roles::RoleError as E;
        match err {
            E::InvalidSlug => Self::from_code(
                ErrorCode::InvalidRoleSlug,
                "A role slug is 2 to 40 lower-case letters, digits and single hyphens",
            ),
            E::ReservedSlug => Self::from_code(
                ErrorCode::ReservedSlug,
                "That slug is reserved: it names a template role or starts with `custom`",
            ),
            E::InvalidName => Self::from_code(
                ErrorCode::InvalidRoleName,
                "A role name is 1 to 60 characters and a description at most 300",
            ),
            E::InvalidScope(name) => Self::from_code(
                ErrorCode::InvalidRoleScope,
                format!("{name} is not a scope this organization's roles may carry"),
            ),
            E::NoScopes => Self::from_code(
                ErrorCode::InvalidRoleScope,
                "A role needs at least one scope",
            ),
            E::TooManyScopes => Self::from_code(
                ErrorCode::InvalidRoleScope,
                "A role may carry at most 12 scopes",
            ),
            E::SlugTaken => Self::from_code(
                ErrorCode::RoleSlugTaken,
                "This organization already has a role with that slug",
            ),
            E::RoleLimit => Self::from_code(
                ErrorCode::RoleLimit,
                "An organization may have at most 20 custom roles",
            ),
            E::OrganizationNotFound => {
                Self::from_code(ErrorCode::OrganizationNotFound, "Organization not found")
            }
            E::NotFound => Self::from_code(ErrorCode::RoleNotFound, "Role not found"),
            E::NotAMember => Self::from_code(ErrorCode::MemberNotFound, "Member not found"),
            E::RolesRequired => {
                Self::from_code(ErrorCode::RolesRequired, "At least one role is required")
            }
            E::VersionMismatch { .. } => {
                Self::from_code(ErrorCode::RoleChanged, "The role changed since it was read")
            }
            E::InUse { count } => Self::from_code(
                ErrorCode::RoleInUse,
                "Members hold this role; remove it from them first",
            )
            .with_field("count", count),
            E::AdministrativeRole => Self::from_code(
                ErrorCode::OwnerRequired,
                "Only an owner of the organization can write a role with these permissions",
            ),
            E::StepUpRequired => Self::from_code(
                ErrorCode::StepUpRequired,
                "Confirm it is you with a passkey or authenticator code to do this",
            ),
            E::Storage(e) => e.into(),
        }
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(err: serde_json::Error) -> Self {
        Self::internal_from(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn body_of(err: ApiError) -> (StatusCode, serde_json::Value) {
        let res = err.into_response();
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, serde_json::from_slice(&bytes).expect("json body"))
    }

    #[tokio::test]
    async fn client_errors_use_the_plain_error_shape() {
        let cases = [
            (ApiError::bad_request("c", "bad"), StatusCode::BAD_REQUEST),
            (ApiError::unauthorized("c", "bad"), StatusCode::UNAUTHORIZED),
            (ApiError::forbidden("c", "bad"), StatusCode::FORBIDDEN),
            (ApiError::not_found("c", "bad"), StatusCode::NOT_FOUND),
            (ApiError::conflict("c", "bad"), StatusCode::CONFLICT),
            (
                ApiError::unavailable("c", "bad"),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
        ];
        for (err, want) in cases {
            let (status, body) = body_of(err).await;
            assert_eq!(status, want);
            assert_eq!(body, serde_json::json!({ "error": "bad" }));
        }
    }

    #[tokio::test]
    async fn a_coded_error_sends_its_code_and_its_message() {
        let err = ApiError::coded(StatusCode::BAD_REQUEST, "invalid_proof", "Try again");
        assert_eq!(err.code(), "invalid_proof");
        let (status, body) = body_of(err).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body,
            serde_json::json!({ "error": "invalid_proof", "message": "Try again" })
        );

        let (status, body) = body_of(ApiError::coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "storage",
            "secret database detail",
        ))
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            body,
            serde_json::json!({ "error": "storage", "message": "Internal error" })
        );
    }

    #[tokio::test]
    async fn from_code_takes_its_status_from_the_code() {
        let err = ApiError::from_code(ErrorCode::InvalidCode, "That code is not right");
        assert_eq!(err.status(), StatusCode::BAD_REQUEST);
        assert_eq!(err.error_code(), Some(ErrorCode::InvalidCode));
        let (status, body) = body_of(err).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            body,
            serde_json::json!({ "error": "invalid_code", "message": "That code is not right" })
        );
    }

    #[tokio::test]
    async fn retry_after_is_in_the_body_the_header_and_the_code_in_the_extensions() {
        let res = ApiError::from_code(ErrorCode::AccountLocked, "This account is locked")
            .with_retry_after(120)
            .into_response();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert_eq!(res.headers()["retry-after"], "120");
        assert_eq!(
            res.extensions().get::<ErrorCode>(),
            Some(&ErrorCode::AccountLocked)
        );
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(
            body,
            serde_json::json!({
                "error": "account_locked",
                "message": "This account is locked",
                "retry_after": 120
            })
        );
    }

    #[tokio::test]
    async fn internal_is_fixed_text() {
        let (status, body) = body_of(ApiError::internal()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            body,
            serde_json::json!({ "error": "internal_error", "message": "Internal error" })
        );
    }

    #[tokio::test]
    async fn internal_from_redacts_the_cause() {
        let (status, body) =
            body_of(ApiError::internal_from("relation \"users\" does not exist")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            body,
            serde_json::json!({ "error": "internal_error", "message": "Internal error" })
        );
    }

    #[tokio::test]
    async fn storage_error_is_redacted() {
        let err = ApiError::from(lullaby_common::Error::Storage(
            "error returned from database: password authentication failed".to_string(),
        ));
        let (status, body) = body_of(err).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["message"], "Internal error");
    }

    #[tokio::test]
    async fn five_hundred_with_custom_text_is_still_redacted() {
        let err = ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "x",
            "secret database detail",
        );
        let (_, body) = body_of(err).await;
        assert_eq!(body, serde_json::json!({ "error": "Internal error" }));
    }

    #[tokio::test]
    async fn common_error_mapping() {
        let (status, body) =
            body_of(lullaby_common::Error::Validation("bad slug".into()).into()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "validation_failed");
        assert_eq!(body["message"], "bad slug");

        let (status, body) = body_of(lullaby_common::Error::UserNotFound.into()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "user_not_found");
        assert_eq!(body["message"], "User not found");

        let (status, body) = body_of(lullaby_common::Error::SessionNotFound.into()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "session_not_found");

        let (status, body) = body_of(lullaby_common::Error::NoSigner.into()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["error"], "signing_unavailable");

        let (status, body) = body_of(lullaby_common::Error::Config("db url".into()).into()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["error"], "internal_error");
        assert_eq!(body["message"], "Internal error");
    }
}

/// Give a bodiless error the one error shape.
///
/// Middleware that refuses a request (missing bearer, rate limit, forbidden) answers with a
/// bare status, so clients had nothing to read and the response had no content type. Any 4xx
/// or 5xx that leaves without a body and without a content type gets
/// `{"error": "<code>", "message": "<standard reason>"}`: 401 `unauthorized`, 403 `forbidden`,
/// 404 `not_found`, 405 `method_not_allowed`, 429 `rate_limited` (with its `Retry-After` copied
/// into `retry_after`), 503 `service_unavailable`, any other 5xx `internal_error`, and the
/// reason in snake case for anything else. Responses with a body, and HEAD requests, are
/// untouched.
pub async fn json_for_bare_errors(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let is_head = request.method() == axum::http::Method::HEAD;
    let response = next.run(request).await;
    let status = response.status();
    let bare = (status.is_client_error() || status.is_server_error())
        && !response
            .headers()
            .contains_key(axum::http::header::CONTENT_TYPE)
        && axum::body::HttpBody::size_hint(response.body()).exact() == Some(0);
    if !bare || is_head {
        return response;
    }
    let (mut parts, _) = response.into_parts();
    let reason = status.canonical_reason().unwrap_or("Error");
    let known = match status {
        StatusCode::UNAUTHORIZED => Some(ErrorCode::Unauthorized),
        StatusCode::FORBIDDEN => Some(ErrorCode::Forbidden),
        StatusCode::NOT_FOUND => Some(ErrorCode::NotFound),
        StatusCode::METHOD_NOT_ALLOWED => Some(ErrorCode::MethodNotAllowed),
        StatusCode::TOO_MANY_REQUESTS => Some(ErrorCode::RateLimited),
        StatusCode::SERVICE_UNAVAILABLE => Some(ErrorCode::ServiceUnavailable),
        s if s.is_server_error() => Some(ErrorCode::InternalError),
        _ => None,
    };
    let code = known
        .map(|code| code.as_str().to_string())
        .unwrap_or_else(|| reason.to_ascii_lowercase().replace([' ', '-'], "_"));
    let mut body = serde_json::json!({ "error": code, "message": reason });
    if status == StatusCode::TOO_MANY_REQUESTS {
        if let Some(seconds) = parts
            .headers
            .get(axum::http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
        {
            body["retry_after"] = seconds.into();
        }
    }
    if let Some(code) = known {
        parts.extensions.insert(code);
    }
    let body = body.to_string();
    parts.headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    parts.headers.remove(axum::http::header::CONTENT_LENGTH);
    Response::from_parts(parts, axum::body::Body::from(body))
}

#[cfg(test)]
mod bare_error_tests {
    use axum::{body::Body, http::Request, http::StatusCode, routing::get, Router};
    use tower::ServiceExt;

    async fn call(router: Router, method: &str) -> (StatusCode, Option<String>, String) {
        let res = router
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri("/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = res.status();
        let ct = res
            .headers()
            .get("content-type")
            .map(|v| v.to_str().unwrap().to_string());
        let body = axum::body::to_bytes(res.into_body(), 4096).await.unwrap();
        (status, ct, String::from_utf8(body.to_vec()).unwrap())
    }

    fn app(status: StatusCode) -> Router {
        Router::new()
            .route("/", get(move || async move { status }))
            .layer(axum::middleware::from_fn(super::json_for_bare_errors))
    }

    #[tokio::test]
    async fn a_bare_error_gets_a_json_reason() {
        let (status, ct, body) = call(app(StatusCode::UNAUTHORIZED), "GET").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(ct.as_deref(), Some("application/json"));
        assert_eq!(body, r#"{"error":"unauthorized","message":"Unauthorized"}"#);
    }

    #[tokio::test]
    async fn each_bare_status_gets_its_code() {
        for (status, code) in [
            (StatusCode::FORBIDDEN, "forbidden"),
            (StatusCode::NOT_FOUND, "not_found"),
            (StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed"),
            (StatusCode::SERVICE_UNAVAILABLE, "service_unavailable"),
            (StatusCode::BAD_GATEWAY, "internal_error"),
            (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large"),
        ] {
            let (got, _, body) = call(app(status), "GET").await;
            assert_eq!(got, status);
            let body: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(body["error"], code, "{status}");
            assert_eq!(body["message"], status.canonical_reason().unwrap());
        }
    }

    #[tokio::test]
    async fn a_bare_429_carries_its_retry_after() {
        let router = Router::new()
            .route(
                "/",
                get(|| async {
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [(axum::http::header::RETRY_AFTER, "30")],
                    )
                }),
            )
            .layer(axum::middleware::from_fn(super::json_for_bare_errors));
        let (status, _, body) = call(router, "GET").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            body,
            serde_json::json!({ "error": "rate_limited", "message": "Too Many Requests", "retry_after": 30 })
        );
    }

    #[tokio::test]
    async fn bodies_successes_and_head_are_left_alone() {
        let with_body = Router::new()
            .route(
                "/",
                get(|| async {
                    (
                        StatusCode::BAD_REQUEST,
                        axum::Json(serde_json::json!({"error": "x"})),
                    )
                }),
            )
            .layer(axum::middleware::from_fn(super::json_for_bare_errors));
        assert_eq!(call(with_body, "GET").await.2, r#"{"error":"x"}"#);
        assert_eq!(call(app(StatusCode::NO_CONTENT), "GET").await.2, "");
        assert_eq!(call(app(StatusCode::UNAUTHORIZED), "HEAD").await.1, None);
    }
}
