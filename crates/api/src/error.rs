//! The API crate's single error type.
//!
//! Handlers that answer with a plain `{"error": "<message>"}` body return
//! `Result<_, ApiError>`. Client errors (4xx) carry a message written for the
//! client. Server errors (5xx) never do: `ApiError::internal()` always sends
//! the fixed text `Internal error`, and the underlying storage, JWT, cache or
//! WebAuthn error is logged where it is converted, never put in a body.
//!
//! `ApiError::coded` is the second shape, `{"error": "<code>", "message": "<text>"}`, for
//! routes whose clients branch on the code (every route the enterprise SSO design adds, and
//! refusals the web matches). All other constructors keep `{"error": "<message>"}`.
//!
//! Endpoints with their own wire shapes (OAuth `{"error","error_description"}`,
//! `handlers::coded_error`'s `{"error":{"code","message"}}`) keep building those bodies themselves.

use std::fmt::Display;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};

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
}

// Not every constructor and accessor is used by every build of the crate.
#[allow(dead_code)]
impl ApiError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            coded: false,
            extra: Vec::new(),
        }
    }

    /// One more field in the coded body, such as a count. Ignored for a plain or 500 body.
    pub fn with_field(mut self, key: &'static str, value: impl Into<serde_json::Value>) -> Self {
        self.extra.push((key, value.into()));
        self
    }

    /// An error whose body carries its code: `{"error": "<code>", "message": "<message>"}`.
    /// A 500 still sends only the fixed text as its message.
    pub fn coded(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            coded: true,
            ..Self::new(status, code, message)
        }
    }

    /// The same error with the coded body, for a route that answers every error that way even
    /// when the code came from a shared helper.
    pub fn into_coded(mut self) -> Self {
        self.coded = true;
        self
    }

    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    pub fn unauthorized(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, code, message)
    }

    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, code, message)
    }

    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }

    pub fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    pub fn bad_gateway(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_GATEWAY, code, message)
    }

    pub fn unavailable(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, code, message)
    }

    /// 500 with the fixed message. Carries no detail about the cause.
    pub fn internal() -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            INTERNAL_MESSAGE,
        )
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
            }
            body
        } else {
            serde_json::json!({ "error": message })
        };
        (self.status, Json(body)).into_response()
    }
}

impl From<treato_common::Error> for ApiError {
    fn from(err: treato_common::Error) -> Self {
        use treato_common::Error;
        match err {
            Error::Validation(msg) => Self::bad_request("validation_failed", msg),
            Error::UserNotFound => Self::not_found("user_not_found", "User not found"),
            Error::SessionNotFound => Self::not_found("session_not_found", "Session not found"),
            // A hand edit of an unclaimed placeholder's contact details (placeholder identities,
            // A1): the number is the registering clinic's.
            Error::UnclaimedPlaceholder => Self::coded(
                StatusCode::CONFLICT,
                "unclaimed_placeholder",
                "This patient was registered by a clinic and has not signed in yet; the clinic changes the number",
            ),
            // The key ring has no active signer (a revoked key nothing replaced): no token can
            // be minted until an operator rotates. Not the caller's fault and not a bug.
            Error::NoSigner => {
                tracing::error!("no active signing key: cannot mint a token");
                Self::unavailable(
                    "signing_unavailable",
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
impl From<treato_storage::org_custom_roles::RoleError> for ApiError {
    fn from(err: treato_storage::org_custom_roles::RoleError) -> Self {
        use treato_storage::org_custom_roles::RoleError as E;
        let bad = |code: &'static str, msg: &str| Self::coded(StatusCode::BAD_REQUEST, code, msg);
        match err {
            E::InvalidSlug => bad(
                "invalid_slug",
                "A role slug is 2 to 40 lower-case letters, digits and single hyphens",
            ),
            E::ReservedSlug => bad(
                "reserved_slug",
                "That slug is reserved: it names a template role or starts with `custom`",
            ),
            E::InvalidName => bad(
                "invalid_role_name",
                "A role name is 1 to 60 characters and a description at most 300",
            ),
            E::InvalidScope(name) => bad(
                "invalid_scope",
                &format!("{name} is not a scope this organization's roles may carry"),
            ),
            E::NoScopes => bad("invalid_scope", "A role needs at least one scope"),
            E::TooManyScopes => bad("invalid_scope", "A role may carry at most 12 scopes"),
            E::SlugTaken => Self::coded(
                StatusCode::CONFLICT,
                "slug_taken",
                "This organization already has a role with that slug",
            ),
            E::RoleLimit => Self::coded(
                StatusCode::CONFLICT,
                "role_limit",
                "An organization may have at most 20 custom roles",
            ),
            E::OrganizationNotFound => Self::coded(
                StatusCode::NOT_FOUND,
                "organization_not_found",
                "Organization not found",
            ),
            E::NotFound => Self::coded(StatusCode::NOT_FOUND, "role_not_found", "Role not found"),
            E::NotAMember => Self::coded(
                StatusCode::NOT_FOUND,
                "member_not_found",
                "Member not found",
            ),
            E::RolesRequired => bad("roles_required", "At least one role is required"),
            E::VersionMismatch { .. } => Self::coded(
                StatusCode::PRECONDITION_FAILED,
                "role_changed",
                "The role changed since it was read",
            ),
            E::InUse { count } => Self::coded(
                StatusCode::CONFLICT,
                "role_in_use",
                "Members hold this role; remove it from them first",
            )
            .with_field("count", count),
            E::AdministrativeRole => Self::coded(
                StatusCode::FORBIDDEN,
                "owner_required",
                "Only an owner of the organization can write a role with these permissions",
            ),
            E::StepUpRequired => Self::coded(
                StatusCode::FORBIDDEN,
                "step_up_required",
                "step_up_required",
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
    async fn internal_is_fixed_text() {
        let (status, body) = body_of(ApiError::internal()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body, serde_json::json!({ "error": "Internal error" }));
    }

    #[tokio::test]
    async fn internal_from_redacts_the_cause() {
        let (status, body) =
            body_of(ApiError::internal_from("relation \"users\" does not exist")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body, serde_json::json!({ "error": "Internal error" }));
    }

    #[tokio::test]
    async fn storage_error_is_redacted() {
        let err = ApiError::from(treato_common::Error::Storage(
            "error returned from database: password authentication failed".to_string(),
        ));
        let (status, body) = body_of(err).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body, serde_json::json!({ "error": "Internal error" }));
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
            body_of(treato_common::Error::Validation("bad slug".into()).into()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "bad slug");

        let (status, body) = body_of(treato_common::Error::UserNotFound.into()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "User not found");

        let (status, body) = body_of(treato_common::Error::Config("db url".into()).into()).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body["error"], "Internal error");
    }
}

/// Give a bodiless error a JSON body.
///
/// Middleware that refuses a request (missing bearer, rate limit, forbidden) answers with a
/// bare status, so clients that read `{"error": ...}` got nothing to read and the response had
/// no content type. Any 4xx or 5xx that leaves without a body and without a content type gets
/// `{"error": "<standard reason>"}`. Responses with a body, and HEAD requests, are untouched.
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
    let body = serde_json::json!({ "error": reason }).to_string();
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
        assert_eq!(body, r#"{"error":"Unauthorized"}"#);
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
