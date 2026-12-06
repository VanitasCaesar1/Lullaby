//! The OpenAPI document (O1).
//!
//! `ApiDoc` lists the operations and schemas of the public document. It is built from the
//! `#[utoipa::path]` annotations on the handlers and the `ToSchema` derives on their types, not
//! from the router (`utoipa-axum` and `aide` would own route registration), so a
//! test checks the two against each other (O2). `GET /openapi.json` serves it, and the same
//! document is committed at `packages/auth-client/openapi.json`, which the TypeScript client is
//! generated from: `openapi_document_matches_committed_file` fails on any difference and
//! rewrites the file when `UPDATE_OPENAPI=1`.
//!
//! Errors. Four body shapes are in use (`error.rs`, the OAuth handlers and `coded_error.rs`),
//! so there are four schemas, and one empty response for the middleware refusals that send no
//! body (`middleware.rs`: 401, 403 and 429 with no JSON). Each operation lists the ones its
//! route can send.

use axum::{
    http::header,
    response::{IntoResponse, Response},
    Json,
};
use utoipa::{
    openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme},
    Modify, OpenApi, ToSchema,
};

/// The one error shape (`ApiError`): `{"error": "<code>", "message": "<text>", "retry_after": n}`.
/// `error` is a code of `ErrorCode`, and its meaning never changes. `message` is English, for
/// logs and developers; nothing may branch on it. `retry_after` appears on 429 responses and
/// lockouts, alongside the `Retry-After` header. Some routes add fields of their own.
///
/// Written by hand because the `error` enum is read from `ErrorCode::ALL`.
pub struct ErrorBody;

impl utoipa::PartialSchema for ErrorBody {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        use utoipa::openapi::schema::{KnownFormat, ObjectBuilder, SchemaFormat, Type};
        let codes: Vec<&str> = crate::error_code::ErrorCode::ALL
            .iter()
            .map(|c| c.as_str())
            .collect();
        ObjectBuilder::new()
            .property(
                "error",
                ObjectBuilder::new()
                    .schema_type(Type::String)
                    .enum_values(Some(codes))
                    .description(Some("Stable machine-readable code; its meaning never changes.")),
            )
            .required("error")
            .property(
                "message",
                ObjectBuilder::new()
                    .schema_type(Type::String)
                    .description(Some("English text for logs and developers; never branch on it.")),
            )
            .required("message")
            .property(
                "retry_after",
                ObjectBuilder::new()
                    .schema_type(Type::Integer)
                    .format(Some(SchemaFormat::KnownFormat(KnownFormat::Int64)))
                    .minimum(Some(0))
                    .description(Some(
                        "Seconds to wait; on 429 responses and lockouts, with the `Retry-After` header.",
                    )),
            )
            .into()
    }
}

impl ToSchema for ErrorBody {}

/// `{"error": {"code": "<code>", "message": "<text>"}}`: the account-deletion routes
/// (`/v1/security/*`).
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct CodedError {
    pub error: CodedErrorBody,
}

#[derive(ToSchema)]
#[allow(dead_code)]
pub struct CodedErrorBody {
    pub code: String,
    pub message: String,
    /// Seconds to wait; also sent as `Retry-After`.
    pub retry_after_seconds: Option<u64>,
}

/// `{"error": "<code>", "error_description": "<text>"}`: RFC 6749 section 5.2, `/token` and the
/// other OAuth routes.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct OAuthError {
    pub error: String,
    pub error_description: Option<String>,
}

// Shapes of answers the handlers build with `json!` rather than a struct. They exist for the
// document only; each mirrors the handler it is named for.

/// `{"message": "...", "warnings": [...]}` after a password change.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct MessageResponse {
    pub message: String,
    /// Present only when the new password was found in a breach.
    pub warnings: Option<Vec<String>>,
}

/// `{"valid": true}`.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct ValidResponse {
    pub valid: bool,
}

/// `{"valid": true, "remaining": n}` after a backup code is spent.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct BackupVerifyResponse {
    pub valid: bool,
    pub remaining: u32,
}

/// `{"disabled": true}`.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct DisabledResponse {
    pub disabled: bool,
}

/// `{"cancelled": true}`.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct CancelledResponse {
    pub cancelled: bool,
}

/// `{"count": n}`.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct CountResponse {
    pub count: u32,
}

/// `{"revoked_count": n}`.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct RevokedCountResponse {
    pub revoked_count: u32,
}

/// `{"redirect_uri": "..."}`: where to send the browser once an authorization code is issued.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct RedirectUriResponse {
    pub redirect_uri: String,
}

/// `{"redirect": "..."}`: the identity provider URL a single sign-on start sends the browser to.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct RedirectResponse {
    pub redirect: String,
}

/// `{"status": "sent"}`.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct SentStatusResponse {
    pub status: String,
}

/// `{}`: the answer of `POST /oauth/revoke`.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct EmptyObject {}

/// One link between an account and an organization's sign-in.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct SsoLinkView {
    pub organization_id: uuid::Uuid,
    pub organization_name: String,
    /// RFC 3339.
    pub linked_at: String,
    pub linked_via: String,
}

/// `{"links": [...]}`.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct SsoLinksResponse {
    pub links: Vec<SsoLinkView>,
}

/// `{"api_keys": [...], "usable": false, "message": "..."}`: personal keys authenticate nothing.
#[derive(ToSchema)]
#[allow(dead_code)]
pub struct ApiKeysList {
    pub api_keys: Vec<crate::handlers::api_keys::ApiKeyListItem>,
    pub usable: bool,
    pub message: String,
}

/// Adds the bearer scheme the protected operations name in `security(("bearer" = []))`.
struct BearerScheme;

impl Modify for BearerScheme {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some(
                        "An access token from a sign-in route or `POST /token`.",
                    ))
                    .build(),
            ),
        );
    }
}

/// The path prefixes the four apps call (`site/content/docs/api/openapi.mdx` section 1 gives
/// globs and prose, not paths). `every_app_called_route_is_documented` fails for a `Public` or
/// `Protected` route under one of these that `ApiDoc` does not document, so a new route the apps
/// use cannot ship without an entry. `/internal/*` and `/admin/*` are left out of the public
/// document on purpose.
// Read by the tests only; the binary serves `ApiDoc` alone.
#[cfg_attr(not(test), allow(dead_code))]
pub const APP_CALLED_PREFIXES: &[&str] = &[
    "/identify",
    "/otp/",
    "/email/otp/",
    "/email/verify/",
    "/register/",
    "/phone/",
    "/password",
    "/login",
    "/logout",
    "/refresh",
    "/token",
    "/oauth/",
    "/authorize",
    "/sessions",
    "/profile",
    "/security-score",
    "/social/",
    "/account/",
    "/2fa/",
    "/v1/security/",
    "/magic-link/",
    "/sso/handoff",
    "/sso/:org_slug/start",
    "/recovery/",
    "/legal/notices",
    "/organizations/invitations/",
];

#[derive(OpenApi)]
#[openapi(
    paths(
        crate::handlers::admin_stats::version,
        crate::handlers::login::login,
        crate::handlers::login::login_mfa,
        crate::handlers::login::login_mfa_passkey_start,
        crate::handlers::login::login_mfa_passkey_finish,
        crate::handlers::logout::logout,
        crate::handlers::refresh::refresh,
        crate::handlers::phone::request_otp,
        crate::handlers::phone::verify_otp,
        crate::handlers::phone::login_phone_password,
        crate::handlers::otp::otp_send,
        crate::handlers::otp::otp_verify,
        crate::handlers::email_otp::email_otp_send,
        crate::handlers::email_otp::email_otp_verify,
        crate::handlers::magic_link::magic_link_send,
        crate::handlers::magic_link::magic_link_verify,
        crate::handlers::sso::sso_start,
        crate::handlers::sso_handoff::sso_handoff,
        crate::handlers::recovery_ladder::initiate_recovery,
        crate::handlers::recovery_ladder::send_recovery_code,
        crate::handlers::recovery_ladder::verify_recovery,
        crate::handlers::recovery_ladder::complete_recovery,
        crate::handlers::recovery_hold::cancel_by_link,
        crate::handlers::recovery_contacts::list_recovery_contacts,
        crate::handlers::recovery_contacts::add_recovery_contact,
        crate::handlers::recovery_contacts::remove_recovery_contact,
        crate::handlers::organizations::accept_invitation,
        crate::handlers::consents::list_public_notices,
        crate::handlers::social::social_token,
        crate::handlers::register_email::register_email_start,
        crate::handlers::register_email::register_email_verify,
        crate::handlers::register_email::register_email_password,
        crate::handlers::register_email::register_email_complete,
        crate::handlers::register_email::register_email_resume,
        crate::handlers::social::google_authorize,
        crate::handlers::social::google_callback,
        crate::handlers::social::apple_authorize,
        crate::handlers::social::apple_callback,
        crate::handlers::authorize::authorize,
        crate::handlers::authorize::authorize_login,
        crate::handlers::token::token,
        crate::openapi::oauth_token,
        crate::openapi::oauth_authorize,
        crate::openapi::oauth_authorize_login,
        crate::handlers::revoke::oauth_revoke,
        crate::handlers::end_session::end_session,
        crate::handlers::introspect::introspect,
        crate::handlers::revoke::revoke,
        crate::handlers::email::verify_email,
        crate::handlers::password_change::complete_password_change,
        crate::handlers::password::request_reset,
        crate::handlers::password::complete_reset,
        crate::handlers::password::validate_reset_token,
        crate::handlers::password::get_password_policy,
        crate::handlers::branding::get_branding,
        crate::handlers::passkey_login::passkey_login_start,
        crate::handlers::passkey_login::passkey_login_finish,
        crate::handlers::login::login_ldap,
        crate::handlers::identify::identify,
        crate::handlers::authorize::authorize_consent,
        crate::handlers::profile::get_profile,
        crate::handlers::account::update_profile,
        crate::handlers::account::change_password,
        crate::handlers::email::send_verification,
        crate::handlers::totp::totp_setup,
        crate::handlers::totp::totp_enable,
        crate::handlers::totp::totp_verify,
        crate::handlers::totp::totp_status,
        crate::handlers::totp::totp_disable,
        crate::handlers::passkey::passkey_register_start,
        crate::handlers::passkey::passkey_register_finish,
        crate::handlers::passkey::passkey_list,
        crate::handlers::passkey::passkey_delete,
        crate::handlers::backup::backup_verify,
        crate::handlers::backup::backup_regenerate,
        crate::handlers::recovery_hold::account_hold_status,
        crate::handlers::recovery_hold::account_hold_cancel,
        crate::handlers::backup::backup_count,
        crate::handlers::security::get_sessions,
        crate::handlers::security::revoke_session,
        crate::handlers::security::revoke_all_sessions,
        crate::handlers::account_deletion_otp::start_deletion_otp,
        crate::handlers::account_deletion_otp::verify_deletion_otp,
        crate::handlers::account_deletion_otp::deletion_methods,
        crate::handlers::account_deletion_otp::verify_deletion_password,
        crate::handlers::account_deletion_otp::delete_account,
        crate::handlers::account::export_data,
        crate::handlers::activity::get_account_activity,
        crate::handlers::reauth::send_reauth_otp,
        crate::handlers::step_up::send_step_up_code,
        crate::handlers::step_up::start_step_up_passkey,
        crate::handlers::step_up::complete_step_up,
        crate::handlers::sso_reauth::reauth_claim,
        crate::handlers::sso_link::allow_sso_linking,
        crate::handlers::sso_link::list_sso_links,
        crate::handlers::sso_link::remove_sso_link,
        crate::handlers::email_change::send_email_change_otp,
        crate::handlers::email_change::request_email_change,
        crate::handlers::email_change::confirm_email_change,
        crate::handlers::devices::get_trusted_devices,
        crate::handlers::devices::remove_trusted_device,
        crate::handlers::devices::revoke_all_trusted_devices,
        crate::handlers::phone::set_phone_password,
        crate::handlers::phone_attach::phone_attach_send,
        crate::handlers::phone_attach::phone_attach_verify,
        crate::handlers::social::list_social_accounts,
        crate::handlers::social::link_social_account,
        crate::handlers::social::unlink_social_account,
        crate::handlers::credentials::security_score,
        crate::handlers::api_keys::create_api_key,
        crate::handlers::api_keys::list_api_keys,
        crate::handlers::api_keys::revoke_api_key,
        crate::handlers::consents::list_consents,
        crate::handlers::consents::grant_consent,
        crate::handlers::consents::withdraw_consent,
        crate::handlers::consents::pending_notices,
        crate::handlers::rights_requests::list_rights_requests,
        crate::handlers::rights_requests::create_rights_request,
        crate::handlers::events_feed::developer_events
    ),
    info(
        title = "Lullaby",
        version = env!("CARGO_PKG_VERSION"),
        description = "The sign-in, token and account API of Lullaby (lullaby).",
        license(name = "Apache-2.0", url = "https://www.apache.org/licenses/LICENSE-2.0")
    ),
    components(
        schemas(ErrorBody, CodedError, CodedErrorBody, OAuthError)
    ),
    modifiers(&BearerScheme)
)]
pub struct ApiDoc;

// The three alias routes share a handler with a canonical route, and one handler takes one
// `#[utoipa::path]`, so each alias is documented by an empty function carrying its own.

/// POST /oauth/token: an alias of `POST /token`.
#[utoipa::path(
    post,
    path = "/oauth/token",
    tag = "OAuth",
    operation_id = "oauth_token",
    request_body(content = crate::handlers::token::TokenRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Success", body = crate::handlers::token::TokenResponse),
        (status = 400, description = "Bad request", body = OAuthError),
        (status = 429, description = "Refused", body = ErrorBody)
    )
)]
#[allow(dead_code)]
pub fn oauth_token() {}

/// GET /oauth/authorize: an alias of `GET /authorize`.
#[utoipa::path(
    get,
    path = "/oauth/authorize",
    tag = "OAuth",
    operation_id = "oauth_authorize",
    params(crate::handlers::authorize::AuthorizeRequest),
    responses(
        (status = 200, description = "The consent screen (HTML)", content_type = "text/html", body = String),
        (status = 303, description = "Redirect to the client with a code, to the hosted sign-in page, or back to the client with an error"),
        (status = 400, description = "Bad request", body = ErrorBody),
        (status = 500, description = "Server error", body = ErrorBody),
        (status = 429, description = "Refused", body = ErrorBody)
    )
)]
#[allow(dead_code)]
pub fn oauth_authorize() {}

/// POST /oauth/authorize: an alias of `POST /authorize`.
#[utoipa::path(
    post,
    path = "/oauth/authorize",
    tag = "OAuth",
    operation_id = "oauth_authorize_login",
    request_body(content = crate::handlers::authorize::AuthorizeLoginRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "The code is issued: where to send the browser", body = RedirectUriResponse),
        (status = 400, description = "Bad request", body = ErrorBody),
        (status = 401, description = "Invalid or expired token", body = ErrorBody),
        (status = 403, description = "Consent is required (`consent_required`)", body = ErrorBody),
        (status = 503, description = "Unavailable", body = ErrorBody),
        (status = 429, description = "Too many requests", body = ErrorBody)
    )
)]
#[allow(dead_code)]
pub fn oauth_authorize_login() {}

/// Routes only machine clients call (`service_middleware`: a first-party machine client). Not
/// served by any route; committed at `packages/auth-client/openapi.internal.json` so a service
/// can generate from it, and held to the same drift test as the public one.
#[derive(OpenApi)]
#[openapi(
    paths(
        crate::handlers::events_feed::internal_events,
        crate::handlers::internal_api_keys::verify
    ),
    info(
        title = "Lullaby internal",
        version = env!("CARGO_PKG_VERSION"),
        description = "Routes for machine clients, behind a client-credentials token with the route's scope.",
        license(name = "Apache-2.0", url = "https://www.apache.org/licenses/LICENSE-2.0")
    ),
    components(
        schemas(ErrorBody)
    ),
    modifiers(&BearerScheme)
)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct InternalApiDoc;

/// The management key scheme (`Authorization: Bearer lsa_...`) the management document names.
#[cfg_attr(not(test), allow(dead_code))]
struct ManagementKeyScheme;

impl Modify for ManagementKeyScheme {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "management_key",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("lsa_<live|dev>_<id>.<secret>")
                    .description(Some(
                        "A management key, or the console's browser session. See site/content/docs/operations/management-api.mdx for the scopes each route needs.",
                    ))
                    .build(),
            ),
        );
    }
}

/// The management API (`site/content/docs/operations/management-api.mdx`): the management keys (console
/// session only) and the application routes a key with `admin:clients` calls. Not served by any
/// route; committed at `packages/auth-client/openapi.management.json`.
#[derive(OpenApi)]
#[openapi(
    paths(
        crate::handlers::management_keys::list_management_keys,
        crate::handlers::management_keys::create_management_key,
        crate::handlers::management_keys::revoke_management_key,
        crate::handlers::clients::list_clients,
        crate::handlers::clients::get_client,
        crate::handlers::clients::create_client,
        crate::handlers::clients::update_client,
        crate::handlers::clients::delete_client,
        crate::handlers::clients::rotate_client_secret,
        crate::handlers::dynamic_registration::dynamic_register_client
    ),
    info(
        title = "Lullaby management",
        version = env!("CARGO_PKG_VERSION"),
        description = "The admin API for scripts and infrastructure as code, with a management key (Bearer lsa_...).",
        license(name = "Apache-2.0", url = "https://www.apache.org/licenses/LICENSE-2.0")
    ),
    components(schemas(ErrorBody, OAuthError)),
    modifiers(&ManagementKeyScheme)
)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct ManagementApiDoc;

/// GET /openapi.json: the public document. Cacheable for five minutes (`security_headers`
/// keeps a `public` Cache-Control). There is no Swagger UI: its assets come from a CDN that the
/// content security policy would block.
pub async fn openapi_json() -> Response {
    // Built once per process: the document is fixed at compile time, and building it walks
    // every annotated route, which a public unauthenticated route should not do per request.
    static DOC: std::sync::OnceLock<serde_json::Value> = std::sync::OnceLock::new();
    let doc = DOC.get_or_init(|| {
        serde_json::to_value(ApiDoc::openapi()).expect("the OpenAPI document serializes")
    });
    (
        [(header::CACHE_CONTROL, "public, max-age=300")],
        Json(doc.clone()),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use axum::http::Method;

    use std::collections::BTreeSet;

    use utoipa::OpenApi;

    use super::{ApiDoc, InternalApiDoc, ManagementApiDoc, APP_CALLED_PREFIXES};
    use crate::route_policy::RouteClass;
    use crate::test_support::{request, test_app};

    /// A committed copy the TypeScript client is generated from.
    fn committed_path(file: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packages/auth-client")
            .join(file)
    }

    fn built() -> String {
        ApiDoc::openapi().to_pretty_json().expect("serialize")
    }

    #[tokio::test]
    async fn openapi_json_route_serves_the_document() {
        let app = test_app().await;
        let res = request(&app, Method::GET, "/openapi.json").await;
        assert_eq!(res.status, 200);
        assert!(res.content_type().starts_with("application/json"));
        let cc = res
            .headers
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert_eq!(cc, "public, max-age=300");
        let served = res.json();
        assert_eq!(
            served,
            serde_json::from_str::<serde_json::Value>(&built()).unwrap()
        );
        assert!(served["openapi"].as_str().unwrap_or("").starts_with("3.1"));
    }

    #[test]
    fn openapi_document_matches_committed_file() {
        let update = std::env::var("UPDATE_OPENAPI").as_deref() == Ok("1");
        for (file, want) in [
            ("openapi.json", built()),
            (
                "openapi.internal.json",
                InternalApiDoc::openapi()
                    .to_pretty_json()
                    .expect("serialize"),
            ),
            (
                "openapi.management.json",
                ManagementApiDoc::openapi()
                    .to_pretty_json()
                    .expect("serialize"),
            ),
        ] {
            let path = committed_path(file);
            if update {
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, format!("{want}\n")).unwrap();
                continue;
            }
            let have = std::fs::read_to_string(&path).unwrap_or_else(|_| {
                panic!("packages/auth-client/{file} is missing: run UPDATE_OPENAPI=1 cargo test -p lullaby-api openapi")
            });
            assert_eq!(
                have.trim_end(),
                want.trim_end(),
                "{file} is stale: run UPDATE_OPENAPI=1 cargo test -p lullaby-api openapi"
            );
        }
    }

    #[test]
    fn openapi_has_the_error_schemas() {
        let doc = serde_json::to_value(ApiDoc::openapi()).unwrap();
        let schemas = &doc["components"]["schemas"];
        for name in ["ErrorBody", "CodedError", "OAuthError"] {
            assert!(schemas.get(name).is_some(), "{name} missing");
        }
        let listed: BTreeSet<&str> = schemas["ErrorBody"]["properties"]["error"]["enum"]
            .as_array()
            .expect("ErrorBody.error has an enum")
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for code in crate::error_code::ErrorCode::ALL {
            assert!(
                listed.contains(code.as_str()),
                "ErrorBody.error lacks {}",
                code.as_str()
            );
        }
        assert!(schemas["ErrorBody"]["properties"]["retry_after"].is_object());
        // The plain `{"error": "<message>"}` schema and the bodiless refusal are gone: a bare
        // refusal gets the one shape from `json_for_bare_errors`.
        for doc in [
            serde_json::to_value(ApiDoc::openapi()).unwrap(),
            serde_json::to_value(InternalApiDoc::openapi()).unwrap(),
            serde_json::to_value(ManagementApiDoc::openapi()).unwrap(),
        ] {
            assert!(doc["components"]["schemas"].get("ApiErrorPlain").is_none());
            assert!(doc["components"]["responses"].get("EmptyRefusal").is_none());
        }
    }

    /// The `(method, path)` pairs `doc` documents, with `{x}` written as the router's `:x`.
    fn documented(doc: &utoipa::openapi::OpenApi) -> BTreeSet<(String, String)> {
        let mut out = BTreeSet::new();
        for (path, item) in &doc.paths.paths {
            let router_path = path
                .split('/')
                .map(
                    |seg| match seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                        Some(name) => format!(":{name}"),
                        None => seg.to_string(),
                    },
                )
                .collect::<Vec<_>>()
                .join("/");
            let item = serde_json::to_value(item).unwrap();
            for method in ["get", "post", "put", "patch", "delete"] {
                if item.get(method).is_some() {
                    out.insert((method.to_uppercase(), router_path.clone()));
                }
            }
        }
        out
    }

    async fn recorded() -> Vec<crate::route_policy::Recorded> {
        crate::routes::create_router_recorded(crate::test_support::test_state().await).1
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn documented_paths_are_registered() {
        let recorded = recorded().await;
        let registered: BTreeSet<(String, String)> = recorded
            .iter()
            .map(|r| (r.method.to_string(), r.path.to_string()))
            .collect();
        for doc in [
            ApiDoc::openapi(),
            InternalApiDoc::openapi(),
            ManagementApiDoc::openapi(),
        ] {
            for (method, path) in documented(&doc) {
                assert!(
                    registered.contains(&(method.clone(), path.clone())),
                    "{method} {path} is documented but no such route is registered"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_app_called_route_is_documented() {
        let recorded = recorded().await;
        let docs = documented(&ApiDoc::openapi());
        let missing: Vec<String> = recorded
            .iter()
            .filter(|r| matches!(r.class, RouteClass::Public | RouteClass::Protected))
            .filter(|r| APP_CALLED_PREFIXES.iter().any(|p| r.path.starts_with(p)))
            .filter(|r| !docs.contains(&(r.method.to_string(), r.path.to_string())))
            .map(|r| format!("{} {}", r.method, r.path))
            .collect();
        assert!(
            missing.is_empty(),
            "routes the apps call but ApiDoc does not document: {missing:?}"
        );
    }

    /// T21: the public document never describes a console, internal or setup route; those that
    /// are documented are served by the classes a client may call.
    #[tokio::test(flavor = "multi_thread")]
    async fn public_document_has_no_admin_or_internal_path() {
        let recorded = recorded().await;
        let docs = documented(&ApiDoc::openapi());
        assert!(!docs.is_empty(), "the public document documents no route");
        for (method, path) in &docs {
            for banned in [
                "/admin",
                "/internal",
                "/setup",
                "/clients",
                "/metrics",
                "/organizations",
                "/_test",
            ] {
                // The one organization route the hosted pages call.
                let hosted_invitation =
                    method == "POST" && path == "/organizations/invitations/:token/accept";
                assert!(
                    hosted_invitation || !path.starts_with(banned),
                    "{method} {path} must not be in the public document"
                );
            }
            let class = recorded
                .iter()
                .find(|r| r.method == method && r.path == path)
                .map(|r| r.class);
            assert!(
                matches!(
                    class,
                    Some(RouteClass::Public | RouteClass::Protected | RouteClass::Developer)
                ),
                "{method} {path} is served by {class:?}"
            );
        }
        // The internal document holds only service routes.
        let internal = documented(&InternalApiDoc::openapi());
        assert!(!internal.is_empty());
        for (method, path) in &internal {
            let class = recorded
                .iter()
                .find(|r| r.method == method && r.path == path)
                .map(|r| r.class);
            assert_eq!(class, Some(RouteClass::Service), "{method} {path}");
            assert!(path.starts_with("/internal/"), "{path}");
            assert!(!docs.contains(&(method.clone(), path.clone())));
        }
    }

    /// Neither the public nor the internal document names a console route: `RouteClass::Admin` is the declaration that `/admin/*`
    /// stays undocumented.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_document_names_an_admin_route() {
        let recorded = recorded().await;
        // `ManagementApiDoc` is left out on purpose: it documents the management-key and client
        // routes, which are `Admin` routes a management key may call.
        for doc in [ApiDoc::openapi(), InternalApiDoc::openapi()] {
            for (method, path) in documented(&doc) {
                let class = recorded
                    .iter()
                    .find(|r| r.method == method && r.path == path)
                    .map(|r| r.class);
                assert_ne!(
                    class,
                    Some(RouteClass::Admin),
                    "{method} {path} is an Admin route"
                );
            }
        }
    }

    /// Two types with one `ToSchema` name would be one component, the later silently replacing
    /// the earlier. Every derive in the workspace has a distinct name (or `#[schema(as = ..)]`).
    #[test]
    fn schema_names_are_unique() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut files = Vec::new();
        for krate in ["api", "common", "auth"] {
            walk(&crates.join(krate).join("src"), &mut files);
        }
        let mut seen: std::collections::BTreeMap<String, String> = Default::default();
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                let Some(decl) = line
                    .trim_start()
                    .strip_prefix("pub struct ")
                    .or_else(|| line.trim_start().strip_prefix("pub enum "))
                else {
                    continue;
                };
                // The attributes directly above the declaration.
                let mut j = i;
                let mut schema = false;
                let mut renamed: Option<String> = None;
                while j > 0 {
                    j -= 1;
                    let above = lines[j].trim();
                    if above.starts_with("///") {
                        continue;
                    }
                    if !above.starts_with("#[") {
                        break;
                    }
                    if above.contains("derive") && above.contains("ToSchema") {
                        schema = true;
                    }
                    if let Some(rest) = above.strip_prefix("#[schema(as = ") {
                        renamed = rest
                            .split([')', ','])
                            .next()
                            .map(|n| n.rsplit("::").next().unwrap_or(n).trim().to_string());
                    }
                }
                if !schema {
                    continue;
                }
                let name = renamed.unwrap_or_else(|| {
                    decl.split(|c: char| !c.is_alphanumeric() && c != '_')
                        .next()
                        .unwrap_or("")
                        .to_string()
                });
                let here = format!("{}:{}", file.display(), i + 1);
                if let Some(first) = seen.insert(name.clone(), here.clone()) {
                    panic!("two ToSchema types are named {name}: {first} and {here}");
                }
            }
        }
    }

    fn collect_refs(value: &serde_json::Value, out: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    if k == "$ref" {
                        if let Some(r) = v.as_str() {
                            out.push(r.to_string());
                        }
                    } else {
                        collect_refs(v, out);
                    }
                }
            }
            serde_json::Value::Array(items) => items.iter().for_each(|v| collect_refs(v, out)),
            _ => {}
        }
    }

    /// Every `$ref` of both documents names a component the document has.
    #[test]
    fn every_ref_resolves() {
        for doc in [
            ApiDoc::openapi(),
            InternalApiDoc::openapi(),
            ManagementApiDoc::openapi(),
        ] {
            let value = serde_json::to_value(&doc).unwrap();
            let mut refs = Vec::new();
            collect_refs(&value, &mut refs);
            assert!(!refs.is_empty());
            for r in refs {
                let pointer = r.strip_prefix('#').unwrap_or(&r);
                assert!(value.pointer(pointer).is_some(), "{r} does not resolve");
            }
        }
    }
}
