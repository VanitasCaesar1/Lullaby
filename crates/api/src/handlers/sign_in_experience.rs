//! Sign-in experience: admin read and write, the per-organization MFA requirement, and the
//! public read the hosted login page uses. Data model: `treato_common::SignInExperience`,
//! storage: `SignInExperienceStore` (30 s in-process cache).
//!
//! Routes:
//! - `GET /admin/sign-in-experience` (admin)
//! - `PUT /admin/sign-in-experience` (admin, validated, audited)
//! - `PUT /admin/organizations/:org_id/mfa-required` (admin, audited)
//! - `GET /sign-in-experience` (public, rate limited): only what the login page needs (the
//!   adaptive MFA switches included, so a client can explain a prompt)
//!
//! Audit events: `AuditAction::SignInExperienceUpdated` and
//! `AuditAction::OrganizationMfaRequiredChanged`.
//!
//! Enforcement helpers used by the other handlers live here too:
//! - [`require_method`]: the method gate. A disabled method is `403 {"error":"method_disabled"}`
//!   in the calling endpoint's own error shape (see [`plain_error`] for the common one). If the
//!   row cannot be read the gate fails closed with 503, because an unreadable row must not turn
//!   a disabled method back on.
//! - [`require_captcha`]: bot protection on the public start endpoints. When the row's captcha
//!   provider is `turnstile`, the request body must carry `captcha_token`; a missing token is
//!   `403 {"error":"captcha_required"}`, a rejected or unverifiable one `403
//!   {"error":"captcha_failed"}` (fail closed, including when Cloudflare cannot be reached).
//! - [`password_policy`]: the policy every password validator enforces. It comes from the row and
//!   falls back to the config policy (logged at error) only when the row cannot be read.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use treato_common::audit::AuditTarget;
use treato_common::{
    AdaptiveMfa, AuditAction, CaptchaSettings, PasswordPolicy, SignInExperience, SignInMethod,
};
use uuid::Uuid;

use super::register::ErrorResponse;
use crate::error::ApiError;
use crate::AppState;

/// Wire code and message of a disabled method. Every endpoint answers with the same text.
pub(crate) const METHOD_DISABLED: &str = "method_disabled";

/// The kind of identifier a sign-in or sign-up method uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Identifier {
    Phone,
    Email,
    // Reserved for username sign-in; no endpoint takes a username yet.
    #[allow(dead_code)]
    Username,
}

impl Identifier {
    fn as_str(self) -> &'static str {
        match self {
            Self::Phone => "phone",
            Self::Email => "email",
            Self::Username => "username",
        }
    }
}

/// A way of getting in that an admin can switch off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method<'a> {
    /// A one-time code sent to the identifier (`sign_in[].verification_code`).
    Code(Identifier),
    /// A password for the identifier (`sign_in[].password`).
    Password(Identifier),
    /// Creating an account with the identifier: it must be a sign-up identifier and sign-up
    /// must verify it (`sign_up.identifiers` and `sign_up.verify`).
    SignUp(Identifier),
    /// Passkey sign-in (`passkey_sign_in`).
    Passkey,
    /// A sign-in link emailed to the address (`sign_in[email].magic_link`).
    MagicLink,
    /// A social provider by its wire name (`google`, `apple`).
    Social(&'a str),
}

/// Whether the row offers `method`. Pure, so the rules can be tested without a database.
pub(crate) fn is_allowed(exp: &SignInExperience, method: Method<'_>) -> bool {
    match method {
        Method::Code(id) => exp
            .method_for(id.as_str())
            .is_some_and(|m| m.verification_code),
        Method::Password(id) => exp.method_for(id.as_str()).is_some_and(|m| m.password),
        Method::SignUp(id) => {
            exp.sign_up.verify && exp.sign_up.identifiers.iter().any(|i| i == id.as_str())
        }
        Method::Passkey => exp.passkey_sign_in,
        Method::MagicLink => exp.method_for("email").is_some_and(|m| m.magic_link),
        Method::Social(provider) => exp.social.iter().any(|p| p == provider),
    }
}

/// Gate an endpoint on the stored sign-in experience. Call it before any work or lookup so a
/// disabled method reveals nothing about accounts.
///
/// - `Err` 403 `method_disabled`: the row does not offer the method.
/// - `Err` 503: the row could not be read (fails closed).
pub(crate) async fn require_method(state: &AppState, method: Method<'_>) -> Result<(), ApiError> {
    let exp = state
        .storage
        .sign_in_experience()
        .get()
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "sign_in_experience unavailable; refusing sign-in method");
            ApiError::unavailable("sign_in_experience_unavailable", "Service unavailable")
        })?;
    if is_allowed(&exp, method) {
        Ok(())
    } else {
        tracing::info!(method = ?method, "Sign-in method is disabled");
        Err(ApiError::forbidden(METHOD_DISABLED, METHOD_DISABLED))
    }
}

/// Wire code of a start request that needs a captcha token and carried none.
pub(crate) const CAPTCHA_REQUIRED: &str = "captcha_required";
/// Wire code of a captcha token that was rejected, or could not be checked.
pub(crate) const CAPTCHA_FAILED: &str = "captcha_failed";
/// Longest `captcha_token` forwarded to Cloudflare (their documented maximum is 2048).
const MAX_CAPTCHA_TOKEN_LEN: usize = 2048;
/// Longest `client_id` looked up for the native exemption.
const MAX_CLIENT_ID_LEN: usize = 128;

/// Whether `client` is a registered first-party public native client: no secret, first party,
/// and at least one custom-scheme redirect URI (`com.treatoapp.health://...`, not `https://`).
/// A first-party single-page app with only `https` redirects is not native.
pub(crate) fn is_native_public_client(client: &treato_common::OAuthClient) -> bool {
    client.client_type == treato_common::ClientType::Public
        && client.secret_hash.is_none()
        && client.first_party
        && client.redirect_uris.iter().any(|uri| {
            uri.split_once("://").is_some_and(|(scheme, _)| {
                !scheme.is_empty()
                    && !scheme.eq_ignore_ascii_case("http")
                    && !scheme.eq_ignore_ascii_case("https")
            })
        })
}

/// The one place that decides whether a start request skips the captcha because it comes from
/// the first-party native apps (which cannot render a web widget).
///
/// The rule: the sign-in experience has `captcha.exempt_native_clients` (default true) AND the
/// body's `client_id` names a registered public native client ([`is_native_public_client`]).
///
/// This is a product choice, not a security boundary. A `client_id` is public, so a bot that
/// sends `client_id: "treato-health"` skips the captcha. That is accepted because the native
/// apps have no web widget, the per-identifier and per-IP rate limits still apply, and the
/// `X-Treato-App` / device headers are just as forgeable, so they are deliberately not used.
/// Turn `exempt_native_clients` off to remove the exemption entirely.
pub(crate) async fn native_client_exempt(
    state: &AppState,
    exp: &SignInExperience,
    client_id: Option<&str>,
) -> bool {
    if !exp.captcha.exempt_native_clients {
        return false;
    }
    let Some(client_id) = client_id.filter(|c| !c.is_empty() && c.len() <= MAX_CLIENT_ID_LEN)
    else {
        return false;
    };
    match state.storage.clients().get(client_id).await {
        Ok(Some(client)) => is_native_public_client(&client),
        Ok(None) => false,
        Err(e) => {
            // No exemption when the client cannot be looked up: the token is required instead.
            tracing::error!(error = %e, "client lookup failed for captcha exemption");
            false
        }
    }
}

/// Gate a public start endpoint on the captcha. Call it first, before the method gate and before
/// any lookup, so a bot learns nothing and costs nothing.
///
/// - Provider `none`: always `Ok`.
/// - Provider `turnstile`: `Ok` for an exempt native client ([`native_client_exempt`]) or when
///   Cloudflare accepts `captcha_token`.
/// - `Err` 403 `captcha_required`: turnstile is on and no token was sent.
/// - `Err` 403 `captcha_failed`: the token was rejected, Cloudflare could not be reached, or
///   `TURNSTILE_SECRET` is not set (fail closed; the error class is logged, never the token).
/// - `Err` 503: the row could not be read (fails closed, like [`require_method`]).
pub(crate) async fn require_captcha(
    state: &AppState,
    headers: &HeaderMap,
    client_id: Option<&str>,
    captcha_token: Option<&str>,
) -> Result<(), ApiError> {
    let exp = state
        .storage
        .sign_in_experience()
        .get()
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "sign_in_experience unavailable; refusing start request");
            ApiError::unavailable("sign_in_experience_unavailable", "Service unavailable")
        })?;
    if !exp.captcha.is_enforced() {
        return Ok(());
    }
    if native_client_exempt(state, &exp, client_id).await {
        return Ok(());
    }

    let token = captcha_token.map(str::trim).unwrap_or_default();
    if token.is_empty() {
        return Err(ApiError::forbidden(CAPTCHA_REQUIRED, CAPTCHA_REQUIRED));
    }
    if token.len() > MAX_CAPTCHA_TOKEN_LEN {
        return Err(ApiError::forbidden(CAPTCHA_FAILED, CAPTCHA_FAILED));
    }
    let Some(verifier) = state.captcha_verifier.as_ref() else {
        tracing::error!("captcha provider is turnstile but TURNSTILE_SECRET is not set");
        return Err(ApiError::forbidden(CAPTCHA_FAILED, CAPTCHA_FAILED));
    };
    let remote_ip = super::login::extract_ip(headers);
    let remote_ip = remote_ip
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| ip.to_string());
    match verifier.verify(token, remote_ip.as_deref()).await {
        Ok(true) => Ok(()),
        Ok(false) => {
            tracing::info!("Captcha token rejected");
            Err(ApiError::forbidden(CAPTCHA_FAILED, CAPTCHA_FAILED))
        }
        Err(e) => {
            tracing::warn!(
                error_class = e.class(),
                "Captcha verification failed; refusing"
            );
            Err(ApiError::forbidden(CAPTCHA_FAILED, CAPTCHA_FAILED))
        }
    }
}

/// [`require_captcha`] under the name that says what it is for the routes that cost something
/// (`/password/reset/request`, `/reset-password/initiate`, `/recovery/send`): a token from every
/// caller that is not a native exempt client, always, with Turnstile on.
pub(crate) async fn require_captcha_always(
    state: &AppState,
    headers: &HeaderMap,
    client_id: Option<&str>,
    captcha_token: Option<&str>,
) -> Result<(), ApiError> {
    require_captcha(state, headers, client_id, captcha_token).await
}

/// Whether this caller can be asked for a captcha token: Turnstile is on and its secret is set,
/// and the caller is not a native exempt client. Anyone else (the provider is `none`, a native
/// first-party app, or no usable `client_id`) can only be delayed. An unreadable row answers
/// `false`: a caller is never promised a widget the page cannot show.
pub(crate) async fn widget_capable(state: &AppState, client_id: Option<&str>) -> bool {
    let Ok(exp) = state.storage.sign_in_experience().get().await else {
        return false;
    };
    exp.captcha.is_enforced()
        && state.captcha_verifier.is_some()
        && !native_client_exempt(state, &exp, client_id).await
}

/// The captcha gate of the two free start endpoints (`/identify`, `/recovery/initiate`), driven
/// by what S6 decided (`protection::precheck_identify`): `Allow` and `Delay` pass without a token
/// (the delay already happened); `Challenge` is only ever decided for a widget-capable caller and
/// then behaves as [`require_captcha_always`]. A `Challenge` for a caller that cannot show a widget
/// is a delay (D9) and passes.
pub(crate) async fn require_captcha_if_risky(
    state: &AppState,
    headers: &HeaderMap,
    client_id: Option<&str>,
    captcha_token: Option<&str>,
    decision: treato_common::protection::Decision,
) -> Result<(), ApiError> {
    use treato_common::protection::Decision;
    match decision {
        Decision::Allow | Decision::Delay | Decision::RefuseIfFailing => Ok(()),
        Decision::Challenge if !widget_capable(state, client_id).await => Ok(()),
        Decision::Challenge => {
            require_captcha_always(state, headers, client_id, captcha_token).await
        }
    }
}

/// An [`ApiError`] in the `(StatusCode, Json<ErrorResponse>)` shape most older handlers return.
/// Both bodies are `{"error": "<message>"}`.
pub(crate) fn plain_error(e: ApiError) -> (StatusCode, Json<ErrorResponse>) {
    (
        e.status(),
        Json(ErrorResponse {
            error: e.message().to_string(),
        }),
    )
}

/// The password policy to enforce: the `sign_in_experience` row, or the config policy when the
/// row cannot be read (logged at error; the config policy is what ran before the row existed).
pub(crate) async fn password_policy(state: &AppState) -> PasswordPolicy {
    match state.storage.sign_in_experience().get().await {
        Ok(exp) => exp.password_policy,
        Err(e) => {
            tracing::error!(error = %e, "sign_in_experience unavailable; using config password policy");
            state.password_policy.as_ref().clone()
        }
    }
}

/// What the hosted login page needs and nothing more: no password policy, no MFA policy,
/// no sign-up rules.
#[derive(Debug, Serialize, Deserialize)]
pub struct PublicSignInExperience {
    pub sign_in: Vec<SignInMethod>,
    pub social: Vec<String>,
    pub passkey_sign_in: bool,
    pub captcha: PublicCaptcha,
    /// Factors a user may enroll; the hosted enrollment step offers only these.
    pub mfa_factors: Vec<String>,
    /// Which adaptive MFA signals are on (`mfa.adaptive`), so a client can explain why a
    /// sign-in was prompted. Additive: clients that do not read it see no change.
    #[serde(default)]
    pub adaptive: AdaptiveMfa,
}

/// The captcha settings the login page needs: which widget to render and its public key. The
/// secret and the native-client exemption stay server side.
#[derive(Debug, Serialize, Deserialize)]
pub struct PublicCaptcha {
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_key: Option<String>,
}

impl From<CaptchaSettings> for PublicCaptcha {
    fn from(c: CaptchaSettings) -> Self {
        let site_key = if c.is_enforced() { c.site_key } else { None };
        Self {
            provider: c.provider,
            site_key,
        }
    }
}

impl From<SignInExperience> for PublicSignInExperience {
    fn from(e: SignInExperience) -> Self {
        Self {
            sign_in: e.sign_in,
            social: e.social,
            passkey_sign_in: e.passkey_sign_in,
            captcha: e.captcha.into(),
            mfa_factors: e.mfa.factors.clone(),
            adaptive: e.mfa.adaptive,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct SetMfaRequiredRequest {
    pub required: bool,
    /// Turn the requirement on although nothing shows the organization's IdP asks for more than
    /// one factor (B6, QB11): its SSO sign-ins will be refused until it does.
    #[serde(default)]
    pub confirm_lockout: bool,
}

#[derive(Debug, Serialize)]
pub struct SetMfaRequiredResponse {
    pub organization_id: Uuid,
    pub is_mfa_required: bool,
}

/// GET /sign-in-experience (public)
pub async fn get_public_sign_in_experience(
    State(state): State<AppState>,
) -> Result<Json<PublicSignInExperience>, ApiError> {
    let exp = state.storage.sign_in_experience().get().await?;
    Ok(Json(exp.into()))
}

/// GET /admin/sign-in-experience
pub async fn admin_get_sign_in_experience(
    State(state): State<AppState>,
) -> Result<Json<SignInExperience>, ApiError> {
    Ok(Json(state.storage.sign_in_experience().get().await?))
}

/// PUT /admin/sign-in-experience
///
/// The body is the whole object. It is parsed from a `Value` so that a malformed or
/// unknown-enum body is a 400 with a fixed message, not the framework's 422 text.
pub async fn admin_put_sign_in_experience(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<SignInExperience>, ApiError> {
    let exp: SignInExperience = serde_json::from_value(body).map_err(|_| {
        ApiError::bad_request(
            "invalid_sign_in_experience",
            "Body is not a valid sign-in experience",
        )
    })?;
    exp.validate()?;
    // Turning bot protection on without the secret would lock every web sign-in out.
    if exp.captcha.is_enforced() && state.captcha_verifier.is_none() {
        tracing::warn!("Refusing captcha provider turnstile: TURNSTILE_SECRET is not set");
        return Err(ApiError::bad_request(
            "captcha_not_configured",
            "captcha_not_configured",
        ));
    }

    state
        .storage
        .sign_in_experience()
        .update(&exp, Some(admin_id))
        .await?;

    record_admin_audit(
        &state,
        &headers,
        admin_id,
        AuditAction::SignInExperienceUpdated,
        AuditTarget::new("sign_in_experience", "global"),
        None,
        "sign_in_experience.update",
    )
    .await;
    tracing::info!(admin_id = %admin_id, "Sign-in experience updated");
    Ok(Json(exp))
}

/// PUT /admin/organizations/:org_id/mfa-required
pub async fn admin_set_org_mfa_required(
    State(state): State<AppState>,
    Extension(admin_id): Extension<Uuid>,
    headers: axum::http::HeaderMap,
    Path(org_id): Path<Uuid>,
    Json(req): Json<SetMfaRequiredRequest>,
) -> Result<Json<SetMfaRequiredResponse>, ApiError> {
    // Turning the requirement on over a live SSO connection that is not known to ask for more
    // than one factor would refuse every SSO sign-in (B6, QB11): it needs `confirm_lockout`.
    if req.required && !req.confirm_lockout {
        let org = state
            .storage
            .organizations()
            .get_organization(org_id)
            .await?
            .ok_or_else(|| {
                ApiError::not_found("organization_not_found", "Organization not found")
            })?;
        if !org.is_mfa_required && !super::sso_mfa::idp_mfa_proven(&state, &org).await? {
            return Err(ApiError::coded(
                axum::http::StatusCode::CONFLICT,
                "idp_mfa_unproven",
                "Nothing shows the organization's identity provider asks for a second factor. \
                 Run a test sign-in that uses one, have an owner attest it on the connection, or \
                 send confirm_lockout to turn the requirement on anyway",
            ));
        }
    }
    let found = state
        .storage
        .organizations()
        .set_mfa_required(org_id, req.required)
        .await?;
    if !found {
        return Err(ApiError::not_found(
            "organization_not_found",
            "Organization not found",
        ));
    }

    record_admin_audit(
        &state,
        &headers,
        admin_id,
        AuditAction::OrganizationMfaRequiredChanged,
        AuditTarget::new("organization", org_id),
        Some(org_id),
        &format!(
            "organization.mfa_required.set org_id={org_id} required={}",
            req.required
        ),
    )
    .await;
    tracing::info!(admin_id = %admin_id, org_id = %org_id, required = req.required, "Organization MFA requirement set");
    Ok(Json(SetMfaRequiredResponse {
        organization_id: org_id,
        is_mfa_required: req.required,
    }))
}

/// The change is already committed when this runs, so a failed audit write is logged loudly
/// rather than turned into an error response that would suggest the change did not happen.
async fn record_admin_audit(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    admin_id: Uuid,
    action: AuditAction,
    target: AuditTarget,
    organization_id: Option<Uuid>,
    details: &str,
) {
    let mut event = super::console_audit::admin_event(admin_id, headers, action)
        .target(target)
        .details(details);
    if let Some(org) = organization_id {
        event = event.org(org);
    }
    super::console_audit::record(state, event).await;
}

#[cfg(test)]
pub(crate) mod tests {
    //! Tests without `TREATO_TEST_DATABASE_URL` cover routing and auth only. The tests marked
    //! "DB-backed" return at once when it is unset.
    //!
    //! The table has one global row, so every test that changes it holds `ROW_LOCK` and puts the
    //! default back before it releases it.

    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
        Router,
    };
    use serde_json::{json, Value};
    use treato_common::{SignInExperience, SignInMethod, User, UserRole};
    use uuid::Uuid;

    use crate::test_support::{
        app_for, request, request_json, send, test_database_url, test_state, test_state_with,
        TestResponse,
    };
    use crate::AppState;

    /// The lock on the one global row. Every holder puts the default back before it releases it,
    /// but a holder that panics, or a run that is killed, cannot. So the row is reset to the
    /// default the first time a test process takes the lock, and again after any holder
    /// panicked; a test never inherits another test's settings.
    ///
    /// Two sides, as a read-write lock: [`RowLock::lock`] is the exclusive side, for a test that
    /// changes the row; [`RowLock::read`] is the shared side, for a test that does not change it
    /// but needs it to be the default while it runs (any test that signs in: a captcha, a disabled
    /// method or an MFA policy another test has switched on makes `/login` answer 403). Readers
    /// run together; a writer waits for them and they wait for a writer.
    pub(crate) struct RowLock {
        inner: tokio::sync::RwLock<()>,
        dirty: std::sync::atomic::AtomicBool,
    }

    pub(crate) enum RowGuard {
        Exclusive(#[allow(dead_code)] tokio::sync::RwLockWriteGuard<'static, ()>),
        Shared(#[allow(dead_code)] tokio::sync::RwLockReadGuard<'static, ()>),
    }

    impl Drop for RowGuard {
        fn drop(&mut self) {
            // Only a holder that may have changed the row leaves it dirty.
            if std::thread::panicking() && matches!(self, RowGuard::Exclusive(_)) {
                ROW_LOCK
                    .dirty
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    impl RowLock {
        /// Exclusive: the caller changes the row and puts the default back.
        pub(crate) async fn lock(&'static self) -> RowGuard {
            let held = self.inner.write().await;
            if self.dirty.swap(false, std::sync::atomic::Ordering::SeqCst)
                && test_database_url().is_some()
            {
                reset_row().await;
            }
            RowGuard::Exclusive(held)
        }

        /// Shared: the caller reads the row as it is by default and never changes it.
        pub(crate) async fn read(&'static self) -> RowGuard {
            // A dirty row (first use, or a holder panicked) is reset under the exclusive side.
            if self.dirty.load(std::sync::atomic::Ordering::SeqCst) {
                drop(self.lock().await);
            }
            RowGuard::Shared(self.inner.read().await)
        }
    }

    pub(crate) static ROW_LOCK: RowLock = RowLock {
        inner: tokio::sync::RwLock::const_new(()),
        dirty: std::sync::atomic::AtomicBool::new(true),
    };

    async fn reset_row() {
        let state = test_state().await;
        state
            .storage
            .sign_in_experience()
            .update(&SignInExperience::default(), None)
            .await
            .expect("reset the sign-in experience row to its default");
    }

    /// Request with a bearer token and an optional JSON body.
    pub(crate) async fn authed(
        app: &Router,
        method: Method,
        uri: &str,
        token: &str,
        body: Option<&Value>,
    ) -> TestResponse {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        let body = match body {
            Some(b) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        send(app, builder.body(body).expect("valid request")).await
    }

    /// Insert a user with `role` and mint an access token for it with the state's own JWT
    /// service. The admin middleware reads the role from the database, so this needs one.
    pub(crate) async fn user_with_token(state: &AppState, role: UserRole) -> (User, String) {
        let mut user = User::new(
            format!("sie-{}@example.invalid", Uuid::new_v4()),
            String::new(),
        );
        user.role = role;
        state.storage.users().create(&user).await.unwrap();
        let token = state
            .jwt_service
            .create_access_token(user.id, &user.email, None)
            .unwrap();
        (user, token)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_endpoints_reject_missing_and_bad_tokens() {
        let app = app_for(test_state().await).await;
        let org = Uuid::new_v4();
        let cases = [
            (Method::GET, "/admin/sign-in-experience".to_string()),
            (Method::PUT, "/admin/sign-in-experience".to_string()),
            (
                Method::PUT,
                format!("/admin/organizations/{org}/mfa-required"),
            ),
        ];
        for (method, uri) in cases {
            let res = request_json(&app, method.clone(), &uri, &json!({"required": true})).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
            let res = authed(&app, method.clone(), &uri, "not-a-jwt", None).await;
            assert_eq!(
                res.status,
                StatusCode::UNAUTHORIZED,
                "{method} {uri} bad token"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn public_route_is_not_behind_admin_auth() {
        // DB-backed: the public read needs the row. Without a database the handler answers
        // 500, which still proves the route is registered and not an auth failure.
        let app = app_for(test_state().await).await;
        let res = request(&app, Method::GET, "/sign-in-experience").await;
        assert_ne!(res.status, StatusCode::UNAUTHORIZED);
        assert_ne!(res.status, StatusCode::NOT_FOUND);
        assert_ne!(res.status, StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn non_admin_is_forbidden() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;

        let res = authed(&app, Method::GET, "/admin/sign-in-experience", &token, None).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        let res = authed(
            &app,
            Method::PUT,
            &format!("/admin/organizations/{}/mfa-required", Uuid::new_v4()),
            &token,
            Some(&json!({"required": true})),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);

        state.storage.users().delete(user.id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_round_trip_validation_public_read_and_audit() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();

        // GET returns the seeded shape.
        let res = authed(&app, Method::GET, "/admin/sign-in-experience", &token, None).await;
        assert_eq!(res.status, StatusCode::OK);
        let got = res.json();
        assert_eq!(got, serde_json::to_value(&original).unwrap());
        assert_eq!(got["mfa"]["policy"], "prompt_only_at_sign_in");
        // Everything adaptive is off until an admin turns it on.
        assert_eq!(
            got["mfa"]["adaptive"],
            json!({"new_country": false, "untrusted_device": false, "geo_velocity": false})
        );

        // Invalid bodies are 400 and change nothing.
        let mut empty = got.clone();
        empty["sign_in"] = json!([]);
        let mut bad_policy = got.clone();
        bad_policy["mfa"]["policy"] = json!("sometimes");
        let mut bad_factor = got.clone();
        bad_factor["mfa"]["factors"] = json!(["sms"]);
        // The adaptive MFA day count is 1 to 365.
        let mut zero_days = got.clone();
        zero_days["mfa"]["adaptive"] = json!({"inactivity_days": 0});
        let mut many_days = got.clone();
        many_days["mfa"]["adaptive"] = json!({"inactivity_days": 366});
        for body in [
            empty,
            bad_policy,
            bad_factor,
            zero_days,
            many_days,
            json!({"sign_in": []}),
        ] {
            let res = authed(
                &app,
                Method::PUT,
                "/admin/sign-in-experience",
                &token,
                Some(&body),
            )
            .await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{body}");
        }
        assert_eq!(
            serde_json::to_value(state.storage.sign_in_experience().get().await.unwrap()).unwrap(),
            got
        );

        // A valid update round-trips and is audited with the admin as actor.
        let mut next = got.clone();
        next["sign_in"] = json!([{"identifier":"email","verification_code":true,
                                  "password":false,"is_password_primary":false,"magic_link":false}]);
        next["social"] = json!(["google"]);
        next["passkey_sign_in"] = json!(false);
        next["mfa"]["policy"] = json!("mandatory");
        next["mfa"]["adaptive"] = json!({
            "new_country": true, "untrusted_device": false,
            "inactivity_days": 45, "geo_velocity": true
        });
        next["password_policy"]["min_length"] = json!(12);
        let res = authed(
            &app,
            Method::PUT,
            "/admin/sign-in-experience",
            &token,
            Some(&next),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json(), next);
        let res = authed(&app, Method::GET, "/admin/sign-in-experience", &token, None).await;
        assert_eq!(res.json(), next);

        // The public read exposes the login page's fields only.
        let res = request(&app, Method::GET, "/sign-in-experience").await;
        assert_eq!(res.status, StatusCode::OK);
        let public = res.json();
        let mut keys: Vec<String> = public.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "adaptive",
                "captcha",
                "mfa_factors",
                "passkey_sign_in",
                "sign_in",
                "social"
            ]
        );
        assert_eq!(public["mfa_factors"], next["mfa"]["factors"]);
        assert_eq!(public["adaptive"], next["mfa"]["adaptive"]);
        assert_eq!(public["social"], json!(["google"]));
        assert_eq!(public["passkey_sign_in"], json!(false));
        assert_eq!(public["sign_in"], next["sign_in"]);
        assert_eq!(public["captcha"], json!({"provider": "none"}));

        // /password/policy serves the row's policy, in its existing shape.
        let res = request(&app, Method::GET, "/password/policy").await;
        assert_eq!(res.status, StatusCode::OK);
        let policy = res.json();
        assert_eq!(policy["min_length"], json!(12));
        let mut policy_keys: Vec<String> = policy.as_object().unwrap().keys().cloned().collect();
        policy_keys.sort();
        assert_eq!(
            policy_keys,
            [
                "max_length",
                "min_length",
                "require_digit",
                "require_lowercase",
                "require_special",
                "require_uppercase"
            ]
        );

        // The audit event names the admin as actor.
        let logs = state
            .storage
            .audit()
            .get_user_audit_logs(admin.id, 10)
            .await
            .unwrap();
        assert!(
            logs.iter().any(
                |l| l.action == treato_common::AuditAction::SignInExperienceUpdated
                    && l.details
                        .as_deref()
                        .is_some_and(|d| d.starts_with("sign_in_experience.update"))
            ),
            "no audit event for the update"
        );

        // Restore the seed.
        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        state.storage.users().delete(admin.id).await.unwrap();
        assert_eq!(
            serde_json::to_value(state.storage.sign_in_experience().get().await.unwrap()).unwrap(),
            serde_json::to_value(SignInExperience::default()).unwrap()
        );
    }

    fn email_only_no_code() -> SignInExperience {
        // Phone: password only. Email: code only. Passkeys off, Google only.
        let mut exp = SignInExperience {
            sign_in: vec![
                SignInMethod {
                    identifier: "phone".to_string(),
                    verification_code: false,
                    password: true,
                    is_password_primary: true,
                    magic_link: false,
                },
                SignInMethod {
                    identifier: "email".to_string(),
                    verification_code: true,
                    password: false,
                    is_password_primary: false,
                    magic_link: false,
                },
            ],
            social: vec!["google".to_string()],
            passkey_sign_in: false,
            ..SignInExperience::default()
        };
        exp.sign_up.identifiers = vec!["phone".to_string()];
        exp
    }

    #[test]
    fn is_allowed_follows_the_row() {
        use super::{is_allowed, Identifier, Method};
        let default = SignInExperience::default();
        for m in [
            Method::Code(Identifier::Phone),
            Method::Code(Identifier::Email),
            Method::Password(Identifier::Phone),
            Method::Password(Identifier::Email),
            Method::SignUp(Identifier::Email),
            Method::SignUp(Identifier::Phone),
            Method::Passkey,
            Method::Social("google"),
            Method::Social("apple"),
        ] {
            assert!(is_allowed(&default, m), "{m:?} is on in the seed");
        }
        // No username method is configured in the seed.
        assert!(!is_allowed(&default, Method::Code(Identifier::Username)));

        let exp = email_only_no_code();
        assert!(!is_allowed(&exp, Method::Code(Identifier::Phone)));
        assert!(is_allowed(&exp, Method::Password(Identifier::Phone)));
        assert!(is_allowed(&exp, Method::Code(Identifier::Email)));
        assert!(!is_allowed(&exp, Method::Password(Identifier::Email)));
        assert!(is_allowed(&exp, Method::SignUp(Identifier::Phone)));
        assert!(!is_allowed(&exp, Method::SignUp(Identifier::Email)));
        assert!(!is_allowed(&exp, Method::Passkey));
        assert!(is_allowed(&exp, Method::Social("google")));
        assert!(!is_allowed(&exp, Method::Social("apple")));
        assert!(!is_allowed(&exp, Method::Social("github")));

        // Sign-up needs verification: the email-first flow always verifies.
        let mut no_verify = SignInExperience::default();
        no_verify.sign_up.verify = false;
        assert!(!is_allowed(&no_verify, Method::SignUp(Identifier::Email)));
    }

    /// PUT a mutated copy of the current row as the admin; returns the original row.
    async fn put_row(
        app: &Router,
        token: &str,
        state: &AppState,
        mutate: impl FnOnce(&mut SignInExperience),
    ) {
        let mut exp = state.storage.sign_in_experience().get().await.unwrap();
        mutate(&mut exp);
        let res = authed(
            app,
            Method::PUT,
            "/admin/sign-in-experience",
            token,
            Some(&serde_json::to_value(&exp).unwrap()),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn disabled_methods_are_403_in_each_endpoints_shape() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();

        let phone = json!({"identifier": "+919876543210"});
        let email = json!({"email": "gate-test@example.invalid"});
        let health_body = |channel: &str, destination: &str| {
            json!({
                "client_id": "treato-health", "channel": channel, "destination": destination,
                "purpose": "sign_in", "redirect_uri": "treato-health://auth",
                "code_challenge": "x", "code_challenge_method": "S256", "state": "x"
            })
        };

        // Seed row: every gate lets the request through to its own checks. The test config has
        // no SMS or email provider, so "through" shows up as 503 "not configured", never 403.
        let res = request_json(&app, Method::POST, "/otp/send", &phone).await;
        assert_eq!(
            res.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            res.text()
        );
        let res = request_json(&app, Method::POST, "/email/otp/send", &email).await;
        assert_eq!(
            res.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            res.text()
        );

        // Phone code off; email code stays on.
        put_row(&app, &token, &state, |e| *e = email_only_no_code()).await;
        let disabled = json!({"error": "method_disabled"});
        for (uri, body) in [
            ("/otp/send", &phone),
            ("/phone/otp/request", &json!({"phone": "+919876543210"})),
        ] {
            let res = request_json(&app, Method::POST, uri, body).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{uri}");
            assert_eq!(res.json(), disabled, "{uri}");
        }
        let res = request_json(&app, Method::POST, "/email/otp/send", &email).await;
        assert_eq!(
            res.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "email code still on"
        );
        assert_ne!(res.json(), disabled);

        // Email password off, passkeys off, apple off, email sign-up off.
        let login = json!({"email": "gate-test@example.invalid", "password": "Whatever1"});
        let res = request_json(&app, Method::POST, "/login", &login).await;
        assert_eq!(
            (res.status, res.json()),
            (StatusCode::FORBIDDEN, disabled.clone())
        );
        let res = request_json(&app, Method::POST, "/login/passkey/start", &json!({})).await;
        assert_eq!(
            (res.status, res.json()),
            (StatusCode::FORBIDDEN, disabled.clone())
        );
        let res = request_json(
            &app,
            Method::POST,
            "/register/email/start",
            &json!({"email": "gate-test@example.invalid"}),
        )
        .await;
        assert_eq!(
            (res.status, res.json()),
            (StatusCode::FORBIDDEN, disabled.clone())
        );
        let res = request_json(
            &app,
            Method::POST,
            "/social/token",
            &json!({"provider": "apple", "id_token": "x"}),
        )
        .await;
        assert_eq!(
            (res.status, res.json()),
            (StatusCode::FORBIDDEN, disabled.clone())
        );
        let res = request(
            &app,
            Method::GET,
            "/social/apple/authorize?redirect_uri=https%3A%2F%2Fexample.invalid&client_id=x",
        )
        .await;
        assert_eq!(
            (res.status, res.json()),
            (StatusCode::FORBIDDEN, disabled.clone())
        );
        // Google is still on: the gate lets it through to the "not configured" 503/401 below.
        let res = request_json(
            &app,
            Method::POST,
            "/social/token",
            &json!({"provider": "google", "id_token": "x"}),
        )
        .await;
        assert_ne!(res.status, StatusCode::FORBIDDEN);

        // Phone password stays on in this row; the phone login gets past the gate to its lookup.
        let res = request_json(
            &app,
            Method::POST,
            "/login/phone",
            &json!({"phone": "+919000000000", "password": "Whatever1"}),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);

        // Health routes keep their own error shape.
        let res = request_json(
            &app,
            Method::POST,
            "/v1/mobile-auth/otp/challenges",
            &health_body("sms", "+919876543210"),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        assert_eq!(res.json()["error"]["code"], "method_disabled");
        let res = request_json(
            &app,
            Method::POST,
            "/v1/mobile-auth/otp/challenges",
            &health_body("email", "gate-test@example.invalid"),
        )
        .await;
        assert_ne!(res.json()["error"]["code"], "method_disabled");

        // Phone password off now.
        put_row(&app, &token, &state, |e| {
            for m in e.sign_in.iter_mut().filter(|m| m.identifier == "phone") {
                m.password = false;
                m.verification_code = true;
                m.is_password_primary = false;
            }
        })
        .await;
        let res = request_json(
            &app,
            Method::POST,
            "/login/phone",
            &json!({"phone": "+919000000000", "password": "Whatever1"}),
        )
        .await;
        assert_eq!((res.status, res.json()), (StatusCode::FORBIDDEN, disabled));

        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        state.storage.users().delete(admin.id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn password_policy_follows_the_row_after_an_admin_put() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = test_state_with(|c| c.security.test_account_register = true).await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();

        put_row(&app, &token, &state, |e| e.password_policy.min_length = 12).await;

        // Ten characters meets the config policy (8) but not the row's (12).
        let short = json!({"email": format!("pp-{}@example.invalid", Uuid::new_v4()),
                           "password": "Abcdefgh12"});
        let res = request_json(&app, Method::POST, "/register", &short).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        assert!(
            res.json()["error"]
                .as_str()
                .unwrap()
                .contains("at least 12"),
            "{}",
            res.text()
        );

        // Twelve passes.
        let email = format!("pp-{}@example.invalid", Uuid::new_v4());
        let ok = json!({"email": email, "password": "Abcdefgh1234"});
        let res = request_json(&app, Method::POST, "/register", &ok).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        if let Some(user) = state.storage.users().get_by_email(&email).await.unwrap() {
            state.storage.users().delete(user.id).await.unwrap();
        }

        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        state.storage.users().delete(admin.id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unreadable_row_falls_back_to_config_policy_and_closes_the_gates() {
        // Runs with or without a database: storage is pointed at a closed port either way.
        let mut state = test_state_with(|c| c.security.test_account_register = true).await;
        let lazy = treato_common::config::DatabaseConfig {
            max_connections: 1,
            acquire_timeout_secs: 2,
            ..Default::default()
        };
        state.storage = std::sync::Arc::new(
            treato_storage::Storage::connect_lazy(
                "postgres://treato:s3cret@127.0.0.1:1/treato_test_none",
                &lazy,
            )
            .unwrap(),
        );
        // Password policy: the config policy (8 chars, upper, lower, digit) still applies.
        let violations = super::password_policy(&state)
            .await
            .validate("abc12345")
            .unwrap_err();
        assert!(
            violations.join("; ").contains("uppercase"),
            "{violations:?}"
        );

        let app = app_for(state).await;

        // Register checks the captcha first, and that gate fails closed on the same unreadable row.
        let weak = json!({"email": "fallback@example.invalid", "password": "abc12345"});
        let res = request_json(&app, Method::POST, "/register", &weak).await;
        assert_eq!(
            res.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            res.text()
        );
        assert_eq!(res.json(), json!({"error": "Service unavailable"}));

        // Method gate: unreadable row means 503, never "allowed".
        let res = request_json(
            &app,
            Method::POST,
            "/otp/send",
            &json!({"identifier": "+919876543210"}),
        )
        .await;
        assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(res.json(), json!({"error": "Service unavailable"}));
    }

    /// B6, QB11: over a live connection not known to ask for a second factor, turning MFA on is
    /// `409 idp_mfa_unproven` unless the body confirms the lockout; a verified test that showed
    /// `idp_mfa`, or the attestation, is proof enough.
    #[tokio::test(flavor = "multi_thread")]
    async fn turning_org_mfa_on_over_sso_needs_proof_or_confirm_lockout() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let oidc = |attests: bool| {
            treato_common::SsoConfig::Oidc(treato_common::OidcConfig {
                issuer: "https://idp.example.test".into(),
                client_id: "c".into(),
                client_secret: "s".into(),
                authorization_endpoint: None,
                token_endpoint: None,
                userinfo_endpoint: None,
                jwks_uri: None,
                scopes: vec!["openid".into()],
                claim_mapping: treato_common::OidcClaimMapping::default(),
                idp_enforces_mfa: attests,
            })
        };
        let make = |attests: bool| {
            let mut org = treato_common::Organization::new(
                "MFA org".to_string(),
                format!("mfa-{}", Uuid::new_v4()),
                admin.id,
            );
            org.sso_config = Some(oidc(attests));
            org
        };
        let put = |org: Uuid, body: Value| {
            let app = app.clone();
            let token = token.clone();
            async move {
                authed(
                    &app,
                    Method::PUT,
                    &format!("/admin/organizations/{org}/mfa-required"),
                    &token,
                    Some(&body),
                )
                .await
            }
        };
        let orgs = state.storage.organizations();

        let org = make(false);
        orgs.create_organization(&org).await.unwrap();
        let res = put(org.id, json!({ "required": true })).await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
        assert_eq!(res.json()["error"], "idp_mfa_unproven");
        assert!(
            !orgs
                .get_organization(org.id)
                .await
                .unwrap()
                .unwrap()
                .is_mfa_required
        );
        let res = put(org.id, json!({ "required": true, "confirm_lockout": true })).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        // Turning it off needs nothing.
        let res = put(org.id, json!({ "required": false })).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // A verified test of the live version in which the IdP said `idp_mfa`.
        let version = orgs
            .sso_versions(org.id)
            .await
            .unwrap()
            .unwrap()
            .config_version;
        state
            .storage
            .sso_tests()
            .insert(&treato_storage::NewSsoTestResult {
                organization_id: org.id,
                target: "live".into(),
                version,
                actor_id: Some(admin.id),
                setup_link_id: None,
                verified: true,
                reason: None,
                idp_mfa: Some(true),
                result: json!({}),
            })
            .await
            .unwrap();
        let res = put(org.id, json!({ "required": true })).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // The attestation.
        let attesting = make(true);
        orgs.create_organization(&attesting).await.unwrap();
        let res = put(attesting.id, json!({ "required": true })).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        // No connection: nothing to lock out.
        let mut plain = make(false);
        plain.sso_config = None;
        orgs.create_organization(&plain).await.unwrap();
        let res = put(plain.id, json!({ "required": true })).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());

        for id in [org.id, attesting.id, plain.id] {
            let _ = orgs.delete_organization(id).await;
        }
        let _ = state.storage.users().delete(admin.id).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn admin_sets_org_mfa_required() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let org = treato_common::Organization::new(
            "SIE org".to_string(),
            format!("sie-{}", Uuid::new_v4()),
            admin.id,
        );
        state
            .storage
            .organizations()
            .create_organization(&org)
            .await
            .unwrap();
        let uri = format!("/admin/organizations/{}/mfa-required", org.id);

        let res = authed(
            &app,
            Method::PUT,
            &uri,
            &token,
            Some(&json!({"required": true})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["is_mfa_required"], json!(true));
        let stored = state
            .storage
            .organizations()
            .get_organization(org.id)
            .await
            .unwrap()
            .unwrap();
        assert!(stored.is_mfa_required);

        // Bad body and unknown organization.
        let res = authed(
            &app,
            Method::PUT,
            &uri,
            &token,
            Some(&json!({"required": "yes"})),
        )
        .await;
        assert!(res.status.is_client_error());
        let unknown = format!("/admin/organizations/{}/mfa-required", Uuid::new_v4());
        let res = authed(
            &app,
            Method::PUT,
            &unknown,
            &token,
            Some(&json!({"required": true})),
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);

        let logs = state
            .storage
            .audit()
            .get_user_audit_logs(admin.id, 10)
            .await
            .unwrap();
        assert!(logs.iter().any(|l| l.action
            == treato_common::AuditAction::OrganizationMfaRequiredChanged
            && l.details
                .as_deref()
                .is_some_and(|d| d.contains("organization.mfa_required.set")
                    && d.contains(&org.id.to_string()))));

        // The row names the organization, so the feed and its webhooks can select it.
        assert_eq!(
            crate::test_support::audit_organizations(
                &state,
                "Organization.MfaRequirement.Updated",
                admin.id
            )
            .await,
            vec![Some(org.id)]
        );

        state
            .storage
            .organizations()
            .delete_organization(org.id)
            .await
            .unwrap();
        state.storage.users().delete(admin.id).await.unwrap();
    }
}

#[cfg(test)]
mod captcha_tests {
    //! Bot protection on the four public start endpoints, against a local stub of Turnstile's
    //! siteverify. The endpoint test is DB-backed (the gate reads the one global row) and returns
    //! at once when `TREATO_TEST_DATABASE_URL` is unset; the rest need no database.

    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use axum::{
        body::Body,
        extract::State,
        http::{Method, Request},
        routing::post,
        Form, Json as AxumJson, Router,
    };
    use serde_json::{json, Value};
    use treato_auth_core::TurnstileVerifier;
    use treato_common::{mobile_auth::HEALTH_CLIENT_ID, OAuthClient, SignInExperience, UserRole};
    use uuid::Uuid;

    use super::tests::{authed, user_with_token, ROW_LOCK};
    use super::*;
    use crate::test_support::{app_for, request, send, test_database_url, test_state_with};

    type Forms = Arc<Mutex<Vec<HashMap<String, String>>>>;

    async fn siteverify(
        State(forms): State<Forms>,
        Form(form): Form<HashMap<String, String>>,
    ) -> AxumJson<Value> {
        let good = form.get("response").map(String::as_str) == Some("good-token");
        if let Ok(mut forms) = forms.lock() {
            forms.push(form);
        }
        AxumJson(json!({"success": good}))
    }

    /// Stub Turnstile: `good-token` verifies, anything else does not. Returns its base URL and
    /// the forms it received.
    async fn start_stub() -> (String, Forms) {
        let forms = Forms::default();
        let app = Router::new()
            .route("/turnstile/v0/siteverify", post(siteverify))
            .with_state(Arc::clone(&forms));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stub");
        let addr = listener.local_addr().expect("stub addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), forms)
    }

    /// JSON POST from a fresh client IP each time, so the per-IP public rate limit (which this
    /// test would otherwise hit) never fires. The IP is also what Turnstile gets as `remoteip`.
    async fn send_post(
        app: &Router,
        method: Method,
        uri: &str,
        body: &Value,
    ) -> crate::test_support::TestResponse {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let ip = format!("198.51.{}.{}", (n / 250) % 250, n % 250 + 1);
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header("x-real-ip", ip)
            .body(Body::from(body.to_string()))
            .expect("valid request");
        send(app, req).await
    }

    fn client(id: &str, redirect: &str) -> OAuthClient {
        OAuthClient::new(
            id.to_string(),
            id.to_string(),
            vec![redirect.to_string()],
            vec![],
        )
        .as_first_party()
    }

    #[test]
    fn only_first_party_public_clients_with_a_custom_scheme_are_native() {
        assert!(is_native_public_client(&client(
            "a",
            "com.treatoapp.health://oauth2redirect"
        )));
        // A first-party SPA with https redirects is not native.
        assert!(!is_native_public_client(&client(
            "a",
            "https://app.example.invalid/cb"
        )));
        assert!(!is_native_public_client(&client(
            "a",
            "http://localhost:3000/cb"
        )));
        assert!(!is_native_public_client(&client("a", "not a uri")));
        // Not first party.
        let mut third = client("a", "com.example://cb");
        third.first_party = false;
        assert!(!is_native_public_client(&third));
        // Confidential.
        let confidential = client("a", "com.example://cb").with_secret("hash".to_string());
        assert!(!is_native_public_client(&confidential));
    }

    #[test]
    fn public_read_carries_provider_and_site_key_and_nothing_else() {
        let mut exp = SignInExperience::default();
        let none = serde_json::to_value(PublicCaptcha::from(exp.captcha.clone())).unwrap();
        assert_eq!(none, json!({"provider": "none"}));

        exp.captcha.provider = "turnstile".to_string();
        exp.captcha.site_key = Some("0x4AAAAAAAsite".to_string());
        let public = serde_json::to_value(PublicCaptcha::from(exp.captcha.clone())).unwrap();
        assert_eq!(
            public,
            json!({"provider": "turnstile", "site_key": "0x4AAAAAAAsite"})
        );

        // A stale key on a disabled provider is not published.
        exp.captcha.provider = "none".to_string();
        let public = serde_json::to_value(PublicCaptcha::from(exp.captcha)).unwrap();
        assert_eq!(public, json!({"provider": "none"}));
    }

    /// Status each plain-shape start endpoint answers once it is past the captcha gate in the
    /// test config (no SMS or email provider, unknown account): 503 not configured, 401 for the
    /// password logins, and 400 for `/register` (its password is too short, so it fails validation
    /// before any write). The Health challenge has its own shape and is tested below.
    const ENDPOINTS: [(&str, u16); 7] = [
        ("/otp/send", 503),
        ("/email/otp/send", 503),
        ("/register/email/start", 503),
        ("/login", 401),
        ("/phone/otp/request", 503),
        ("/login/phone", 401),
        ("/register", 400),
    ];

    fn body_for(uri: &str, extra: Value) -> Value {
        let mut body = match uri {
            "/otp/send" => json!({"identifier": "+919876543210"}),
            "/login" => json!({"email": "captcha-test@example.invalid", "password": "Whatever1"}),
            "/phone/otp/request" => json!({"phone": "+919876543210"}),
            "/login/phone" => json!({"phone": "+919876543210", "password": "Whatever1"}),
            "/register" => json!({"email": "captcha-test@example.invalid", "password": "short"}),
            "/v1/mobile-auth/otp/challenges" => json!({
                "client_id": HEALTH_CLIENT_ID,
                "channel": "sms",
                "destination": "+15551230192",
                "purpose": "sign_in",
                "redirect_uri": "com.treatoapp.health://oauth2redirect",
                "code_challenge": "x",
                "code_challenge_method": "S256",
                "state": "x",
            }),
            _ => json!({"email": "captcha-test@example.invalid"}),
        };
        if let (Some(base), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
            base.extend(extra.clone());
        }
        body
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn start_endpoints_enforce_turnstile_and_exempt_native_clients() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let (base, forms) = start_stub().await;
        let mut state = test_state_with(|c| c.security.test_account_register = true).await;
        state.captcha_verifier = Some(Arc::new(TurnstileVerifier::with_base_url(
            "test-secret",
            &base,
        )));
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;

        let suffix = Uuid::new_v4().simple().to_string();
        let native_id = format!("captcha-native-{suffix}");
        let spa_id = format!("captcha-spa-{suffix}");
        state
            .storage
            .clients()
            .upsert(&client(&native_id, "com.example.captcha://cb"))
            .await
            .unwrap();
        state
            .storage
            .clients()
            .upsert(&client(&spa_id, "https://spa.example.invalid/cb"))
            .await
            .unwrap();

        // The scenario runs in its own task so a failed assertion still reaches the cleanup
        // below: the row is global, and a left-over turnstile row breaks every other test.
        let scenario = tokio::spawn({
            let (state, app, forms) = (state.clone(), app.clone(), Arc::clone(&forms));
            let (admin_token, native_id, spa_id) =
                (admin_token.clone(), native_id.clone(), spa_id.clone());
            let original = original.clone();
            async move {
                let required = json!({"error": "captcha_required"});
                let failed = json!({"error": "captcha_failed"});
                let hits = |forms: &Forms| forms.lock().unwrap().len();

                // Provider none: nothing changes and Turnstile is never called.
                for (uri, passes) in ENDPOINTS {
                    let res = send_post(&app, Method::POST, uri, &body_for(uri, json!({}))).await;
                    assert_eq!(res.status.as_u16(), passes, "{uri} none: {}", res.text());
                }
                assert_eq!(hits(&forms), 0);

                // Admin cannot switch turnstile on without the server secret.
                let mut turnstile = original.clone();
                turnstile.captcha.provider = "turnstile".to_string();
                turnstile.captcha.site_key = Some("0x4AAAAAAAsite".to_string());
                let mut no_secret = state.clone();
                no_secret.captcha_verifier = None;
                let no_secret_app = app_for(no_secret).await;
                let res = authed(
                    &no_secret_app,
                    Method::PUT,
                    "/admin/sign-in-experience",
                    &admin_token,
                    Some(&serde_json::to_value(&turnstile).unwrap()),
                )
                .await;
                assert_eq!(res.status.as_u16(), 400, "{}", res.text());
                assert_eq!(res.json()["error"], "captcha_not_configured");
                // With the secret it goes through the real admin route.
                let res = authed(
                    &app,
                    Method::PUT,
                    "/admin/sign-in-experience",
                    &admin_token,
                    Some(&serde_json::to_value(&turnstile).unwrap()),
                )
                .await;
                assert_eq!(res.status.as_u16(), 200, "{}", res.text());

                // Public read: provider and site key, no secret, no exemption flag.
                let res = request(&app, Method::GET, "/sign-in-experience").await;
                assert_eq!(
                    res.json()["captcha"],
                    json!({"provider": "turnstile", "site_key": "0x4AAAAAAAsite"})
                );
                assert!(!res.text().contains("test-secret"));

                for (uri, passes) in ENDPOINTS {
                    let calls_before = hits(&forms);
                    // Missing, empty and blank tokens: required.
                    for extra in [
                        json!({}),
                        json!({"captcha_token": ""}),
                        json!({"captcha_token": "  "}),
                        json!({"captcha_token": null}),
                    ] {
                        let res = send_post(&app, Method::POST, uri, &body_for(uri, extra)).await;
                        assert_eq!(
                            (res.status.as_u16(), res.json()),
                            (403, required.clone()),
                            "{uri}"
                        );
                    }
                    assert_eq!(
                        hits(&forms),
                        calls_before,
                        "{uri}: no token never reaches Cloudflare"
                    );

                    // A bad token: failed. An oversized one is refused without a call.
                    let res = send_post(
                        &app,
                        Method::POST,
                        uri,
                        &body_for(uri, json!({"captcha_token": "bad"})),
                    )
                    .await;
                    assert_eq!(
                        (res.status.as_u16(), res.json()),
                        (403, failed.clone()),
                        "{uri}"
                    );
                    let before = hits(&forms);
                    let huge = "x".repeat(2049);
                    let res = send_post(
                        &app,
                        Method::POST,
                        uri,
                        &body_for(uri, json!({"captcha_token": huge})),
                    )
                    .await;
                    assert_eq!(
                        (res.status.as_u16(), res.json()),
                        (403, failed.clone()),
                        "{uri}"
                    );
                    assert_eq!(
                        hits(&forms),
                        before,
                        "{uri}: oversized token is not forwarded"
                    );

                    // A good token passes through to the endpoint's own logic.
                    let res = send_post(
                        &app,
                        Method::POST,
                        uri,
                        &body_for(uri, json!({"captcha_token": "good-token"})),
                    )
                    .await;
                    assert_eq!(res.status.as_u16(), passes, "{uri} good: {}", res.text());

                    // Native exemption: a registered public native client needs no token.
                    let res = send_post(
                        &app,
                        Method::POST,
                        uri,
                        &body_for(uri, json!({"client_id": native_id})),
                    )
                    .await;
                    assert_eq!(res.status.as_u16(), passes, "{uri} native: {}", res.text());

                    // Not exempt: a first-party SPA client, an unknown client, and headers alone.
                    for extra in [
                        json!({"client_id": spa_id}),
                        json!({"client_id": "no-such-client"}),
                    ] {
                        let res = send_post(&app, Method::POST, uri, &body_for(uri, extra)).await;
                        assert_eq!(
                            (res.status.as_u16(), res.json()),
                            (403, required.clone()),
                            "{uri}"
                        );
                    }
                    let req = Request::builder()
                        .method(Method::POST)
                        .uri(uri)
                        .header("content-type", "application/json")
                        .header("x-treato-app", "treato-health")
                        .header("x-device-name", "iPhone")
                        .header("x-device-os", "iOS 19")
                        .body(Body::from(body_for(uri, json!({})).to_string()))
                        .unwrap();
                    let res = send(&app, req).await;
                    assert_eq!(
                        (res.status.as_u16(), res.json()),
                        (403, required.clone()),
                        "{uri} headers only"
                    );
                }

                // The client IP is forwarded to Cloudflare as remoteip, with the secret and token.
                let req = Request::builder()
                    .method(Method::POST)
                    .uri("/otp/send")
                    .header("content-type", "application/json")
                    .header("cf-connecting-ip", "203.0.113.7")
                    .body(Body::from(
                        json!({"identifier": "+919876543210", "captcha_token": "good-token"})
                            .to_string(),
                    ))
                    .unwrap();
                assert_eq!(send(&app, req).await.status.as_u16(), 503);
                let last = forms.lock().unwrap().last().cloned().unwrap();
                assert_eq!(
                    last.get("remoteip").map(String::as_str),
                    Some("203.0.113.7")
                );
                assert_eq!(last.get("secret").map(String::as_str), Some("test-secret"));
                assert_eq!(last.get("response").map(String::as_str), Some("good-token"));

                // Exemption off: the native client now needs a token too.
                let mut strict = turnstile.clone();
                strict.captcha.exempt_native_clients = false;
                state
                    .storage
                    .sign_in_experience()
                    .update(&strict, None)
                    .await
                    .unwrap();
                for (uri, _) in ENDPOINTS {
                    let res = send_post(
                        &app,
                        Method::POST,
                        uri,
                        &body_for(uri, json!({"client_id": native_id})),
                    )
                    .await;
                    assert_eq!(
                        (res.status.as_u16(), res.json()),
                        (403, required.clone()),
                        "{uri} strict"
                    );
                }
                state
                    .storage
                    .sign_in_experience()
                    .update(&turnstile, None)
                    .await
                    .unwrap();

                // Fail closed: Cloudflare unreachable, and no secret configured.
                let mut down = state.clone();
                down.captcha_verifier = Some(Arc::new(TurnstileVerifier::with_base_url(
                    "s",
                    "http://127.0.0.1:1",
                )));
                let down_app = app_for(down).await;
                let mut unset = state.clone();
                unset.captcha_verifier = None;
                let unset_app = app_for(unset).await;
                for (uri, _) in ENDPOINTS {
                    for broken in [&down_app, &unset_app] {
                        let res = send_post(
                            broken,
                            Method::POST,
                            uri,
                            &body_for(uri, json!({"captcha_token": "good-token"})),
                        )
                        .await;
                        assert_eq!(
                            (res.status.as_u16(), res.json()),
                            (403, failed.clone()),
                            "{uri} fail closed"
                        );
                    }
                }
            }
        });
        let outcome = scenario.await;

        // Put everything back, pass or fail.
        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        state.storage.clients().delete(&native_id).await.unwrap();
        state.storage.clients().delete(&spa_id).await.unwrap();
        state.storage.users().delete(admin.id).await.unwrap();
        outcome.unwrap();
    }

    /// The Health challenge answers in its own error shape. Its exemption is the fixed
    /// `treato-health` client id rather than the body's `client_id`. DB-backed, like the test above.
    #[tokio::test(flavor = "multi_thread")]
    async fn health_challenge_enforces_turnstile_and_exempts_treato_health() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let (base, forms) = start_stub().await;
        let mut state = test_state_with(|c| c.security.test_account_register = true).await;
        state.captcha_verifier = Some(Arc::new(TurnstileVerifier::with_base_url(
            "test-secret",
            &base,
        )));
        let original = state.storage.sign_in_experience().get().await.unwrap();
        // treato-health is seeded at boot, not by the harness: keep whatever row is there and put
        // it back. The test needs it to be a native public client.
        let prior = state.storage.clients().get(HEALTH_CLIENT_ID).await.unwrap();
        state
            .storage
            .clients()
            .upsert(&client(
                HEALTH_CLIENT_ID,
                "com.treatoapp.health://oauth2redirect",
            ))
            .await
            .unwrap();

        // Runs in its own task so a failed assertion still reaches the cleanup below.
        let scenario = tokio::spawn({
            let (state, forms) = (state.clone(), Arc::clone(&forms));
            let original = original.clone();
            async move {
                let app = app_for(state.clone()).await;
                let uri = "/v1/mobile-auth/otp/challenges";
                let hits = |forms: &Forms| forms.lock().unwrap().len();
                let refused = |code: &str| {
                    let message = if code == "captcha_required" {
                        "Complete the verification check and try again."
                    } else {
                        "The verification check failed. Try again."
                    };
                    json!({"error": {"code": code, "message": message}})
                };
                // Past the gate, the request stops at the missing idempotency and installation
                // headers: a 400 in the Health shape means the captcha let it through.
                let past_gate = json!({"error": {"code": "invalid_request", "message": "The request is invalid."}});
                let mut turnstile = original.clone();
                turnstile.captcha.provider = "turnstile".to_string();
                turnstile.captcha.site_key = Some("0x4AAAAAAAsite".to_string());
                let mut strict = turnstile.clone();
                strict.captcha.exempt_native_clients = false;

                // Provider none: unchanged, and Turnstile is never called.
                state
                    .storage
                    .sign_in_experience()
                    .update(&original, None)
                    .await
                    .unwrap();
                let res = send_post(&app, Method::POST, uri, &body_for(uri, json!({}))).await;
                assert_eq!(
                    (res.status.as_u16(), res.json()),
                    (400, past_gate.clone()),
                    "none: {}",
                    res.text()
                );
                assert_eq!(hits(&forms), 0);

                // Turnstile on, exemption on (default): the native treato-health client needs no token.
                state
                    .storage
                    .sign_in_experience()
                    .update(&turnstile, None)
                    .await
                    .unwrap();
                let res = send_post(&app, Method::POST, uri, &body_for(uri, json!({}))).await;
                assert_eq!(
                    (res.status.as_u16(), res.json()),
                    (400, past_gate.clone()),
                    "native exemption: {}",
                    res.text()
                );
                assert_eq!(hits(&forms), 0);

                // The same client, registered as a web (https) client, is not exempt.
                state
                    .storage
                    .clients()
                    .upsert(&client(
                        HEALTH_CLIENT_ID,
                        "https://health.example.invalid/cb",
                    ))
                    .await
                    .unwrap();
                let res = send_post(&app, Method::POST, uri, &body_for(uri, json!({}))).await;
                assert_eq!(
                    (res.status.as_u16(), res.json()),
                    (403, refused("captcha_required")),
                    "not native: {}",
                    res.text()
                );
                state
                    .storage
                    .clients()
                    .upsert(&client(
                        HEALTH_CLIENT_ID,
                        "com.treatoapp.health://oauth2redirect",
                    ))
                    .await
                    .unwrap();

                // Exemption off: missing and blank tokens are captcha_required in the Health shape.
                state
                    .storage
                    .sign_in_experience()
                    .update(&strict, None)
                    .await
                    .unwrap();
                for extra in [
                    json!({}),
                    json!({"captcha_token": ""}),
                    json!({"captcha_token": "  "}),
                ] {
                    let res = send_post(&app, Method::POST, uri, &body_for(uri, extra)).await;
                    assert_eq!(
                        (res.status.as_u16(), res.json()),
                        (403, refused("captcha_required")),
                        "{}",
                        res.text()
                    );
                }
                assert_eq!(hits(&forms), 0, "no token never reaches Cloudflare");

                // A rejected token is captcha_failed; a good one gets past the gate.
                let res = send_post(
                    &app,
                    Method::POST,
                    uri,
                    &body_for(uri, json!({"captcha_token": "bad"})),
                )
                .await;
                assert_eq!(
                    (res.status.as_u16(), res.json()),
                    (403, refused("captcha_failed")),
                    "bad token"
                );
                assert_eq!(hits(&forms), 1);
                let res = send_post(
                    &app,
                    Method::POST,
                    uri,
                    &body_for(uri, json!({"captcha_token": "good-token"})),
                )
                .await;
                assert_eq!(
                    (res.status.as_u16(), res.json()),
                    (400, past_gate.clone()),
                    "good token: {}",
                    res.text()
                );
                assert_eq!(hits(&forms), 2);

                // An oversized token is refused without a call to Cloudflare.
                let huge = "x".repeat(2049);
                let res = send_post(
                    &app,
                    Method::POST,
                    uri,
                    &body_for(uri, json!({"captcha_token": huge})),
                )
                .await;
                assert_eq!(
                    (res.status.as_u16(), res.json()),
                    (403, refused("captcha_failed")),
                    "oversized"
                );
                assert_eq!(hits(&forms), 2, "oversized token is not forwarded");

                // Fail closed: Cloudflare unreachable, and no secret configured.
                let mut down = state.clone();
                down.captcha_verifier = Some(Arc::new(TurnstileVerifier::with_base_url(
                    "s",
                    "http://127.0.0.1:1",
                )));
                let down_app = app_for(down).await;
                let mut unset = state.clone();
                unset.captcha_verifier = None;
                let unset_app = app_for(unset).await;
                for broken in [&down_app, &unset_app] {
                    let res = send_post(
                        broken,
                        Method::POST,
                        uri,
                        &body_for(uri, json!({"captcha_token": "good-token"})),
                    )
                    .await;
                    assert_eq!(
                        (res.status.as_u16(), res.json()),
                        (403, refused("captcha_failed")),
                        "fail closed"
                    );
                }
            }
        });
        let outcome = scenario.await;

        // Put everything back, pass or fail.
        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        match prior {
            Some(prior) => state.storage.clients().upsert(&prior).await.unwrap(),
            None => state
                .storage
                .clients()
                .delete(HEALTH_CLIENT_ID)
                .await
                .unwrap(),
        }
        outcome.unwrap();
    }
}
