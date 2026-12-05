//! Privacy consent endpoints (`site/content/docs/operations/privacy.mdx`).
//!
//! A person gives consent to a purpose against the notice that is current for it, and can
//! withdraw as easily as they gave it. Every grant keeps the notice it was given against, the
//! channel, and evidence of the request (request id and salted hashes of the IP and user
//! agent, never the raw values).
//!
//! - `GET    /legal/notices?language=`: public. The current notice of every purpose, resolved in
//!   `language` (default `en`) with the English notice as the fallback.
//! - `GET    /account/consents`: the caller's consents, newest first, withdrawn ones included.
//! - `POST   /account/consents` `{purpose, language?, channel}`: grant against the current
//!   notice. `channel` is `web` or `mobile` (`admin` and `import` are for
//!   staff and migrations). 201 for a new record, 200 when the same notice was already
//!   granted. A minor needs a guardian on the account (staff set it, see
//!   `PUT /admin/users/:id/minor`); the guardian is recorded on the consent.
//! - `DELETE /account/consents/:purpose`: withdraw. 404 when nothing is active.
//! - `GET    /admin/consent-notices?purpose=`: every notice, retired ones too.
//! - `POST   /admin/consent-notices` `{purpose, language?, version?, title?, body_url,
//!   body_sha256}`: publish. Without `version` it starts the next version (English first) and
//!   retires the older ones; `version` equal to the current one adds a translation.
//!
//! Each write is an audit event: `Consent.Granted`, `Consent.Withdrawn`,
//! `ConsentNotice.Published`. None fires a hook.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::consent::{
    decode_hex, is_valid_language, is_valid_purpose, Consent, ConsentChannel, ConsentNotice,
    DEFAULT_LANGUAGE,
};
use lullaby_common::redact::redact;
use lullaby_common::Error as CommonError;
use lullaby_storage::consents::{GUARDIAN_REQUIRED, NOTICE_NOT_CURRENT};
use lullaby_storage::{GrantOutcome, NewConsent, NewNotice};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use super::login::{extract_ip, extract_ua};
use crate::error::{ApiError, ErrorCode};
use crate::sanitize;
use crate::AppState;

const MAX_TITLE_CHARS: usize = 200;
const MAX_BODY_URL_LEN: usize = 500;
/// SHA-256 is 32 bytes.
const BODY_HASH_LEN: usize = 32;

/// The request id the request-id middleware set (a UUID), if any.
pub(crate) fn request_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

/// Evidence stored with a consent: request id and hashes of the IP and user agent.
///
/// The hashes are `lullaby_common::redact::redact` values: keyed per process, so they correlate
/// requests within one process run and never reveal the value. They are not a stable
/// identifier across restarts, by design.
fn evidence(headers: &HeaderMap) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    if let Some(id) = request_id(headers) {
        out.insert("request_id".into(), json!(id));
    }
    let ip = extract_ip(headers);
    if !ip.is_empty() {
        out.insert("ip_hash".into(), json!(redact(&ip)));
    }
    let ua = extract_ua(headers);
    if !ua.is_empty() {
        out.insert("user_agent_hash".into(), json!(redact(&ua)));
    }
    serde_json::Value::Object(out)
}

/// `event` with the id of the management key the request came with, if any, in its metadata
/// (`management_key_id`), so every change made through a key names it.
fn tag_management_key(mut event: AuditEvent) -> AuditEvent {
    let Some(caller) = crate::management_keys::current() else {
        return event;
    };
    let id = serde_json::Value::String(caller.key_id);
    match event.metadata.as_mut() {
        Some(serde_json::Value::Object(map)) => {
            map.entry("management_key_id").or_insert(id);
        }
        Some(_) => {}
        None => event.metadata = Some(serde_json::json!({ "management_key_id": id })),
    }
    event
}

/// Write an audit event. The change already happened, so a failure is logged, not returned.
pub(crate) async fn record_event(state: &AppState, event: AuditEvent) {
    let event = tag_management_key(event);
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(error = %e, key = %event.key, "Failed to write audit event");
    }
}

fn check_purpose(purpose: &str) -> Result<(), ApiError> {
    if is_valid_purpose(purpose) {
        Ok(())
    } else {
        Err(ApiError::from_code(
            ErrorCode::InvalidPurpose,
            "purpose must be lower-case letters, digits and underscores",
        ))
    }
}

fn language_or_default(language: Option<&str>) -> Result<String, ApiError> {
    match language {
        None | Some("") => Ok(DEFAULT_LANGUAGE.to_string()),
        Some(l) if is_valid_language(l) => Ok(l.to_string()),
        Some(_) => Err(ApiError::from_code(
            ErrorCode::InvalidLanguage,
            "language must be a short tag such as en or hi",
        )),
    }
}

// ── Public ──────────────────────────────────────────────────────────────

#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct NoticesQuery {
    pub language: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct NoticesResponse {
    pub language: String,
    pub notices: Vec<ConsentNotice>,
}

/// GET /legal/notices
#[utoipa::path(
    get,
    path = "/legal/notices",
    tag = "Account",
    params(NoticesQuery),
    operation_id = "list_public_notices",
    responses(
        (status = 200, description = "The current notices in the language", body = NoticesResponse),
        (status = 400, description = "Unsupported language", body = crate::openapi::ErrorBody),
        (status = 429, description = "Too many requests", body = crate::openapi::ErrorBody)
    )
)]
pub async fn list_public_notices(
    State(state): State<AppState>,
    Query(query): Query<NoticesQuery>,
) -> Result<Json<NoticesResponse>, ApiError> {
    let language = language_or_default(query.language.as_deref())?;
    let notices = state
        .storage
        .privacy_consents()
        .current_notices(&language)
        .await?;
    Ok(Json(NoticesResponse { language, notices }))
}

// ── The caller's own consents ───────────────────────────────────────────

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ConsentsResponse {
    pub consents: Vec<Consent>,
}

/// GET /account/consents
#[utoipa::path(
    get,
    path = "/account/consents",
    tag = "Account",
    operation_id = "list_consents",
    responses(
        (status = 200, description = "Success", body = ConsentsResponse),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn list_consents(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
) -> Result<Json<ConsentsResponse>, ApiError> {
    let consents = state
        .storage
        .privacy_consents()
        .list_for_user(user_id)
        .await?;
    Ok(Json(ConsentsResponse { consents }))
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct GrantConsentRequest {
    pub purpose: String,
    pub language: Option<String>,
    pub channel: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct GrantConsentResponse {
    pub consent: Consent,
    /// False when the same notice was already granted and nothing was written.
    pub created: bool,
}

/// POST /account/consents
#[utoipa::path(
    post,
    path = "/account/consents",
    tag = "Account",
    operation_id = "grant_consent",
    request_body = GrantConsentRequest,
    responses(
        (status = 200, description = "Success", body = GrantConsentResponse),
        (status = 201, description = "Success", body = GrantConsentResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 409, description = "Conflict", body = crate::openapi::ErrorBody),
        (status = 422, description = "Unprocessable", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn grant_consent(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    headers: HeaderMap,
    Json(req): Json<GrantConsentRequest>,
) -> Result<(StatusCode, Json<GrantConsentResponse>), ApiError> {
    check_purpose(&req.purpose)?;
    // A bound session accepts the terms and nothing else: marketing, research and the other
    // purposes are the person's own choice, outside this organization.
    if req.purpose != TERMS_PURPOSE {
        crate::sso_binding::refuse_current_if_bound()?;
    }
    let language = language_or_default(req.language.as_deref())?;
    let channel = ConsentChannel::parse(&req.channel)
        .filter(|c| c.is_self_service())
        .ok_or_else(|| {
            ApiError::from_code(ErrorCode::InvalidChannel, "channel must be web or mobile")
        })?;

    let user = state
        .storage
        .users()
        .get(user_id)
        .await?
        .ok_or(ApiError::from_code(
            ErrorCode::SessionUserNotFound,
            "The account for this session no longer exists",
        ))?;
    let store = state.storage.privacy_consents();
    let notice =
        store
            .current_notice(&req.purpose, &language)
            .await?
            .ok_or(ApiError::from_code(
                ErrorCode::ConsentNoticeNotFound,
                "There is no notice for this purpose",
            ))?;

    let outcome = store
        .grant(&NewConsent {
            user_id,
            purpose: req.purpose.clone(),
            notice_id: notice.id,
            channel,
            evidence: evidence(&headers),
            guardian_user_id: if user.is_minor {
                user.guardian_user_id
            } else {
                None
            },
        })
        .await
        .map_err(|e| match e {
            CommonError::Validation(m) if m == GUARDIAN_REQUIRED => ApiError::from_code(
                ErrorCode::GuardianRequired,
                "A parent or guardian must be linked to this account before it can consent",
            ),
            CommonError::Validation(m) if m == NOTICE_NOT_CURRENT => ApiError::from_code(
                ErrorCode::ConsentNoticeChanged,
                "The notice was replaced; read the current one and try again",
            ),
            other => ApiError::from(other),
        })?;

    let (status, created, consent) = match outcome {
        GrantOutcome::Granted(c) => (StatusCode::CREATED, true, c),
        GrantOutcome::AlreadyGranted(c) => (StatusCode::OK, false, c),
    };
    if created && consent.purpose == TERMS_PURPOSE {
        stamp_terms_acceptance(&state, user, consent.granted_at).await;
    }
    if created {
        let event = AuditEvent::new(key::CONSENT_GRANTED)
            .actor(AuditActor::user(user_id))
            .target(AuditTarget::new("consent", consent.id))
            .context_from(None, None, request_id(&headers).as_deref())
            .metadata(json!({
                "purpose": consent.purpose,
                "notice_id": consent.notice_id,
                "notice_version": consent.notice_version,
                "language": consent.notice_language,
                "channel": consent.channel,
                "guardian_user_id": consent.guardian_user_id,
            }));
        record_event(&state, event).await;
    }
    Ok((status, Json(GrantConsentResponse { consent, created })))
}

/// The consent purpose whose notice is the terms of service and privacy policy.
pub const TERMS_PURPOSE: &str = "account";

/// Keep `users.accepted_terms_at` and `accepted_privacy_at` (read by exports and the admin
/// view) in step with the consent record, which stays the evidence. Logged, not returned:
/// the consent is already recorded.
async fn stamp_terms_acceptance(
    state: &AppState,
    mut user: lullaby_common::User,
    at: chrono::DateTime<chrono::Utc>,
) {
    user.accepted_terms_at = Some(at);
    user.accepted_privacy_at = Some(at);
    if let Err(e) = state.storage.users().update(&user).await {
        tracing::error!(user_id = %user.id, error = %e, "could not stamp terms acceptance");
    }
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PendingQuery {
    pub client_id: Option<String>,
    pub language: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PendingNotice {
    pub purpose: String,
    pub notice_id: Uuid,
    pub version: i32,
    pub language: String,
    pub title: Option<String>,
    pub body_url: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PendingResponse {
    /// Whether this client must show `pending` before the person continues
    /// (`sign_up.require_terms` in the sign-in experience).
    pub required: bool,
    /// Current notices the person has not accepted (today only the terms).
    pub pending: Vec<PendingNotice>,
}

/// The current terms notice (in `language`) that `user_id` has not accepted, if any.
async fn unaccepted_terms(
    state: &AppState,
    user_id: Uuid,
    language: &str,
) -> Result<Option<PendingNotice>, ApiError> {
    let store = state.storage.privacy_consents();
    let Some(notice) = store.current_notice(TERMS_PURPOSE, language).await? else {
        return Ok(None);
    };
    let accepted = store.list_for_user(user_id).await?.iter().any(|c| {
        c.purpose == TERMS_PURPOSE
            && c.withdrawn_at.is_none()
            && c.notice_version == Some(notice.version)
    });
    Ok((!accepted).then_some(PendingNotice {
        purpose: notice.purpose,
        notice_id: notice.id,
        version: notice.version,
        language: notice.language,
        title: notice.title,
        body_url: notice.body_url,
    }))
}

/// Whether `client_id` must show the current terms (`sign_up.require_terms`).
async fn client_requires_terms(state: &AppState, client_id: &str) -> Result<bool, ApiError> {
    Ok(state
        .storage
        .sign_in_experience()
        .get()
        .await?
        .sign_up
        .requires_terms(client_id))
}

/// Refuse with `terms_required` when `client_id` asks for the terms and `user_id` has not
/// accepted the current ones. Every place that mints an authorization code calls it first (a
/// source-scan test in `authorize_params_tests` keeps it so); the routes that issue tokens
/// straight to native apps do not, because terms stay the app's job there.
pub(crate) async fn require_terms_accepted(
    state: &AppState,
    user_id: Uuid,
    client_id: &str,
) -> Result<(), ApiError> {
    if !client_requires_terms(state, client_id).await? {
        return Ok(());
    }
    if unaccepted_terms(state, user_id, DEFAULT_LANGUAGE)
        .await?
        .is_some()
    {
        return Err(ApiError::from_code(
            ErrorCode::TermsRequired,
            "The current terms must be accepted first",
        ));
    }
    Ok(())
}

/// GET /account/legal/pending?client_id=&language= — whether the caller still has to accept
/// the current terms, and whether `client_id` must ask now. Apps call it after sign-up and
/// after an OAuth or SSO return, show the notice, then `POST /account/consents`.
#[utoipa::path(
    get,
    path = "/account/legal/pending",
    tag = "Account",
    operation_id = "pending_notices",
    params(PendingQuery),
    responses(
        (status = 200, description = "Success", body = PendingResponse),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn pending_notices(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    Query(query): Query<PendingQuery>,
) -> Result<Json<PendingResponse>, ApiError> {
    let language = language_or_default(query.language.as_deref())?;
    let mut pending = Vec::new();
    if let Some(notice) = unaccepted_terms(&state, user_id, &language).await? {
        pending.push(notice);
    }
    let required = match query.client_id.as_deref() {
        Some(client) => client_requires_terms(&state, client).await?,
        None => false,
    };
    Ok(Json(PendingResponse { required, pending }))
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct WithdrawConsentResponse {
    pub withdrawn: Vec<Consent>,
}

/// DELETE /account/consents/:purpose
#[utoipa::path(
    delete,
    path = "/account/consents/{purpose}",
    tag = "Account",
    operation_id = "withdraw_consent",
    params(("purpose" = String, Path)),
    responses(
        (status = 200, description = "Success", body = WithdrawConsentResponse),
        (status = 404, description = "Not found", body = crate::openapi::ErrorBody),
        (status = 401, description = "Unauthorized", body = crate::openapi::ErrorBody)
    ),
    security(("bearer" = []))
)]
pub async fn withdraw_consent(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    headers: HeaderMap,
    Path(purpose): Path<String>,
) -> Result<Json<WithdrawConsentResponse>, ApiError> {
    check_purpose(&purpose)?;
    crate::sso_binding::refuse_current_if_bound()?;
    let withdrawn = state
        .storage
        .privacy_consents()
        .withdraw(user_id, &purpose)
        .await?;
    if withdrawn.is_empty() {
        return Err(ApiError::from_code(
            ErrorCode::ConsentNotFound,
            "There is no active consent for this purpose",
        ));
    }
    let event = AuditEvent::new(key::CONSENT_WITHDRAWN)
        .actor(AuditActor::user(user_id))
        .target(AuditTarget::new("consent", withdrawn[0].id))
        .context_from(None, None, request_id(&headers).as_deref())
        .metadata(json!({
            "purpose": purpose,
            "consent_ids": withdrawn.iter().map(|c| c.id).collect::<Vec<_>>(),
        }));
    record_event(&state, event).await;
    Ok(Json(WithdrawConsentResponse { withdrawn }))
}

// ── Admin: notices ──────────────────────────────────────────────────────

#[derive(Debug, Default, Deserialize)]
pub struct AdminNoticesQuery {
    pub purpose: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AdminNoticesResponse {
    pub notices: Vec<ConsentNotice>,
}

/// GET /admin/consent-notices
pub async fn admin_list_notices(
    State(state): State<AppState>,
    Query(query): Query<AdminNoticesQuery>,
) -> Result<Json<AdminNoticesResponse>, ApiError> {
    if let Some(p) = query.purpose.as_deref() {
        check_purpose(p)?;
    }
    let notices = state
        .storage
        .privacy_consents()
        .list_notices(query.purpose.as_deref())
        .await?;
    Ok(Json(AdminNoticesResponse { notices }))
}

#[derive(Debug, Deserialize)]
pub struct PublishNoticeRequest {
    pub purpose: String,
    pub language: Option<String>,
    pub version: Option<i32>,
    pub title: Option<String>,
    /// Where the notice text is published: a path on this site or an `https://` URL.
    pub body_url: String,
    /// SHA-256 of the notice text as published, 64 hex characters.
    pub body_sha256: String,
}

/// A path on this site (`/legal/marketing`) or an `https://` URL, without whitespace or
/// control characters.
fn valid_body_url(url: &str) -> bool {
    let shape_ok = (url.starts_with('/') && !url.starts_with("//")) || url.starts_with("https://");
    shape_ok
        && url.len() <= MAX_BODY_URL_LEN
        && !url.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// POST /admin/consent-notices
pub async fn admin_publish_notice(
    State(state): State<AppState>,
    Extension(admin): Extension<Uuid>,
    headers: HeaderMap,
    Json(req): Json<PublishNoticeRequest>,
) -> Result<(StatusCode, Json<ConsentNotice>), ApiError> {
    check_purpose(&req.purpose)?;
    let language = language_or_default(req.language.as_deref())?;
    if !valid_body_url(&req.body_url) {
        return Err(ApiError::from_code(
            ErrorCode::InvalidBodyUrl,
            "body_url must be a path starting with / or an https:// URL",
        ));
    }
    let body_hash = decode_hex(&req.body_sha256)
        .filter(|h| h.len() == BODY_HASH_LEN)
        .ok_or_else(|| {
            ApiError::from_code(
                ErrorCode::InvalidBodyHash,
                "body_sha256 must be 64 hex characters",
            )
        })?;
    let title = req
        .title
        .as_deref()
        .map(sanitize::clean)
        .filter(|t| !t.is_empty());
    if title
        .as_ref()
        .is_some_and(|t| t.chars().count() > MAX_TITLE_CHARS)
    {
        return Err(ApiError::from_code(
            ErrorCode::InvalidTitle,
            "title is too long",
        ));
    }

    let notice = state
        .storage
        .privacy_consents()
        .publish_notice(&NewNotice {
            purpose: req.purpose,
            version: req.version,
            language,
            title,
            body_url: req.body_url,
            body_hash,
        })
        .await
        .map_err(|e| match e {
            CommonError::Validation(m) => ApiError::from_code(ErrorCode::NoticeConflict, m),
            other => ApiError::from(other),
        })?;

    let event = AuditEvent::new(key::CONSENT_NOTICE_PUBLISHED)
        .actor(AuditActor::admin(admin))
        .target(AuditTarget::new("consent_notice", notice.id))
        .metadata(json!({
            "purpose": notice.purpose,
            "version": notice.version,
            "language": notice.language,
        }));
    let event = super::console_audit::with_request(event, &headers);
    record_event(&state, event).await;
    Ok((StatusCode::CREATED, Json(notice)))
}

#[cfg(test)]
mod tests {
    //! In-process tests. DB-backed ones return at once when `LULLABY_TEST_DATABASE_URL` is
    //! unset; the 401/403 tests run either way. Each test publishes under its own purpose, so
    //! the seeded notices and other tests are left alone.

    use axum::http::Method;
    use lullaby_common::UserRole;
    use serde_json::{json, Value};

    use super::*;
    use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
    use crate::test_support::{app_for, request, test_database_url, test_state};

    const HASH: &str = "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";

    fn unique_purpose() -> String {
        format!("t_{}", &Uuid::new_v4().simple().to_string()[..12])
    }

    async fn publish(
        app: &axum::Router,
        admin_token: &str,
        purpose: &str,
        language: &str,
        version: Option<i32>,
    ) -> Value {
        let mut body = json!({
            "purpose": purpose, "language": language, "title": "Test notice",
            "body_url": format!("/legal/{purpose}"), "body_sha256": HASH,
        });
        if let Some(v) = version {
            body["version"] = json!(v);
        }
        let res = authed(
            app,
            Method::POST,
            "/admin/consent-notices",
            admin_token,
            Some(&body),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        res.json()
    }

    /// Delete the test users (their consents cascade). The test notices stay: the api crate has
    /// no raw SQL access and each test publishes under its own purpose, so they are harmless.
    async fn cleanup(state: &AppState, users: &[Uuid]) {
        for u in users {
            let _ = state.storage.users().delete(*u).await;
        }
    }

    /// Audit events with this key whose actor id is `actor` (or any actor when `None`) and
    /// that name `target` (any when `None`).
    async fn events(
        state: &AppState,
        key: &str,
        actor: Option<Uuid>,
        target: Option<Uuid>,
    ) -> Vec<lullaby_common::audit::StoredAuditEvent> {
        state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                key_prefix: Some(key.to_string()),
                actor_id: actor.map(|a| a.to_string()),
                target_id: target.map(|t| t.to_string()),
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }

    #[test]
    fn body_urls_are_paths_or_https() {
        for ok in [
            "/legal/account",
            "https://lullaby.example/legal/a",
            "/a?b=c",
        ] {
            assert!(valid_body_url(ok), "{ok}");
        }
        for bad in [
            "",
            "legal/a",
            "//evil.example/x",
            "http://x.example/a",
            "javascript:alert(1)",
            "/a b",
            "/a\nb",
            &format!("/{}", "a".repeat(600)),
        ] {
            assert!(!valid_body_url(bad), "{bad}");
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn endpoints_need_the_right_bearer() {
        let app = app_for(test_state().await).await;
        let purpose_uri = "/account/consents/marketing".to_string();
        let account = [
            (Method::GET, "/account/consents".to_string()),
            (Method::POST, "/account/consents".to_string()),
            (Method::DELETE, purpose_uri),
        ];
        let admin = [
            (Method::GET, "/admin/consent-notices".to_string()),
            (Method::POST, "/admin/consent-notices".to_string()),
        ];
        for (method, uri) in account.iter().chain(admin.iter()) {
            let res = request(&app, method.clone(), uri).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
            let res = authed(&app, method.clone(), uri, "not-a-jwt", None).await;
            assert_eq!(
                res.status,
                StatusCode::UNAUTHORIZED,
                "{method} {uri} bad token"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn public_notices_route_needs_no_bearer() {
        // Without a database the handler answers 500, which still proves the route exists and
        // is not behind auth.
        let app = app_for(test_state().await).await;
        let res = request(&app, Method::GET, "/legal/notices").await;
        assert_ne!(res.status, StatusCode::UNAUTHORIZED);
        assert_ne!(res.status, StatusCode::NOT_FOUND);
        assert_ne!(res.status, StatusCode::METHOD_NOT_ALLOWED);
        let res = request(&app, Method::GET, "/legal/notices?language=%20bad").await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn public_notices_list_current_notices_with_fallback() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let purpose = unique_purpose();
        let en = publish(&app, &token, &purpose, "en", None).await;
        let hi = publish(&app, &token, &purpose, "hi", Some(1)).await;
        assert_eq!(en["version"], 1);
        assert_eq!(en["body_hash"], HASH);

        let find = |body: &Value| -> Vec<Value> {
            body["notices"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|n| n["purpose"] == purpose.as_str())
                .collect()
        };
        for (lang, want) in [("hi", &hi), ("en", &en), ("ta", &en)] {
            let res = request(
                &app,
                Method::GET,
                &format!("/legal/notices?language={lang}"),
            )
            .await;
            assert_eq!(res.status, StatusCode::OK);
            let got = find(&res.json());
            assert_eq!(got.len(), 1, "{lang}");
            assert_eq!(got[0]["id"], want["id"], "{lang}");
        }
        // The default language and the seeded purposes are there too.
        let res = request(&app, Method::GET, "/legal/notices").await;
        let body: Value = res.json();
        assert_eq!(body["language"], "en");
        for p in ["account", "marketing"] {
            assert!(
                body["notices"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|n| n["purpose"] == p),
                "{p}"
            );
        }
        cleanup(&state, &[admin.id]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn grant_list_withdraw_round_trip_with_audit() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;
        let purpose = unique_purpose();
        let notice = publish(&app, &admin_token, &purpose, "en", None).await;

        let grant = json!({"purpose": purpose, "channel": "mobile"});
        let res = authed(
            &app,
            Method::POST,
            "/account/consents",
            &token,
            Some(&grant),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let body: Value = res.json();
        assert_eq!(body["created"], true);
        let consent = &body["consent"];
        assert_eq!(consent["purpose"], purpose.as_str());
        assert_eq!(consent["notice_id"], notice["id"]);
        assert_eq!(consent["notice_version"], 1);
        assert_eq!(consent["channel"], "mobile");
        assert!(consent["withdrawn_at"].is_null());
        let consent_id = consent["id"].as_str().unwrap().to_string();
        // Evidence: request id and hashes, never the raw user agent.
        let ev = &consent["evidence"];
        assert!(ev["request_id"].is_string(), "{ev}");

        // Same notice again: 200, not created.
        let res = authed(
            &app,
            Method::POST,
            "/account/consents",
            &token,
            Some(&grant),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
        assert_eq!(res.json()["created"], false);
        assert_eq!(res.json()["consent"]["id"], consent_id.as_str());

        let res = authed(&app, Method::GET, "/account/consents", &token, None).await;
        assert_eq!(res.status, StatusCode::OK);
        let listed = res.json()["consents"].as_array().cloned().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["id"], consent_id.as_str());

        // Withdraw, then withdrawing again is a 404.
        let uri = format!("/account/consents/{purpose}");
        let res = authed(&app, Method::DELETE, &uri, &token, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let withdrawn = res.json()["withdrawn"].as_array().cloned().unwrap();
        assert_eq!(withdrawn.len(), 1);
        assert!(withdrawn[0]["withdrawn_at"].is_string());
        let res = authed(&app, Method::DELETE, &uri, &token, None).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        assert!(!state
            .storage
            .privacy_consents()
            .is_granted(user.id, &purpose)
            .await
            .unwrap());
        let res = authed(&app, Method::GET, "/account/consents", &token, None).await;
        let listed = res.json()["consents"].as_array().cloned().unwrap();
        assert_eq!(listed.len(), 1, "history kept");
        assert!(listed[0]["withdrawn_at"].is_string());

        // Audit trail: granted once (not for the repeat), withdrawn once, notice published.
        let granted = events(&state, key::CONSENT_GRANTED, Some(user.id), None).await;
        assert_eq!(granted.len(), 1);
        assert_eq!(
            granted[0].metadata.as_ref().unwrap()["purpose"],
            purpose.as_str()
        );
        assert_eq!(granted[0].actor.as_ref().unwrap().id, user.id.to_string());
        assert_eq!(
            events(&state, key::CONSENT_WITHDRAWN, Some(user.id), None)
                .await
                .len(),
            1
        );
        let published = events(&state, key::CONSENT_NOTICE_PUBLISHED, Some(admin.id), None).await;
        assert!(published
            .iter()
            .any(|e| e.metadata.as_ref().unwrap()["purpose"] == purpose.as_str()));

        cleanup(&state, &[user.id, admin.id]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn accepting_the_terms_clears_pending_and_stamps_the_user() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;

        // The seeded `account` notice is pending for a new account; an unlisted client is not
        // required to ask.
        let res = authed(
            &app,
            Method::GET,
            "/account/legal/pending?client_id=lullaby-test-unlisted",
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["required"], json!(false));
        assert_eq!(body["pending"][0]["purpose"], json!(TERMS_PURPOSE));

        let res = authed(
            &app,
            Method::POST,
            "/account/consents",
            &token,
            Some(&json!({"purpose": TERMS_PURPOSE, "channel": "web"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());

        let res = authed(&app, Method::GET, "/account/legal/pending", &token, None).await;
        assert_eq!(res.json()["pending"], json!([]), "{}", res.text());
        let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
        assert!(stored.accepted_terms_at.is_some());
        assert_eq!(stored.accepted_terms_at, stored.accepted_privacy_at);

        // Withdrawing makes the terms pending again.
        let res = authed(
            &app,
            Method::DELETE,
            &format!("/account/consents/{TERMS_PURPOSE}"),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = authed(&app, Method::GET, "/account/legal/pending", &token, None).await;
        assert_eq!(res.json()["pending"][0]["purpose"], json!(TERMS_PURPOSE));
        cleanup(&state, &[user.id]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn grant_validates_input_and_needs_a_notice() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (user, token) = user_with_token(&state, UserRole::User).await;
        let post = |body: Value| {
            let app = app.clone();
            let token = token.clone();
            async move { authed(&app, Method::POST, "/account/consents", &token, Some(&body)).await }
        };
        assert_eq!(
            post(json!({"purpose": "Bad Purpose", "channel": "web"}))
                .await
                .status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            post(json!({"purpose": "marketing", "channel": "sms"}))
                .await
                .status,
            StatusCode::BAD_REQUEST
        );
        // A user cannot claim a staff or import channel.
        for channel in ["admin", "import"] {
            assert_eq!(
                post(json!({"purpose": "marketing", "channel": channel}))
                    .await
                    .status,
                StatusCode::BAD_REQUEST,
                "{channel}"
            );
        }
        assert_eq!(
            post(json!({"purpose": "marketing", "channel": "web", "language": "x y"}))
                .await
                .status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            post(json!({"purpose": unique_purpose(), "channel": "web"}))
                .await
                .status,
            StatusCode::NOT_FOUND,
            "no notice published for the purpose"
        );
        // The seeded notice is enough for a real grant, in a language that falls back to en.
        let res = post(json!({"purpose": "marketing", "channel": "web", "language": "ta"})).await;
        assert!(res.status == StatusCode::CREATED, "{}", res.text());
        assert_eq!(res.json()["consent"]["notice_language"], "en");
        cleanup(&state, &[user.id]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn minor_needs_a_guardian_and_it_is_recorded() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;
        let (child, child_token) = user_with_token(&state, UserRole::User).await;
        let (parent, _) = user_with_token(&state, UserRole::User).await;
        let purpose = unique_purpose();
        publish(&app, &admin_token, &purpose, "en", None).await;
        let grant = json!({"purpose": purpose, "channel": "web"});
        let minor_uri = format!("/admin/users/{}/minor", child.id);

        // Flag without guardian: consent refused.
        let res = authed(
            &app,
            Method::PUT,
            &minor_uri,
            &admin_token,
            Some(&json!({"is_minor": true})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["is_minor"], true);
        let res = authed(
            &app,
            Method::POST,
            "/account/consents",
            &child_token,
            Some(&grant),
        )
        .await;
        assert_eq!(
            res.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{}",
            res.text()
        );

        // Bad guardians: self, unknown, and a guardian on a non-minor.
        for body in [
            json!({"is_minor": true, "guardian_user_id": child.id}),
            json!({"is_minor": true, "guardian_user_id": Uuid::new_v4()}),
            json!({"is_minor": false, "guardian_user_id": parent.id}),
        ] {
            let res = authed(&app, Method::PUT, &minor_uri, &admin_token, Some(&body)).await;
            assert!(res.status.is_client_error(), "{body}: {}", res.status);
        }
        // A non-admin cannot set it.
        let res = authed(
            &app,
            Method::PUT,
            &minor_uri,
            &child_token,
            Some(&json!({"is_minor": false})),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);

        let body = json!({"is_minor": true, "guardian_user_id": parent.id});
        let res = authed(&app, Method::PUT, &minor_uri, &admin_token, Some(&body)).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = authed(
            &app,
            Method::POST,
            "/account/consents",
            &child_token,
            Some(&grant),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        assert_eq!(
            res.json()["consent"]["guardian_user_id"],
            parent.id.to_string()
        );

        // The change is audited, against the child.
        let events = events(&state, key::USER_MINOR_UPDATED, None, Some(child.id)).await;
        assert!(!events.is_empty());
        assert_eq!(events[0].actor.as_ref().unwrap().id, admin.id.to_string());

        let res = authed(
            &app,
            Method::PUT,
            "/admin/users/not-a-uuid/minor",
            &admin_token,
            Some(&json!({"is_minor": true})),
        )
        .await;
        assert!(res.status.is_client_error());
        cleanup(&state, &[child.id, parent.id, admin.id]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn publishing_a_new_version_retires_the_old_one() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (admin, token) = user_with_token(&state, UserRole::Admin).await;
        let (user, user_token) = user_with_token(&state, UserRole::User).await;
        let purpose = unique_purpose();
        let v1 = publish(&app, &token, &purpose, "en", None).await;
        let v2 = publish(&app, &token, &purpose, "en", None).await;
        assert_eq!(v2["version"], 2);
        let res = authed(
            &app,
            Method::GET,
            &format!("/admin/consent-notices?purpose={purpose}"),
            &token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
        let all = res.json()["notices"].as_array().cloned().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0]["id"], v2["id"]);
        assert!(all[0]["retired_at"].is_null());
        assert_eq!(all[1]["id"], v1["id"]);
        assert!(all[1]["retired_at"].is_string());

        // Bad requests: wrong hash length, bad URL, unknown version, a non-admin.
        for body in [
            json!({"purpose": purpose, "body_url": "/legal/x", "body_sha256": "abcd"}),
            json!({"purpose": purpose, "body_url": "http://x.example/a", "body_sha256": HASH}),
            json!({"purpose": "Bad", "body_url": "/legal/x", "body_sha256": HASH}),
        ] {
            let res = authed(
                &app,
                Method::POST,
                "/admin/consent-notices",
                &token,
                Some(&body),
            )
            .await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{body}");
        }
        let body =
            json!({"purpose": purpose, "version": 9, "body_url": "/legal/x", "body_sha256": HASH});
        let res = authed(
            &app,
            Method::POST,
            "/admin/consent-notices",
            &token,
            Some(&body),
        )
        .await;
        assert_eq!(res.status, StatusCode::CONFLICT);
        let res = authed(
            &app,
            Method::POST,
            "/admin/consent-notices",
            &user_token,
            Some(&body),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        cleanup(&state, &[admin.id, user.id]).await;
    }
}
