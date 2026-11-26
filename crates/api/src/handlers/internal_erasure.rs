//! Erasure of one identity on behalf of a machine client (migration 037,
//! `docs/src/advanced/machine-clients.md`).
//!
//! A service that holds people's data elsewhere erases an account through here rather than in
//! this database: any machine client holding the scope asks, and this service runs the same
//! `ErasureStore` code as the inactivity worker, so the rows deleted, the tombstone and the
//! proof are the same.
//!
//! - `POST /internal/users/:user_id/erase` (scope `internal:erase`): body
//!   `{reason: "user_request" | "admin", request_id?, idempotency_key}`. Answers
//!   `{proof, tombstone_id, erasure_job_id, already_erased}`. No 48-hour notice: the person
//!   asked. The same key, or a user already erased, returns the stored proof with
//!   `already_erased: true` and changes nothing. Audited as `User.Deleted` with
//!   `{reason, erasure_job_id, proof_hash, requested_via: "internal"}` (plus `request_id` when
//!   given); the actor is the client.
//! - `GET /internal/users/:user_id/erasure` (scope `internal:read`): the stored proof, or 404.
//!
//! Both sit behind `service_middleware` and the strict rate limit. Logs carry the client id and
//! the user id, never an email, phone or name.

use axum::{
    extract::{rejection::JsonRejection, Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{SecondsFormat, Utc};
use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::step_up::valid_idempotency_key;
use lullaby_storage::erasure::{ErasureReason, ExecutedErasure, RequestOutcome};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::middleware::ServiceClient;
use crate::AppState;

/// Longest `request_id` accepted.
const MAX_REQUEST_ID: usize = 128;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EraseRequest {
    /// `user_request` or `admin`.
    reason: String,
    /// The caller's own reference for the deletion request; kept in the audit event only.
    #[serde(default)]
    request_id: Option<String>,
    /// Chosen by the caller, one per deletion request; 22 to 200 printable ASCII characters.
    idempotency_key: String,
}

/// Errors of these two endpoints: `{"error": "<code>", "message": "<fixed text>"}`, plus
/// `reason` for `not_eligible`. The code is the contract; the text is for people reading logs.
#[derive(Debug)]
pub enum InternalErasureError {
    InvalidRequest(&'static str),
    UserNotFound,
    NotErased,
    NotEligible(&'static str),
    IdempotencyConflict,
    Internal,
}

impl IntoResponse for InternalErasureError {
    fn into_response(self) -> Response {
        let (status, code, message, reason) = match self {
            Self::InvalidRequest(message) => {
                (StatusCode::BAD_REQUEST, "invalid_request", message, None)
            }
            Self::UserNotFound => (
                StatusCode::NOT_FOUND,
                "user_not_found",
                "No such identity and no erasure on record",
                None,
            ),
            Self::NotErased => (
                StatusCode::NOT_FOUND,
                "not_erased",
                "This identity has no executed erasure",
                None,
            ),
            Self::NotEligible(reason) => (
                StatusCode::CONFLICT,
                "not_eligible",
                "The account cannot be erased until the reason is resolved",
                Some(reason),
            ),
            Self::IdempotencyConflict => (
                StatusCode::CONFLICT,
                "idempotency_conflict",
                "This idempotency key was used for another identity",
                None,
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "Internal error",
                None,
            ),
        };
        let mut body = json!({ "error": code, "message": message });
        if let (Some(reason), Some(map)) = (reason, body.as_object_mut()) {
            map.insert("reason".to_string(), Value::String(reason.to_string()));
        }
        (status, Json(body)).into_response()
    }
}

fn parse_user_id(raw: &str) -> Result<Uuid, InternalErasureError> {
    match Uuid::parse_str(raw) {
        Ok(id) if !id.is_nil() => Ok(id),
        _ => Err(InternalErasureError::InvalidRequest(
            "user_id must be a UUID",
        )),
    }
}

fn parse_reason(raw: &str) -> Result<ErasureReason, InternalErasureError> {
    match ErasureReason::parse(raw) {
        Some(r @ (ErasureReason::UserRequest | ErasureReason::Admin)) => Ok(r),
        _ => Err(InternalErasureError::InvalidRequest(
            "reason must be user_request or admin",
        )),
    }
}

fn storage_error(what: &'static str, e: lullaby_common::Error) -> InternalErasureError {
    tracing::error!(error = %e, step = what, "Internal erasure failed");
    InternalErasureError::Internal
}

fn proof_response(done: &ExecutedErasure) -> Value {
    json!({
        "proof": done.proof,
        "tombstone_id": done.proof.get("tombstone_id"),
        "erasure_job_id": done.job_id,
    })
}

/// POST /internal/users/:user_id/erase
pub async fn erase_user(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    Path(user_id): Path<String>,
    body: Result<Json<EraseRequest>, JsonRejection>,
) -> Result<Json<Value>, InternalErasureError> {
    let user_id = parse_user_id(&user_id)?;
    let Json(req) = body.map_err(|_| InternalErasureError::InvalidRequest("invalid body"))?;
    let reason = parse_reason(&req.reason)?;
    if !valid_idempotency_key(&req.idempotency_key) {
        return Err(InternalErasureError::InvalidRequest(
            "idempotency_key must be 22 to 200 printable ASCII characters",
        ));
    }
    if let Some(id) = &req.request_id {
        if id.is_empty() || id.len() > MAX_REQUEST_ID || !id.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(InternalErasureError::InvalidRequest(
                "request_id must be 1 to 128 printable ASCII characters",
            ));
        }
    }

    let outcome = state
        .storage
        .erasure()
        .erase_on_request(user_id, reason, &req.idempotency_key, Utc::now())
        .await
        .map_err(|e| storage_error("erase", e))?;

    match outcome {
        RequestOutcome::Erased(done) => {
            let mut metadata = json!({
                "reason": reason.as_str(),
                "erasure_job_id": done.job_id,
                "proof_hash": done.proof_hash(),
                "requested_via": "internal",
            });
            if let (Some(id), Some(map)) = (&req.request_id, metadata.as_object_mut()) {
                map.insert("request_id".to_string(), Value::String(id.clone()));
            }
            let event = AuditEvent::new(key::USER_DELETED)
                .actor(AuditActor::client(&client.0))
                .target(AuditTarget::new("user", user_id))
                .metadata(metadata);
            // The erasure is committed; a lost audit write must not turn it into an error the
            // caller would retry into `already_erased`. It is logged for the operator.
            if let Err(e) = state.storage.audit().record_event(&event).await {
                tracing::error!(
                    error = %e, client_id = %client.0, user_id = %user_id,
                    erasure_job_id = %done.job_id, "Failed to write User.Deleted audit event"
                );
            }
            tracing::info!(
                client_id = %client.0, user_id = %user_id, erasure_job_id = %done.job_id,
                reason = reason.as_str(), "Identity erased on request"
            );
            Ok(Json(with_flag(proof_response(&done), false)))
        }
        RequestOutcome::AlreadyErased(done) => {
            tracing::info!(
                client_id = %client.0, user_id = %user_id, erasure_job_id = %done.job_id,
                "Erase request for an identity already erased"
            );
            Ok(Json(with_flag(proof_response(&done), true)))
        }
        RequestOutcome::NotFound => {
            tracing::info!(client_id = %client.0, user_id = %user_id, "Erase request: no such identity");
            Err(InternalErasureError::UserNotFound)
        }
        RequestOutcome::NotEligible { reason } => {
            tracing::warn!(client_id = %client.0, user_id = %user_id, reason, "Erase request refused");
            Err(InternalErasureError::NotEligible(reason))
        }
        RequestOutcome::KeyConflict => {
            tracing::warn!(client_id = %client.0, user_id = %user_id, "Erase request: idempotency key reused for another identity");
            Err(InternalErasureError::IdempotencyConflict)
        }
    }
}

fn with_flag(mut body: Value, already_erased: bool) -> Value {
    if let Some(map) = body.as_object_mut() {
        map.insert("already_erased".to_string(), Value::Bool(already_erased));
    }
    body
}

/// GET /internal/users/:user_id/erasure
pub async fn get_erasure(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, InternalErasureError> {
    let user_id = parse_user_id(&user_id)?;
    let done = state
        .storage
        .erasure()
        .executed_for_user(user_id)
        .await
        .map_err(|e| storage_error("read erasure", e))?
        .ok_or(InternalErasureError::NotErased)?;
    tracing::info!(client_id = %client.0, user_id = %user_id, "Erasure proof read");
    let mut body = proof_response(&done);
    if let Some(map) = body.as_object_mut() {
        map.insert("reason".to_string(), json!(done.reason.as_str()));
        map.insert(
            "executed_at".to_string(),
            Value::String(
                done.executed_at
                    .to_rfc3339_opts(SecondsFormat::Micros, true),
            ),
        );
    }
    Ok(Json(body))
}

#[cfg(test)]
mod tests {
    //! The no-database tests run everywhere; the others return at once when
    //! `LULLABY_TEST_DATABASE_URL` is unset (they need the client, token and user rows).

    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
        Router,
    };
    use lullaby_common::UserRole;
    use lullaby_core::JwtService;
    use serde_json::{json, Value};
    use uuid::Uuid;

    use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
    use crate::middleware::{SCOPE_INTERNAL_ERASE, SCOPE_INTERNAL_READ};
    use crate::test_http::TEST_MACHINE_CLIENT;
    use crate::test_support::{app_for, send, test_database_url, test_state, TestResponse};
    use crate::AppState;

    const SECRET: &str = crate::test_http::TEST_MACHINE_SECRET;

    fn key() -> String {
        format!("idem-{}", Uuid::new_v4())
    }

    fn erase_uri(user: Uuid) -> String {
        format!("/internal/users/{user}/erase")
    }

    fn proof_uri(user: Uuid) -> String {
        format!("/internal/users/{user}/erasure")
    }

    /// POST /token with the client-credentials grant.
    async fn client_credentials(
        app: &Router,
        client_id: &str,
        secret: &str,
        scope: Option<&str>,
    ) -> TestResponse {
        let mut body =
            format!("grant_type=client_credentials&client_id={client_id}&client_secret={secret}");
        if let Some(scope) = scope {
            body.push_str(&format!(
                "&scope={}",
                scope.replace(' ', "+").replace(':', "%3A")
            ));
        }
        let req = Request::builder()
            .method(Method::POST)
            .uri("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .expect("valid request");
        send(app, req).await
    }

    /// The machine client fixture (`test_http::machine_client`), with the test secret.
    async fn seed_machine_client(state: &AppState) {
        let client = crate::test_http::machine_client();
        state.storage.clients().upsert(&client).await.unwrap();
        state.jwt_service.add_expected_audience(&client.id);
    }

    /// A machine client with its own scopes, for the negative tests.
    async fn seed_machine(state: &AppState, scopes: &[&str]) -> String {
        let id = format!("test-machine-{}", Uuid::new_v4());
        let client = crate::test_http::machine_client_with(&id, scopes);
        state.storage.clients().upsert(&client).await.unwrap();
        state.jwt_service.add_expected_audience(&id);
        id
    }

    async fn token_for(app: &Router, client_id: &str, scope: Option<&str>) -> String {
        let res = client_credentials(app, client_id, SECRET, scope).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        res.json()["access_token"].as_str().unwrap().to_string()
    }

    fn body(key: &str) -> Value {
        json!({ "reason": "user_request", "request_id": "req-1", "idempotency_key": key })
    }

    #[test]
    fn the_machine_client_fixture_holds_every_machine_scope_and_each_is_documented() {
        let client = crate::test_http::machine_client();
        assert_eq!(client.id, crate::test_http::TEST_MACHINE_CLIENT);
        assert!(crate::middleware::is_machine_client(&client));
        assert!(client.redirect_uris.is_empty());
        assert_eq!(client.client_type, lullaby_common::ClientType::Confidential);
        assert_eq!(
            client.scopes,
            vec![
                "internal:erase",
                "internal:read",
                "internal:step_up",
                "users:read",
                "directory:read",
                "directory:write",
                "global_roles:write",
                "api_keys:verify",
                "sign_in_links:send",
                "events:read",
            ]
        );
        // The operator guide names every scope an operator may grant.
        let guide = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/src/advanced/machine-clients.md"
        ))
        .expect("docs/src/advanced/machine-clients.md");
        for scope in crate::middleware::MACHINE_SCOPES {
            assert!(
                guide.contains(&format!("`{scope}`")),
                "{scope} is not documented"
            );
        }
        // A client that is not first-party is no machine client, whatever scopes it holds.
        let mut third_party = client.clone();
        third_party.first_party = false;
        assert!(!crate::middleware::is_machine_client(&third_party));
        // A client with a redirect URI, or without a secret, is no machine client.
        let mut web = client.clone();
        web.redirect_uris = vec!["https://example.invalid/cb".to_string()];
        assert!(!crate::middleware::is_machine_client(&web));
        let mut public = client;
        public.secret_hash = None;
        assert!(!crate::middleware::is_machine_client(&public));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn routes_reject_missing_garbage_and_user_style_bearers() {
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let user = Uuid::new_v4();
        let user_token = state
            .jwt_service
            .create_access_token(user, "someone@example.invalid", None)
            .unwrap();
        // A user token minted for a registered client, as a mobile sign-in would.
        state.jwt_service.add_expected_audience("test-native");
        let mobile_token = state
            .jwt_service
            .create_access_token_with_rbac(
                user,
                "someone@example.invalid",
                None,
                None,
                None,
                None,
                Some("test-native"),
            )
            .unwrap();
        for (method, uri) in [
            (Method::POST, erase_uri(user)),
            (Method::GET, proof_uri(user)),
        ] {
            let req_body = body(&key());
            let res = authed(&app, method.clone(), &uri, "not-a-jwt", Some(&req_body)).await;
            assert_eq!(
                res.status,
                StatusCode::UNAUTHORIZED,
                "{method} {uri} garbage"
            );
            for token in [&user_token, &mobile_token] {
                let res = authed(&app, method.clone(), &uri, token, Some(&req_body)).await;
                assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{method} {uri} user");
            }
            let req = Request::builder()
                .method(method.clone())
                .uri(&uri)
                .body(Body::empty())
                .unwrap();
            assert_eq!(send(&app, req).await.status, StatusCode::UNAUTHORIZED);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn client_credentials_issues_the_scoped_token_for_a_machine_client() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        seed_machine_client(&state).await;
        let app = app_for(state.clone()).await;

        let res = client_credentials(
            &app,
            TEST_MACHINE_CLIENT,
            SECRET,
            Some(SCOPE_INTERNAL_ERASE),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let json = res.json();
        assert_eq!(json["scope"], SCOPE_INTERNAL_ERASE);
        assert_eq!(json["token_type"], "Bearer");
        assert!(json.get("refresh_token").is_none());
        let claims = state
            .jwt_service
            .verify_access_token(json["access_token"].as_str().unwrap())
            .unwrap();
        assert_eq!(claims.aud, Some(vec![TEST_MACHINE_CLIENT.to_string()]));
        assert!(Uuid::parse_str(&claims.sub).unwrap().is_nil());

        // No scope asked: every scope the client may have.
        let res = client_credentials(&app, TEST_MACHINE_CLIENT, SECRET, None).await;
        assert_eq!(
            res.json()["scope"],
            crate::middleware::MACHINE_SCOPES.join(" ")
        );
        // A scope the client may not have, a wrong secret, a missing secret.
        let res = client_credentials(&app, TEST_MACHINE_CLIENT, SECRET, Some("openid")).await;
        assert_eq!(
            (res.status, res.json()["error"].clone()),
            (StatusCode::BAD_REQUEST, json!("invalid_scope"))
        );
        let res = client_credentials(&app, TEST_MACHINE_CLIENT, "wrong", None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn user_admin_and_unscoped_machine_tokens_are_refused() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        seed_machine_client(&state).await;
        let app = app_for(state.clone()).await;
        let (victim, _) = user_with_token(&state, UserRole::User).await;
        let (admin, admin_token) = user_with_token(&state, UserRole::Admin).await;
        let (user, user_token) = user_with_token(&state, UserRole::User).await;

        let read_only = seed_machine(&state, &[SCOPE_INTERNAL_READ]).await;
        let nothing = seed_machine(&state, &[]).await;
        let read_token = token_for(&app, &read_only, None).await;
        let empty_token = token_for(&app, &nothing, None).await;
        // The real client, asking for read only.
        let machine_read = token_for(&app, TEST_MACHINE_CLIENT, Some(SCOPE_INTERNAL_READ)).await;
        // A token for the right scope, revoked.
        let revoked = token_for(&app, TEST_MACHINE_CLIENT, Some(SCOPE_INTERNAL_ERASE)).await;
        state
            .storage
            .tokens()
            .revoke(&JwtService::hash_refresh_token(&revoked))
            .await
            .unwrap();
        // A client whose scope was withdrawn after the token was issued.
        let withdrawn = seed_machine(&state, &[SCOPE_INTERNAL_ERASE]).await;
        let withdrawn_token = token_for(&app, &withdrawn, None).await;
        let mut client = state
            .storage
            .clients()
            .get(&withdrawn)
            .await
            .unwrap()
            .unwrap();
        client.scopes.clear();
        state.storage.clients().upsert(&client).await.unwrap();

        for (who, token) in [
            ("user", &user_token),
            ("admin", &admin_token),
            ("read-only machine", &read_token),
            ("scopeless machine", &empty_token),
            ("machine read-only", &machine_read),
            ("revoked", &revoked),
            ("withdrawn scope", &withdrawn_token),
        ] {
            let res = authed(
                &app,
                Method::POST,
                &erase_uri(victim.id),
                token,
                Some(&body(&key())),
            )
            .await;
            assert_eq!(
                res.status,
                StatusCode::UNAUTHORIZED,
                "{who}: {}",
                res.text()
            );
        }
        // The read scope does not open the erase route, and the erase scope does not open the read.
        let erase_only = token_for(&app, TEST_MACHINE_CLIENT, Some(SCOPE_INTERNAL_ERASE)).await;
        let res = authed(&app, Method::GET, &proof_uri(victim.id), &erase_only, None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
        let res = authed(&app, Method::GET, &proof_uri(victim.id), &admin_token, None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
        // And the machine token is no user: the account routes refuse it.
        for uri in ["/userinfo", "/profile", "/sessions", "/admin/retention"] {
            let res = authed(&app, Method::GET, uri, &erase_only, None).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{uri}");
        }
        assert!(
            state
                .storage
                .users()
                .get(victim.id)
                .await
                .unwrap()
                .unwrap()
                .status
                == lullaby_common::UserStatus::Active
        );

        for id in [victim.id, admin.id, user.id] {
            let _ = state.storage.users().delete(id).await;
        }
        for id in [read_only, nothing, withdrawn] {
            let _ = state.storage.clients().delete(&id).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn erase_writes_the_proof_tombstone_and_audit_and_repeats_as_already_erased() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        seed_machine_client(&state).await;
        let app = app_for(state.clone()).await;
        let (target, target_token) = user_with_token(&state, UserRole::User).await;
        let token = token_for(&app, TEST_MACHINE_CLIENT, None).await;

        // Not erased yet.
        let res = authed(&app, Method::GET, &proof_uri(target.id), &token, None).await;
        assert_eq!(
            (res.status, res.json()["error"].clone()),
            (StatusCode::NOT_FOUND, json!("not_erased"))
        );

        let k = key();
        let res = authed(
            &app,
            Method::POST,
            &erase_uri(target.id),
            &token,
            Some(&body(&k)),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let first = res.json();
        assert_eq!(first["already_erased"], false);
        assert_eq!(first["tombstone_id"], json!(target.id));
        assert_eq!(first["proof"]["user_id"], json!(target.id));
        assert!(state
            .storage
            .erasure()
            .verify_proof(&first["proof"])
            .await
            .unwrap());
        // The response carries no contact data.
        assert!(!res.text().contains(&target.email));

        // The tombstone: nothing personal, status deleted; the old bearer is dead.
        let tomb = state.storage.users().get(target.id).await.unwrap().unwrap();
        assert_eq!(tomb.status, lullaby_common::UserStatus::Deleted);
        assert_ne!(tomb.email, target.email);
        let res = authed(&app, Method::GET, "/profile", &target_token, None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);

        // The audit event.
        let events = state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                key_prefix: Some("User.Deleted".into()),
                target_id: Some(target.id.to_string()),
                ..Default::default()
            })
            .await
            .unwrap()
            .events;
        assert_eq!(events.len(), 1, "exactly one User.Deleted");
        let meta = events[0].metadata.as_ref().unwrap();
        assert_eq!(meta["reason"], "user_request");
        assert_eq!(meta["requested_via"], "internal");
        assert_eq!(meta["erasure_job_id"], first["erasure_job_id"]);
        assert_eq!(meta["proof_hash"], first["proof"]["hash"]);
        assert_eq!(meta["request_id"], "req-1");
        let actor = events[0].actor.as_ref().unwrap();
        assert_eq!(actor.id, TEST_MACHINE_CLIENT);
        assert!(!serde_json::to_string(&events[0])
            .unwrap()
            .contains(&target.email));

        // Same key: the stored proof, no new audit event.
        let res = authed(
            &app,
            Method::POST,
            &erase_uri(target.id),
            &token,
            Some(&body(&k)),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
        let again = res.json();
        assert_eq!(again["already_erased"], true);
        assert_eq!(again["proof"], first["proof"]);
        assert_eq!(again["erasure_job_id"], first["erasure_job_id"]);
        // Another key for the same (tombstoned) user: also already erased.
        let res = authed(
            &app,
            Method::POST,
            &erase_uri(target.id),
            &token,
            Some(&body(&key())),
        )
        .await;
        assert_eq!(res.json()["already_erased"], true);
        // The same key for someone else is a conflict.
        let (other, _) = user_with_token(&state, UserRole::User).await;
        let res = authed(
            &app,
            Method::POST,
            &erase_uri(other.id),
            &token,
            Some(&body(&k)),
        )
        .await;
        assert_eq!(
            (res.status, res.json()["error"].clone()),
            (StatusCode::CONFLICT, json!("idempotency_conflict"))
        );
        let count = state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                key_prefix: Some("User.Deleted".into()),
                target_id: Some(target.id.to_string()),
                ..Default::default()
            })
            .await
            .unwrap()
            .events
            .len();
        assert_eq!(count, 1, "a repeat writes no second event");

        // The read endpoint returns the same proof.
        let res = authed(&app, Method::GET, &proof_uri(target.id), &token, None).await;
        assert_eq!(res.status, StatusCode::OK);
        let read = res.json();
        assert_eq!(read["proof"], first["proof"]);
        assert_eq!(read["reason"], "user_request");

        // Input checks.
        for bad in [
            json!({ "reason": "inactivity", "idempotency_key": key() }),
            json!({ "reason": "user_request", "idempotency_key": "short" }),
            json!({ "reason": "user_request" }),
            json!({ "reason": "user_request", "idempotency_key": key(), "extra": 1 }),
            json!({ "reason": "admin", "idempotency_key": key(), "request_id": "has space" }),
        ] {
            let res = authed(&app, Method::POST, &erase_uri(other.id), &token, Some(&bad)).await;
            assert_eq!(
                (res.status, res.json()["error"].clone()),
                (StatusCode::BAD_REQUEST, json!("invalid_request")),
                "{bad}"
            );
        }
        let res = authed(
            &app,
            Method::POST,
            &erase_uri(Uuid::new_v4()),
            &token,
            Some(&body(&key())),
        )
        .await;
        assert_eq!(
            (res.status, res.json()["error"].clone()),
            (StatusCode::NOT_FOUND, json!("user_not_found"))
        );
        let res = authed(
            &app,
            Method::POST,
            "/internal/users/not-a-uuid/erase",
            &token,
            Some(&body(&key())),
        )
        .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        // An administrator is refused with a reason, and left alone.
        let (admin, _) = user_with_token(&state, UserRole::Admin).await;
        let res = authed(
            &app,
            Method::POST,
            &erase_uri(admin.id),
            &token,
            Some(&body(&key())),
        )
        .await;
        let refused = res.json();
        assert_eq!(
            (
                res.status,
                refused["error"].clone(),
                refused["reason"].clone()
            ),
            (
                StatusCode::CONFLICT,
                json!("not_eligible"),
                json!("admin_account")
            )
        );

        for id in [target.id, other.id, admin.id] {
            let _ = state.storage.users().delete(id).await;
        }
    }
}
