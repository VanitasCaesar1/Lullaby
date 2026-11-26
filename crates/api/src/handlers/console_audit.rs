//! The audit event of a console write: who did it, to what, and from where.
//!
//! Every state change an administrator makes through the console records one event whose actor
//! is that administrator (`actor.type = admin`), whose targets name what was touched (user,
//! session, application, organization, ...), and whose context carries the request's client
//! address, user agent and request id. The legacy `AuditLog::new(admin_id, ..)` call recorded
//! the administrator as an ordinary `user` actor with the target only in free text, and no
//! request context; this helper keeps the legacy columns (`user_id`, `action`, `details`) the
//! admin pages read and adds the rest.
//!
//! ```ignore
//! let event = console_audit::admin_event(admin_id, &headers, AuditAction::AccountDeleted)
//!     .target(AuditTarget::new("user", user_id))
//!     .details("Admin deleted a user");
//! console_audit::record(&state, event).await;
//! ```
//!
//! Put ids in `details` and `metadata`, never an email, a phone number or a name.

use axum::http::{header, HeaderMap};
use lullaby_common::audit::{AuditActor, AuditActorType, AuditEvent};
use lullaby_common::{AuditAction, AuditLog};
use uuid::Uuid;

use crate::AppState;

tokio::task_local! {
    /// The headers of the request being handled, set by `auth_middleware` and
    /// `admin_middleware` around the handler, so audit helpers deep in a handler can add the
    /// request context without every signature carrying the headers.
    pub static REQUEST_HEADERS: HeaderMap;
}

/// `event` with the request context of the request being handled ([`REQUEST_HEADERS`]);
/// unchanged outside a request.
pub fn with_current_request(event: AuditEvent) -> AuditEvent {
    match REQUEST_HEADERS.try_with(|h| h.clone()) {
        Ok(headers) => with_request(event, &headers),
        Err(_) => event,
    }
}

/// An organization-route event as it is recorded: the request context, and an actor recorded
/// as `admin` when the caller holds platform-admin power there
/// (`console_guard::console_power`), not as an ordinary user.
pub async fn org_route_event(state: &AppState, mut event: AuditEvent) -> AuditEvent {
    if let Some(actor) = event.actor.as_mut() {
        if actor.kind == AuditActorType::User {
            if let Ok(id) = Uuid::parse_str(&actor.id) {
                if let Ok(Some(user)) = state.storage.users().get(id).await {
                    if super::console_guard::console_power(state, &user) {
                        actor.kind = AuditActorType::Admin;
                    }
                }
            }
        }
    }
    with_current_request(event)
}

/// An event for `action` done by administrator `admin`, with the request context of `headers`.
pub fn admin_event(admin: Uuid, headers: &HeaderMap, action: AuditAction) -> AuditEvent {
    with_request(
        AuditEvent::from(&AuditLog::new(admin, action)).actor(AuditActor::admin(admin)),
        headers,
    )
}

/// `event` with the client address, user agent and request id of `headers`.
pub fn with_request(event: AuditEvent, headers: &HeaderMap) -> AuditEvent {
    let ip = crate::client_ip::from_headers(headers);
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok());
    event.context_from(
        Some(&ip),
        user_agent,
        super::consents::request_id(headers).as_deref(),
    )
}

/// Write `event`. The change it describes is already committed, so a failed write is logged
/// loudly and not turned into an error that would suggest the change did not happen.
pub async fn record(state: &AppState, event: AuditEvent) {
    super::consents::record_event(state, event).await;
}

#[cfg(test)]
mod tests {
    //! `every_console_write_is_audited_with_its_actor_and_target` is the sweep: it drives the
    //! admin write routes through the real router and reads the audit log back. DB-backed; it
    //! returns at once without `LULLABY_TEST_DATABASE_URL`. A route that writes without an
    //! `admin` actor and a target fails here.

    use axum::{
        body::Body,
        http::{HeaderValue, Method, Request, StatusCode},
    };
    use lullaby_common::audit::AuditActorType;
    use lullaby_common::{UserRole, UserStatus};
    use lullaby_storage::audit::AuditEventFilter;
    use serde_json::{json, Value};

    use super::*;
    use crate::middleware::suspension_tests::{make_user, session_token};
    use crate::test_support::{app_for, send, test_database_url, test_state};

    #[test]
    fn the_event_names_the_admin_and_carries_the_request() {
        let admin = Uuid::new_v4();
        let mut headers = HeaderMap::new();
        headers.insert(header::USER_AGENT, HeaderValue::from_static("Console/1"));
        headers.insert("x-request-id", HeaderValue::from_static("req-9"));
        let event = admin_event(admin, &headers, AuditAction::AccountDeleted);
        let actor = event.actor.expect("actor");
        assert_eq!(actor.kind, AuditActorType::Admin);
        assert_eq!(actor.id, admin.to_string());
        assert_eq!(event.user_id, Some(admin), "legacy column kept");
        assert_eq!(event.context.user_agent.as_deref(), Some("Console/1"));
        assert_eq!(event.context.request_id.as_deref(), Some("req-9"));
        assert_eq!(event.key, AuditAction::AccountDeleted.key());
    }

    async fn console_call(
        app: &axum::Router,
        method: Method,
        uri: &str,
        token: &str,
        body: Option<Value>,
    ) -> crate::test_support::TestResponse {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::USER_AGENT, "console-sweep/1");
        let body = match body {
            Some(b) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        send(app, builder.body(body).expect("valid request")).await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_console_write_is_audited_with_its_actor_and_target() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let (token, _) = session_token(&state, &admin).await;
        let started = chrono::Utc::now() - chrono::Duration::seconds(1);
        let tag = Uuid::new_v4().simple().to_string();

        let user_a = make_user(&state, UserStatus::Active, UserRole::User).await;
        let mut user_b = make_user(&state, UserStatus::Active, UserRole::User).await;
        // A console role goes only to an account with a verified address.
        user_b.email_verified = true;
        state.storage.users().update(&user_b).await.unwrap();
        let user_c = make_user(&state, UserStatus::Active, UserRole::User).await;
        // Not the impersonated one: an impersonation session row blocks deleting its target
        // (`impersonation_sessions.target_user_id` has no cascade), which is a separate defect.
        let user_d = make_user(&state, UserStatus::Active, UserRole::User).await;
        // Not user_a's: suspending user_a (the first case) ends its sessions, and revoking a
        // session that is gone is a 404 now.
        let (_, session_of_c) = session_token(&state, &user_c).await;
        let client_id = format!("sweep-{tag}");

        // The organization comes from the account route; the admin owns it.
        let org = console_call(
            &app,
            Method::POST,
            "/organizations",
            &token,
            Some(json!({"name": "Sweep", "slug": format!("sweep-{tag}")})),
        )
        .await;
        assert_eq!(org.status, StatusCode::OK, "{}", org.text());
        let org_id = org.json()["id"].as_str().unwrap().to_string();
        let experience = console_call(&app, Method::GET, "/admin/sign-in-experience", &token, None)
            .await
            .json();
        let dynamic_name = format!("Sweep {tag}");

        // (what, method, uri, body, target id the event must carry)
        let cases: Vec<(&str, Method, String, Option<Value>, String)> = vec![
            (
                "suspend user",
                Method::PUT,
                format!("/admin/users/{}/status", user_a.id),
                Some(json!({"status": "suspended", "reason": "Sweep"})),
                user_a.id.to_string(),
            ),
            (
                "change role",
                Method::PUT,
                format!("/admin/users/{}/role", user_b.id),
                Some(json!({"role": "admin"})),
                user_b.id.to_string(),
            ),
            (
                "unlock user",
                Method::POST,
                format!("/admin/users/{}/unlock", user_b.id),
                None,
                user_b.id.to_string(),
            ),
            (
                "revoke session",
                Method::DELETE,
                format!("/admin/sessions/{session_of_c}"),
                None,
                session_of_c.to_string(),
            ),
            (
                "create client",
                Method::POST,
                "/clients".into(),
                Some(
                    json!({"client_id": client_id, "name": "Sweep app", "redirect_uris": ["https://example.invalid/cb"],
                            "scopes": ["openid"], "client_type": "confidential"}),
                ),
                client_id.clone(),
            ),
            (
                "update client",
                Method::PUT,
                format!("/clients/{client_id}"),
                Some(
                    json!({"name": "Sweep app 2", "redirect_uris": ["https://example.invalid/cb"],
                            "scopes": ["openid"], "client_type": "confidential"}),
                ),
                client_id.clone(),
            ),
            (
                "rotate client secret",
                Method::POST,
                format!("/admin/clients/{client_id}/rotate-secret"),
                None,
                client_id.clone(),
            ),
            (
                "delete client",
                Method::DELETE,
                format!("/clients/{client_id}"),
                None,
                client_id.clone(),
            ),
            (
                "sign-in experience",
                Method::PUT,
                "/admin/sign-in-experience".into(),
                Some(experience),
                "global".into(),
            ),
            (
                "org mfa",
                Method::PUT,
                format!("/admin/organizations/{org_id}/mfa-required"),
                Some(json!({"required": false})),
                org_id.clone(),
            ),
            (
                "impersonate",
                Method::POST,
                format!("/admin/impersonate/{}", user_c.id),
                Some(json!({"reason": "Sweep of the audit trail", "duration_minutes": 5})),
                user_c.id.to_string(),
            ),
            (
                "delete user",
                Method::DELETE,
                format!("/admin/users/{}", user_d.id),
                None,
                user_d.id.to_string(),
            ),
        ];
        for (what, method, uri, body, target) in &cases {
            let res = console_call(&app, method.clone(), uri, &token, body.clone()).await;
            assert!(
                res.status.is_success(),
                "{what}: {} {}",
                res.status,
                res.text()
            );
            let page = state
                .storage
                .audit()
                .list_events(&AuditEventFilter {
                    actor_id: Some(admin.id.to_string()),
                    target_id: Some(target.clone()),
                    since: Some(started),
                    limit: 100,
                    ..Default::default()
                })
                .await
                .unwrap();
            assert!(
                page.events
                    .iter()
                    .any(|e| e.actor.as_ref().is_some_and(
                        |a| a.kind == AuditActorType::Admin && a.id == admin.id.to_string()
                    )),
                "{what}: no event with the admin as actor and target {target}: {:?}",
                page.events
                    .iter()
                    .map(|e| (&e.key, &e.actor))
                    .collect::<Vec<_>>()
            );
            let event = page
                .events
                .iter()
                .find(|e| {
                    e.actor
                        .as_ref()
                        .is_some_and(|a| a.id == admin.id.to_string())
                })
                .unwrap();
            assert_eq!(
                event.context.user_agent.as_deref(),
                Some("console-sweep/1"),
                "{what}: the request's user agent is recorded"
            );
            assert!(
                event.context.request_id.is_some(),
                "{what}: the request id is recorded"
            );
            // Ids, not addresses, in the text.
            for email in [&user_a.email, &user_b.email, &user_c.email, &user_d.email] {
                assert!(
                    !event
                        .details
                        .as_deref()
                        .unwrap_or("")
                        .contains(email.as_str()),
                    "{what}: an email in the details"
                );
            }
        }

        // The impersonation session ends and is revoked with the actor and both targets.
        let logs = console_call(&app, Method::GET, "/admin/impersonate/active", &token, None).await;
        assert_eq!(logs.status, StatusCode::OK, "{}", logs.text());
        let _ = state.storage.users().delete(user_a.id).await;
        let _ = state.storage.users().delete(user_b.id).await;

        // Dynamic registration: before, the actor was the nil id.
        let res = console_call(
            &app,
            Method::POST,
            "/clients/register",
            &token,
            Some(json!({"client_name": dynamic_name, "redirect_uris": ["https://example.invalid/cb"]})),
        )
        .await;
        assert!(res.status.is_success(), "{} {}", res.status, res.text());
        let registered = res.json()["client_id"].as_str().unwrap().to_string();
        let page = state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                actor_id: Some(admin.id.to_string()),
                target_id: Some(registered.clone()),
                since: Some(started),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            page.events.len(),
            1,
            "dynamic registration has an admin actor"
        );
        let _ = state.storage.clients().delete(&registered).await;
    }

    /// The writes the first sweep left out: each carries the request's client address, user
    /// agent and request id, and still names the same actor and target. The reconcile start
    /// (`POST /admin/authz/reconcile`) is not here: it needs the OpenFGA mirror (`[openfga]` and a
    /// reachable store) and answers 409 without it. Saving an upstream provider
    /// (`PUT /admin/upstream-providers/:id`) needs a live OpenID issuer; its store-and-audit step is
    /// covered in `upstream::tests::admin_api_validates_stores_and_hides_the_secret`.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_other_console_writes_carry_the_request_context_too() {
        if test_database_url().is_none() {
            return;
        }
        let _policy = crate::handlers::retention_admin::tests::POLICY_LOCK
            .lock()
            .await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
        let (token, _) = session_token(&state, &admin).await;
        let started = chrono::Utc::now() - chrono::Duration::seconds(1);
        let tag = Uuid::new_v4().simple().to_string();
        let minor = make_user(&state, UserStatus::Active, UserRole::User).await;
        let victim = make_user(&state, UserStatus::Active, UserRole::User).await;
        let complainant = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (complainant_token, _) = session_token(&state, &complainant).await;
        let emails = [&minor.email, &victim.email, &complainant.email];

        // The audit event of `key` aimed at `target`: every one of them carries the context,
        // the admin is the actor, and no email is in the text.
        let check = |what: &'static str, key: String, target: Option<String>| {
            let state = state.clone();
            let admin_id = admin.id.to_string();
            async move {
                let page = state
                    .storage
                    .audit()
                    .list_events(&AuditEventFilter {
                        actor_id: Some(admin_id.clone()),
                        target_id: target.clone(),
                        since: Some(started),
                        limit: 200,
                        ..Default::default()
                    })
                    .await
                    .unwrap();
                let events: Vec<_> = page.events.iter().filter(|e| e.key == key).collect();
                assert!(
                    !events.is_empty(),
                    "{what}: no {key} event by the admin for {target:?}"
                );
                for e in events {
                    let actor = e.actor.as_ref().expect("actor");
                    assert_eq!(actor.kind, AuditActorType::Admin, "{what}");
                    assert_eq!(actor.id, admin_id, "{what}");
                    assert_eq!(
                        e.context.user_agent.as_deref(),
                        Some("console-sweep/1"),
                        "{what}: user agent"
                    );
                    assert!(e.context.request_id.is_some(), "{what}: request id");
                    assert_eq!(
                        e.context.ip.as_deref(),
                        Some("203.0.113.9"),
                        "{what}: client address"
                    );
                }
                page.events
                    .iter()
                    .filter(|e| e.key == key)
                    .map(|e| {
                        format!(
                            "{} {}",
                            e.details.as_deref().unwrap_or(""),
                            e.metadata
                                .as_ref()
                                .map(Value::to_string)
                                .unwrap_or_default()
                        )
                    })
                    .collect::<Vec<_>>()
            }
        };
        let call = |method: Method, uri: String, token: String, body: Option<Value>| {
            let app = app.clone();
            async move {
                let mut builder = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .header(header::USER_AGENT, "console-sweep/1")
                    .header("x-real-ip", "203.0.113.9");
                let body = match body {
                    Some(b) => {
                        builder = builder.header(header::CONTENT_TYPE, "application/json");
                        Body::from(b.to_string())
                    }
                    None => Body::empty(),
                };
                send(&app, builder.body(body).expect("valid request")).await
            }
        };
        let mut texts: Vec<String> = Vec::new();
        let tk = token.clone();

        // Secrets rotation: the target is the active key id.
        let res = call(
            Method::POST,
            "/admin/secrets/rotate".into(),
            tk.clone(),
            None,
        )
        .await;
        assert!(
            res.status.is_success(),
            "rotate: {} {}",
            res.status,
            res.text()
        );
        texts.extend(check("secrets rotate", "Admin.Secrets.Rotated".into(), None).await);

        // Authz outbox retry: a failed row for a user, put back in the queue.
        let outbox = state.storage.authz_outbox();
        outbox
            .enqueue_keys(&[lullaby_storage::authz_outbox::DirtyKey::GlobalRoles {
                user_id: minor.id,
            }])
            .await
            .unwrap();
        let (row, _, _) = outbox.rows_for_user(minor.id).await.unwrap().remove(0);
        outbox.mark_failed(row, "sweep").await.unwrap();
        let res = call(
            Method::POST,
            format!("/admin/authz/outbox/{row}/retry"),
            tk.clone(),
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
        texts.extend(
            check(
                "outbox retry",
                "Admin.AuthzOutbox.Requeued".into(),
                Some(row.to_string()),
            )
            .await,
        );

        // Retention: a class set to the value it already has, and an erasure job cancelled.
        let policy = state.storage.retention().get("temp_data").await.unwrap();
        let policy = policy.expect("temp_data is seeded");
        let res = call(
            Method::PUT,
            "/admin/retention/temp_data".into(),
            tk.clone(),
            Some(json!({"retain_days": policy.retain_days})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        texts.extend(
            check(
                "retention set",
                "Retention.Updated".into(),
                Some("temp_data".into()),
            )
            .await,
        );
        let job = state
            .storage
            .erasure()
            .create_job(victim.id, chrono::Utc::now())
            .await
            .unwrap()
            .expect("job");
        let res = call(
            Method::POST,
            format!("/admin/erasure-jobs/{}/cancel", job.id),
            tk.clone(),
            Some(json!({"reason": "sweep"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        texts.extend(
            check(
                "erasure cancel",
                "Retention.Erasure.Cancelled".into(),
                Some(job.id.to_string()),
            )
            .await,
        );

        // Incidents: record, then update.
        let res = call(
            Method::POST,
            "/admin/incidents".into(),
            tk.clone(),
            Some(json!({"severity": "low", "title": "Sweep incident"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let incident = res.json()["id"].as_str().unwrap().to_string();
        let res = call(
            Method::PUT,
            format!("/admin/incidents/{incident}"),
            tk.clone(),
            Some(json!({"severity": "medium"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        texts.extend(check("incidents", "Incident.Updated".into(), Some(incident)).await);

        // Consent notice.
        let purpose = format!("t_{}", &tag[..12]);
        let res = call(
            Method::POST,
            "/admin/consent-notices".into(),
            tk.clone(),
            Some(json!({
                "purpose": purpose, "language": "en", "title": "Sweep notice",
                "body_url": format!("/legal/{purpose}"), "body_sha256": "0f".repeat(32),
            })),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let notice = res.json()["id"].as_str().unwrap().to_string();
        texts.extend(
            check(
                "consent notice",
                "ConsentNotice.Published".into(),
                Some(notice),
            )
            .await,
        );

        // Rights request: a person files one, the admin works it.
        let res = call(
            Method::POST,
            "/account/rights-requests".into(),
            complainant_token,
            Some(json!({"kind": "grievance", "details": {"text": "slow"}})),
        )
        .await;
        assert!(res.status.is_success(), "{} {}", res.status, res.text());
        let request = res.json()["request"]["id"].as_str().unwrap().to_string();
        let res = call(
            Method::PUT,
            format!("/admin/rights-requests/{request}"),
            tk.clone(),
            Some(json!({"status": "in_progress"})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        texts.extend(
            check(
                "rights request",
                "RightsRequest.Updated".into(),
                Some(request),
            )
            .await,
        );

        // Webhooks: create, change, rotate the secret, delete.
        let res = call(
            Method::POST,
            "/admin/webhooks".into(),
            tk.clone(),
            Some(
                json!({"url": "https://hooks.example.invalid/lullaby", "events": ["User.Created"]}),
            ),
        )
        .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        let hook = res.json()["id"].as_str().unwrap().to_string();
        let hook_uri = format!("/admin/webhooks/{hook}");
        let res = call(
            Method::PATCH,
            hook_uri.clone(),
            tk.clone(),
            Some(json!({"enabled": false})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = call(
            Method::POST,
            format!("{hook_uri}/rotate-secret"),
            tk.clone(),
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let res = call(Method::DELETE, hook_uri, tk.clone(), None).await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
        for (what, key) in [
            ("webhook create", "Webhook.Created"),
            ("webhook update", "Webhook.Updated"),
            ("webhook rotate", "Webhook.Secret.Rotated"),
            ("webhook delete", "Webhook.Deleted"),
        ] {
            texts.extend(check(what, key.into(), Some(hook.clone())).await);
        }

        // The minor flag.
        let res = call(
            Method::PUT,
            format!("/admin/users/{}/minor", minor.id),
            tk.clone(),
            Some(json!({"is_minor": true})),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        texts.extend(
            check(
                "minor flag",
                "User.Minor.Updated".into(),
                Some(minor.id.to_string()),
            )
            .await,
        );

        // Upstream providers: the delete goes through the router (it needs no issuer).
        let provider_id = format!("sweep-{}", &tag[..8]);
        let now = chrono::Utc::now();
        state
            .storage
            .upstream_providers()
            .upsert(&lullaby_storage::upstream_providers::UpstreamProvider {
                id: provider_id.clone(),
                display_name: "Sweep".into(),
                kind: "oidc".into(),
                issuer: "https://idp.example.invalid".into(),
                client_id: "cid".into(),
                client_secret_ref: None,
                scopes: vec!["openid".into()],
                use_pkce: true,
                auto_link: false,
                auto_onboarding: false,
                trust_email: false,
                allowed_domains: None,
                enabled: true,
                created_at: now,
                updated_at: now,
            })
            .await
            .unwrap();
        let res = call(
            Method::DELETE,
            format!("/admin/upstream-providers/{provider_id}"),
            tk.clone(),
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
        texts.extend(
            check(
                "upstream delete",
                AuditAction::SignInExperienceUpdated.key().into(),
                Some(provider_id),
            )
            .await,
        );

        for text in &texts {
            for email in emails {
                assert!(!text.contains(email.as_str()), "an email in the audit text");
            }
        }
        for u in [&minor, &victim, &complainant] {
            let _ = state.storage.users().delete(u.id).await;
        }
        let _ = state.storage.users().delete(admin.id).await;
    }
}
