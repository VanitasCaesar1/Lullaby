//! The JWT template console routes (`site/content/docs/guides/developer-guide.mdx`):
//! `GET|PUT|DELETE /admin/clients/:client_id/jwt-template` and
//! `POST .../jwt-template/preview`.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`. The step-up guard is
//! on; every test makes its own client, user and organization.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use lullaby_common::{MemberRole, OAuthClient, Organization, OrganizationMember};
use lullaby_common::{User, UserRole, UserStatus};
use lullaby_core::JwtService;
use lullaby_storage::audit::AuditEventFilter;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::console_guard::{ConsolePurpose, STEP_UP_HEADER};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{app_for, send, test_database_url, test_state_with, TestResponse};
use crate::AppState;

const USER_SECRET: &str = "private-marker-4471";
const PUBLIC_VALUE: &str = "engineering-9915";

struct Fx {
    state: AppState,
    app: Router,
    admin: User,
    token: String,
    session: Uuid,
    client: String,
    /// A person with public metadata `{"department": PUBLIC_VALUE}` and a private one.
    person: User,
    org: Uuid,
}

async fn fx() -> Option<Fx> {
    test_database_url()?;
    let state = test_state_with(|c| c.security.console_step_up_required = true).await;
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
    let (token, session) = session_token(&state, &admin).await;
    let client = format!("tpl-routes-{}", Uuid::new_v4().simple());
    state
        .storage
        .clients()
        .upsert(&OAuthClient::new(
            client.clone(),
            "Template routes".into(),
            vec!["https://app.example.invalid/cb".into()],
            vec!["openid".into()],
        ))
        .await
        .unwrap();
    let person = make_user(&state, UserStatus::Active, UserRole::User).await;
    state
        .storage
        .user_admin()
        .set_metadata(
            person.id,
            Some(&json!({ "department": PUBLIC_VALUE })),
            Some(&json!({ "ssn": USER_SECRET })),
            admin.id,
        )
        .await
        .unwrap();
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Routes {tag}"), format!("rt-{tag}"), person.id);
    let orgs = state.storage.organizations();
    orgs.create_organization(&org).await.unwrap();
    orgs.add_member(&OrganizationMember::new(
        org.id,
        person.id,
        MemberRole::Admin,
    ))
    .await
    .unwrap();
    orgs.set_metadata(org.id, Some(&json!({"plan": "pro"})), None)
        .await
        .unwrap();
    Some(Fx {
        state,
        app,
        admin,
        token,
        session,
        client,
        person,
        org: org.id,
    })
}

impl Fx {
    fn uri(&self, tail: &str) -> String {
        format!("/admin/clients/{}/jwt-template{tail}", self.client)
    }

    async fn proof(&self, purpose: ConsolePurpose) -> String {
        let proof = format!("spt_{}", Uuid::new_v4());
        self.state
            .storage
            .step_up_proofs()
            .insert_step_up_proof(
                &JwtService::hash_refresh_token(&proof),
                self.admin.id,
                self.session,
                purpose.as_str(),
                Utc::now() + Duration::seconds(300),
            )
            .await
            .unwrap();
        proof
    }

    async fn call(
        &self,
        method: Method,
        uri: &str,
        proof: Option<&str>,
        body: Option<Value>,
    ) -> TestResponse {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token));
        if let Some(proof) = proof {
            builder = builder.header(STEP_UP_HEADER, proof);
        }
        let body = match body {
            Some(b) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        send(&self.app, builder.body(body).expect("request")).await
    }

    /// PUT with a fresh `ClientChange` proof.
    async fn put(&self, claims: Value, expected_version: i64) -> TestResponse {
        let proof = self.proof(ConsolePurpose::ClientChange).await;
        self.call(
            Method::PUT,
            &self.uri(""),
            Some(&proof),
            Some(json!({"claims": claims, "expected_version": expected_version})),
        )
        .await
    }

    async fn get(&self) -> Value {
        let res = self.call(Method::GET, &self.uri(""), None, None).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        res.json()
    }

    async fn preview(&self, body: Value) -> TestResponse {
        self.call(Method::POST, &self.uri("/preview"), None, Some(body))
            .await
    }

    async fn events(&self, key: &str) -> Vec<lullaby_common::audit::StoredAuditEvent> {
        self.state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some(key.to_string()),
                target_id: Some(self.client.clone()),
                limit: 50,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }

    async fn cleanup(self) {
        let _ = self
            .state
            .storage
            .organizations()
            .delete_organization(self.org)
            .await;
        let _ = self.state.storage.clients().delete(&self.client).await;
        let _ = self.state.storage.users().delete(self.person.id).await;
        let _ = self.state.storage.users().delete(self.admin.id).await;
    }
}

fn is_step_up_refusal(res: &TestResponse) -> bool {
    res.status == StatusCode::FORBIDDEN
        && res.json()
            == json!({
                "error": "step_up_required",
                "message": crate::handlers::console_guard::STEP_UP_MESSAGE,
            })
}

fn claims() -> Value {
    json!({
        "department": {"from": "user.public_metadata.department", "default": "general"},
        "plan": {"from": "org.public_metadata.plan"},
        "tier": {"literal": "gold"},
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn put_needs_client_change_step_up() {
    let Some(f) = fx().await else { return };
    let body = json!({"claims": claims(), "expected_version": 0});

    // No proof, and a proof for another purpose: refused, nothing saved.
    let res = f
        .call(Method::PUT, &f.uri(""), None, Some(body.clone()))
        .await;
    assert!(is_step_up_refusal(&res), "{}", res.text());
    let wrong = f.proof(ConsolePurpose::ClientDelete).await;
    let res = f
        .call(Method::PUT, &f.uri(""), Some(&wrong), Some(body.clone()))
        .await;
    assert!(is_step_up_refusal(&res), "{}", res.text());
    assert!(f.get().await["template"].is_null());

    // The right proof saves; the same proof twice does not.
    let proof = f.proof(ConsolePurpose::ClientChange).await;
    let res = f
        .call(Method::PUT, &f.uri(""), Some(&proof), Some(body.clone()))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["version"], 1);
    let again = f
        .call(Method::PUT, &f.uri(""), Some(&proof), Some(body))
        .await;
    assert!(is_step_up_refusal(&again), "{}", again.text());

    // DELETE carries the same proof.
    let res = f.call(Method::DELETE, &f.uri(""), None, None).await;
    assert!(is_step_up_refusal(&res), "{}", res.text());
    assert!(!f.get().await["template"].is_null());
    let proof = f.proof(ConsolePurpose::ClientChange).await;
    let res = f.call(Method::DELETE, &f.uri(""), Some(&proof), None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(f.get().await["template"].is_null());

    // The two writes are audited with the admin as actor and the client as target, and carry
    // no claim value.
    let updated = f.events("JwtTemplate.Updated").await;
    assert_eq!(updated.len(), 1);
    assert_eq!(
        updated[0].actor.as_ref().unwrap().id,
        f.admin.id.to_string()
    );
    assert_eq!(updated[0].targets[0].id, f.client);
    let deleted = f.events("JwtTemplate.Deleted").await;
    assert_eq!(deleted.len(), 1);
    assert!(!updated[0]
        .metadata
        .as_ref()
        .unwrap()
        .to_string()
        .contains("gold"));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn version_mismatch_409() {
    let Some(f) = fx().await else { return };
    let before = f.get().await;
    assert_eq!(before["version"], 0);
    assert!(before["template"].is_null());

    let first = f.put(claims(), 0).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.text());
    assert_eq!(first.json()["template"]["claims"], claims());

    // Creating again, or saving from a stale version, is 409 that says what is stored.
    for stale in [0, 2, 9] {
        let res = f.put(json!({"tier": {"literal": "x"}}), stale).await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
        let body = res.json();
        assert_eq!(body["error"], "template_version_mismatch");
        assert_eq!(body["current_version"], 1);
    }
    assert_eq!(f.get().await["template"]["claims"], claims());

    let second = f.put(json!({"tier": {"literal": "silver"}}), 1).await;
    assert_eq!(second.status, StatusCode::OK, "{}", second.text());
    assert_eq!(second.json()["version"], 2);

    // DELETE at a stale version is the same 409 and removes nothing.
    let proof = f.proof(ConsolePurpose::ClientChange).await;
    let res = f
        .call(
            Method::DELETE,
            &format!("{}?expected_version=1", f.uri("")),
            Some(&proof),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "template_version_mismatch");
    assert_eq!(f.get().await["version"], 2);
    let proof = f.proof(ConsolePurpose::ClientChange).await;
    let res = f
        .call(
            Method::DELETE,
            &format!("{}?expected_version=2", f.uri("")),
            Some(&proof),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // Deleting what is not there is a 404.
    let proof = f.proof(ConsolePurpose::ClientChange).await;
    let res = f.call(Method::DELETE, &f.uri(""), Some(&proof), None).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(res.json()["error"], "template_not_found");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_templates_and_unknown_clients_are_coded_errors() {
    let Some(f) = fx().await else { return };
    // A private source, a bad name, an unknown field: 400 template_invalid with field and reason.
    for (claims, field, reason) in [
        (
            json!({"leak": {"from": "user.private_metadata.ssn"}}),
            "claims.leak.from",
            "unknown_source",
        ),
        (json!({"Bad": {"literal": 1}}), "claims", "invalid_name"),
        (
            json!({"a": {"literal": 1, "from": "org.id"}}),
            "claims.a",
            "both_from_and_literal",
        ),
    ] {
        let res = f.put(claims, 0).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
        let body = res.json();
        assert_eq!(body["error"], "template_invalid");
        assert_eq!(
            (body["field"].as_str(), body["reason"].as_str()),
            (Some(field), Some(reason))
        );
        // The message does not echo what was sent.
        assert!(!body.to_string().contains(USER_SECRET));
    }
    // Over 4 KiB.
    let path = [
        "a".repeat(32),
        "b".repeat(32),
        "c".repeat(32),
        "d".repeat(32),
    ]
    .join(".");
    let big: serde_json::Map<String, Value> = (0..16)
        .map(|i| {
            (
                format!("{}{i:02}", "n".repeat(20)),
                json!({"from": format!("user.public_metadata.{path}"), "default": "x".repeat(128)}),
            )
        })
        .collect();
    let res = f.put(Value::Object(big), 0).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "template_too_large");
    assert!(f.get().await["template"].is_null(), "nothing was saved");

    // A body that is not the shape: no expected_version, an extra field.
    let proof = f.proof(ConsolePurpose::ClientChange).await;
    let res = f
        .call(
            Method::PUT,
            &f.uri(""),
            Some(&proof),
            Some(json!({"claims": {}})),
        )
        .await;
    assert!(res.status.is_client_error(), "{}", res.text());
    let proof = f.proof(ConsolePurpose::ClientChange).await;
    let res = f
        .call(
            Method::PUT,
            &f.uri(""),
            Some(&proof),
            Some(json!({"claims": {}, "expected_version": 0, "lifetime": 60})),
        )
        .await;
    assert!(res.status.is_client_error(), "{}", res.text());

    // No such client.
    let ghost = "/admin/clients/not-a-client/jwt-template";
    let res = f.call(Method::GET, ghost, None, None).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(res.json()["error"], "client_not_found");
    let proof = f.proof(ConsolePurpose::ClientChange).await;
    let res = f
        .call(
            Method::PUT,
            ghost,
            Some(&proof),
            Some(json!({"claims": claims(), "expected_version": 0})),
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn preview_renders_without_saving_and_audits() {
    let Some(f) = fx().await else { return };

    // No template and no draft: nothing to preview.
    let res = f.preview(json!({"user_id": f.person.id})).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(res.json()["error"], "template_not_found");

    // A draft renders for the person and their organization, and saves nothing.
    let res = f
        .preview(json!({"user_id": f.person.id, "org_id": f.org, "claims": claims()}))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["template"], "draft");
    assert_eq!(
        body["custom"],
        json!({"department": PUBLIC_VALUE, "plan": "pro", "tier": "gold"})
    );
    assert_eq!(body["custom_truncated"], false);
    assert_eq!(body["active_org"], true);
    assert!(f.get().await["template"].is_null());

    // Without an organization the org claims leave themselves out; the saved template is used
    // when there is no draft.
    f.put(claims(), 0).await;
    let res = f.preview(json!({"user_id": f.person.id})).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["template"], "saved");
    assert_eq!(
        body["custom"],
        json!({"department": PUBLIC_VALUE, "tier": "gold"})
    );
    assert_eq!(body["active_org"], false);
    assert_eq!(
        f.get().await["version"],
        1,
        "preview did not touch the version"
    );

    // An organization the person is not in is not an active one.
    let res = f
        .preview(json!({"user_id": f.person.id, "org_id": Uuid::new_v4()}))
        .await;
    assert_eq!(res.json()["active_org"], false);

    // A draft that is not valid is refused as a save would be; an unknown person is a 404.
    let res = f
        .preview(json!({"user_id": f.person.id, "claims": {"x": {"from": "user.email"}}}))
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "template_invalid");
    let res = f.preview(json!({"user_id": Uuid::new_v4()})).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(res.json()["error"], "user_not_found");

    // Neither private metadata nor an address is in any answer.
    // Every successful preview is audited with ids only (the client, the person, the
    // organization); the claim values are not in the event.
    let previews = f.events("JwtTemplate.Previewed").await;
    assert_eq!(previews.len(), 3, "the three that rendered");
    for event in &previews {
        assert_eq!(event.actor.as_ref().unwrap().id, f.admin.id.to_string());
        assert!(event.targets.iter().any(|t| t.id == f.client));
        assert!(event
            .targets
            .iter()
            .any(|t| t.id == f.person.id.to_string()));
        let text = serde_json::to_string(event).unwrap();
        assert!(!text.contains(PUBLIC_VALUE) && !text.contains(USER_SECRET));
        assert!(!text.contains(&f.person.email));
    }
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_routes_are_for_administrators() {
    let Some(f) = fx().await else { return };
    // The person has a session of their own but no console role.
    let (token, _) = session_token(&f.state, &f.person).await;
    for (method, tail, body) in [
        (Method::GET, "", None),
        (
            Method::POST,
            "/preview",
            Some(json!({"user_id": f.person.id, "claims": {}})),
        ),
    ] {
        let res = send(
            &f.app,
            Request::builder()
                .method(method)
                .uri(f.uri(tail))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.map(|b| b.to_string()).unwrap_or_default()))
                .unwrap(),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{tail}: {}", res.text());
    }
    f.cleanup().await;
}
