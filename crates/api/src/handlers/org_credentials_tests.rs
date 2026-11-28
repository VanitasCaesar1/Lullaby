//! Organization API keys, machine apps and the developer scope registry through the real router:
//! who may manage them, the step-up proof, the one-time secret,
//! archive and suspension, the limits, and the audit trail.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`. The step-up guard is
//! on in every state these tests build.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use lullaby_common::audit::StoredAuditEvent;
use lullaby_common::{MemberRole, Organization, OrganizationMember, User, UserRole, UserStatus};
use lullaby_core::api_key::{self, SecretKind};
use lullaby_storage::audit::AuditEventFilter;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::console_guard::STEP_UP_HEADER;
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    app_for, bound_sessions, mint_step_up_proof, send, test_database_url, test_state_with,
    TestResponse,
};
use crate::AppState;

const PURPOSE: &str = "org_credential_create";

struct Person {
    user: User,
    token: String,
    session: Uuid,
}

struct Fx {
    state: AppState,
    app: Router,
    org: Uuid,
    parent: Uuid,
    owner: Person,
    admin: Person,
    member: Person,
    parent_admin: Person,
    platform: Person,
    outsider: Person,
    orgs: Vec<Uuid>,
    users: Vec<Uuid>,
}

async fn person(state: &AppState, role: UserRole) -> Person {
    let user = make_user(state, UserStatus::Active, role).await;
    let (token, session) = session_token(state, &user).await;
    Person {
        user,
        token,
        session,
    }
}

async fn fx() -> Option<Fx> {
    test_database_url()?;
    let state = test_state_with(|c| c.security.console_step_up_required = true).await;
    let app = app_for(state.clone()).await;
    let owner = person(&state, UserRole::User).await;
    let admin = person(&state, UserRole::User).await;
    let member = person(&state, UserRole::User).await;
    let parent_admin = person(&state, UserRole::User).await;
    let platform = person(&state, UserRole::SuperAdmin).await;
    let outsider = person(&state, UserRole::User).await;
    let tag = Uuid::new_v4().simple().to_string();
    let orgs = state.storage.organizations();
    let org = Organization::new(format!("Cred {tag}"), format!("cred-{tag}"), owner.user.id);
    orgs.create_organization(&org).await.unwrap();
    let child = Organization::new(
        format!("Cred child {tag}"),
        format!("credc-{tag}"),
        owner.user.id,
    );
    let child = orgs.create_child(org.id, &child).await.unwrap();
    for (in_org, who, role) in [
        (child.id, &owner, MemberRole::Owner),
        (child.id, &admin, MemberRole::Admin),
        (child.id, &member, MemberRole::Member),
        // The parent's admin has the scope on the parent, and inherits it on the child.
        (org.id, &parent_admin, MemberRole::Admin),
    ] {
        orgs.add_member(&OrganizationMember::new(in_org, who.user.id, role))
            .await
            .unwrap();
    }
    let users = [&owner, &admin, &member, &parent_admin, &platform, &outsider]
        .iter()
        .map(|p| p.user.id)
        .collect();
    Some(Fx {
        state,
        app,
        // Every credential route is exercised on the child: the parent exists to prove that
        // inheriting a scope is not enough.
        org: child.id,
        parent: org.id,
        owner,
        admin,
        member,
        parent_admin,
        platform,
        outsider,
        orgs: vec![child.id, org.id],
        users,
    })
}

impl Fx {
    async fn cleanup(self) {
        let orgs = self.state.storage.organizations();
        for id in &self.orgs {
            let _ = orgs.delete_organization(*id).await;
        }
        for id in &self.users {
            let _ = self.state.storage.users().delete(*id).await;
        }
    }

    fn uri(&self, tail: &str) -> String {
        format!("/organizations/{}{tail}", self.org)
    }

    async fn call(
        &self,
        who: &Person,
        method: Method,
        tail: &str,
        proof: Option<&str>,
        body: Option<Value>,
    ) -> TestResponse {
        call(&self.app, &who.token, method, &self.uri(tail), proof, body).await
    }

    async fn proof(&self, who: &Person) -> String {
        mint_step_up_proof(
            &self.state,
            who.user.id,
            who.session,
            PURPOSE,
            Some("totp"),
            None,
        )
        .await
    }

    /// Create an API key as `who` with a fresh proof.
    async fn key(&self, who: &Person, name: &str) -> Value {
        let proof = self.proof(who).await;
        let res = self
            .call(
                who,
                Method::POST,
                "/api-keys",
                Some(&proof),
                Some(json!({"name": name, "scopes": ["events:read"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        res.json()
    }

    /// Create a machine app as `who` with a fresh proof.
    async fn machine_app(&self, who: &Person, name: &str) -> Value {
        let proof = self.proof(who).await;
        let res = self
            .call(
                who,
                Method::POST,
                "/machine-apps",
                Some(&proof),
                Some(json!({"name": name, "scopes": ["events:read", "org:members:read"]})),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        res.json()
    }

    async fn credential(&self, who: &Person, client_id: &str) -> Value {
        let proof = self.proof(who).await;
        let res = self
            .call(
                who,
                Method::POST,
                &format!("/machine-apps/{client_id}/credentials"),
                Some(&proof),
                Some(json!({})),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        res.json()
    }

    async fn events(&self, prefix: &str) -> Vec<StoredAuditEvent> {
        self.state
            .storage
            .audit()
            .list_events(&AuditEventFilter {
                key_prefix: Some(prefix.to_string()),
                organization_id: Some(self.org),
                limit: 200,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }
}

async fn call(
    app: &Router,
    token: &str,
    method: Method,
    uri: &str,
    proof: Option<&str>,
    body: Option<Value>,
) -> TestResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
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
    send(app, builder.body(body).expect("valid request")).await
}

fn code(res: &TestResponse) -> String {
    res.json()["error"].as_str().unwrap_or_default().to_string()
}

/// Every credential route as (method, tail, body), for the access tests. `key`, `app` and
/// `cred` are ids that exist.
fn all_routes(key: &str, app: &str, cred: &str) -> Vec<(Method, String, Option<Value>)> {
    vec![
        (Method::GET, "/api-keys".into(), None),
        (
            Method::POST,
            "/api-keys".into(),
            Some(json!({"name": "x", "scopes": ["events:read"]})),
        ),
        (Method::DELETE, format!("/api-keys/{key}"), None),
        (Method::GET, "/developer/scopes".into(), None),
        (Method::GET, "/machine-apps".into(), None),
        (
            Method::POST,
            "/machine-apps".into(),
            Some(json!({"name": "x", "scopes": ["events:read"]})),
        ),
        (
            Method::PATCH,
            format!("/machine-apps/{app}"),
            Some(json!({"name": "y"})),
        ),
        (Method::DELETE, format!("/machine-apps/{app}"), None),
        (
            Method::POST,
            format!("/machine-apps/{app}/credentials"),
            Some(json!({})),
        ),
        (
            Method::DELETE,
            format!("/machine-apps/{app}/credentials/{cred}"),
            None,
        ),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn non_admin_member_403() {
    let Some(f) = fx().await else { return };
    let key = f.key(&f.owner, "ci").await["api_key"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let app = f.machine_app(&f.owner, "feed").await;
    let client_id = app["machine_app"]["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let cred = f.credential(&f.owner, &client_id).await["credential"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    // An ordinary member and a stranger are refused everywhere, with the same answer, so the
    // answer does not say whether the organization or the key exists.
    for who in [&f.member, &f.outsider] {
        let proof = f.proof(who).await;
        for (method, tail, body) in all_routes(&key, &client_id, &cred) {
            let res = f.call(who, method.clone(), &tail, Some(&proof), body).await;
            assert_eq!(
                res.status,
                StatusCode::FORBIDDEN,
                "{method} {tail}: {}",
                res.text()
            );
            assert_eq!(code(&res), "insufficient_organization_scope");
        }
    }
    // Nothing changed.
    assert!(f.events("MachineApp.Updated").await.is_empty());
    let listed = f.call(&f.owner, Method::GET, "/api-keys", None, None).await;
    assert!(listed.json()["api_keys"][0]["revoked_at"].is_null());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn parent_org_admin_403() {
    let Some(f) = fx().await else { return };
    // The parent's admin holds the scope on the parent and inherits it on the child, but
    // credentials need a seat held directly.
    let inherited = f
        .state
        .storage
        .organizations()
        .effective_scopes(f.org, f.parent_admin.user.id)
        .await
        .unwrap();
    assert!(inherited.iter().any(|s| s == "org:credentials:write"));
    let key = f.key(&f.owner, "ci").await["api_key"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let proof = f.proof(&f.parent_admin).await;
    for (method, tail, body) in all_routes(&key, "m2m_x", "x") {
        let res = f
            .call(&f.parent_admin, method.clone(), &tail, Some(&proof), body)
            .await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "{method} {tail}: {}",
            res.text()
        );
    }
    // The direct admin is not refused.
    let ok = f.call(&f.admin, Method::GET, "/api-keys", None, None).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.text());
    // The parent's admin can manage the parent's own credentials.
    let res = call(
        &f.app,
        &f.parent_admin.token,
        Method::GET,
        &format!("/organizations/{}/api-keys", f.parent),
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn platform_admin_can_revoke_not_create() {
    let Some(f) = fx().await else { return };
    let key = f.key(&f.owner, "ci").await["api_key"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let app = f.machine_app(&f.owner, "feed").await;
    let client_id = app["machine_app"]["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let cred = f.credential(&f.owner, &client_id).await["credential"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let p = &f.platform;

    // May list.
    for tail in ["/api-keys", "/machine-apps", "/developer/scopes"] {
        let res = f.call(p, Method::GET, tail, None, None).await;
        assert_eq!(res.status, StatusCode::OK, "{tail}: {}", res.text());
    }
    // May not create or rotate, even with a proof.
    let proof = f.proof(p).await;
    for (method, tail, body) in [
        (
            Method::POST,
            "/api-keys".to_string(),
            json!({"name": "x", "scopes": ["events:read"]}),
        ),
        (
            Method::POST,
            "/machine-apps".to_string(),
            json!({"name": "x", "scopes": ["events:read"]}),
        ),
        (
            Method::POST,
            format!("/machine-apps/{client_id}/credentials"),
            json!({}),
        ),
        // Nor widen, rename or re-enable an app.
        (
            Method::PATCH,
            format!("/machine-apps/{client_id}"),
            json!({"scopes": ["events:read"]}),
        ),
        (
            Method::PATCH,
            format!("/machine-apps/{client_id}"),
            json!({"name": "renamed"}),
        ),
        (
            Method::PATCH,
            format!("/machine-apps/{client_id}"),
            json!({"disabled": false}),
        ),
    ] {
        let res = f
            .call(p, method.clone(), &tail, Some(&proof), Some(body))
            .await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "{method} {tail}: {}",
            res.text()
        );
    }
    // May revoke and disable, without a proof.
    let res = f
        .call(p, Method::DELETE, &format!("/api-keys/{key}"), None, None)
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = f
        .call(
            p,
            Method::DELETE,
            &format!("/machine-apps/{client_id}/credentials/{cred}"),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = f
        .call(
            p,
            Method::PATCH,
            &format!("/machine-apps/{client_id}"),
            None,
            Some(json!({"disabled": true})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = f
        .call(
            p,
            Method::DELETE,
            &format!("/machine-apps/{client_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());

    // The audit trail says an administrator did it.
    let revoked = f.events("ApiKey.Revoked").await;
    assert_eq!(revoked.len(), 1);
    assert_eq!(
        revoked[0].actor.as_ref().unwrap().kind,
        lullaby_common::audit::AuditActorType::Admin
    );
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn create_needs_org_credential_create_step_up() {
    let Some(f) = fx().await else { return };
    let body = json!({"name": "ci", "scopes": ["events:read"]});
    let app_body = json!({"name": "feed", "scopes": ["events:read"]});

    // No proof.
    for (tail, b) in [("/api-keys", &body), ("/machine-apps", &app_body)] {
        let res = f
            .call(&f.owner, Method::POST, tail, None, Some(b.clone()))
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{tail}");
        assert_eq!(code(&res), "step_up_required", "{tail}");
    }
    // A proof of another purpose, one for another session, and one for another person.
    let other_purpose = mint_step_up_proof(
        &f.state,
        f.owner.user.id,
        f.owner.session,
        "console_webhook_change",
        Some("totp"),
        None,
    )
    .await;
    let other_session = mint_step_up_proof(
        &f.state,
        f.owner.user.id,
        f.admin.session,
        PURPOSE,
        Some("totp"),
        None,
    )
    .await;
    let other_person = f.proof(&f.admin).await;
    for proof in [other_purpose, other_session, other_person] {
        let res = f
            .call(
                &f.owner,
                Method::POST,
                "/api-keys",
                Some(&proof),
                Some(body.clone()),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        assert_eq!(code(&res), "step_up_required");
    }
    assert!(f.events("ApiKey.Created").await.is_empty());

    // The right proof works once; the second use of it is refused.
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/api-keys",
            Some(&proof),
            Some(body.clone()),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/api-keys",
            Some(&proof),
            Some(body.clone()),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(code(&res), "step_up_required");

    // The same purpose guards a machine app and a machine credential.
    let app = f.machine_app(&f.owner, "feed").await;
    let client_id = app["machine_app"]["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let res = f
        .call(
            &f.owner,
            Method::POST,
            &format!("/machine-apps/{client_id}/credentials"),
            None,
            Some(json!({})),
        )
        .await;
    assert_eq!(code(&res), "step_up_required");

    // Narrowing an app's scopes, renaming it, disabling it and revoking need no proof; widening
    // the scopes does.
    let path = format!("/machine-apps/{client_id}");
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &path,
            None,
            Some(json!({"name": "renamed", "scopes": ["events:read"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &path,
            None,
            Some(json!({"scopes": ["events:read", "org:members:read"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(code(&res), "step_up_required");
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &path,
            Some(&proof),
            Some(json!({"scopes": ["events:read", "org:members:read"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn step_up_switch_turns_the_proof_off_with_every_console_purpose() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.console_step_up_required = false).await;
    let app = app_for(state.clone()).await;
    let owner = person(&state, UserRole::User).await;
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Off {tag}"), format!("off-{tag}"), owner.user.id);
    let orgs = state.storage.organizations();
    orgs.create_organization(&org).await.unwrap();
    orgs.add_member(&OrganizationMember::new(
        org.id,
        owner.user.id,
        MemberRole::Owner,
    ))
    .await
    .unwrap();
    let res = call(
        &app,
        &owner.token,
        Method::POST,
        &format!("/organizations/{}/api-keys", org.id),
        None,
        Some(json!({"name": "ci", "scopes": ["events:read"]})),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let _ = orgs.delete_organization(org.id).await;
    let _ = state.storage.users().delete(owner.user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bound_session_refused() {
    let Some(f) = fx().await else { return };
    // T15: a session the IdP proved employment for, bound to this very organization, cannot
    // create, list or revoke standing credentials, by bearer or by cookie.
    let bound = bound_sessions(&f.state, &f.owner.user, f.org).await;
    for (method, tail, body) in all_routes("k", "m2m_x", "c") {
        let uri = f.uri(&tail);
        let res = call(
            &f.app,
            &bound.bearer,
            method.clone(),
            &uri,
            None,
            body.clone(),
        )
        .await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "bearer {method} {tail}: {}",
            res.text()
        );
        assert_eq!(
            code(&res),
            "sso_session_org_bound",
            "bearer {method} {tail}"
        );
        let res = crate::test_support::cookie_request(
            &f.app,
            method.clone(),
            &uri,
            &bound.cookie,
            Some(crate::test_support::TEST_ORIGIN),
            body,
        )
        .await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "cookie {method} {tail}: {}",
            res.text()
        );
        assert_eq!(
            code(&res),
            "sso_session_org_bound",
            "cookie {method} {tail}"
        );
    }
    assert!(f.events("ApiKey.").await.is_empty());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn secret_shown_once_and_never_listed() {
    let Some(f) = fx().await else { return };
    let created = f.key(&f.owner, "ci").await;
    let full = created["key"].as_str().unwrap().to_string();
    let id = created["api_key"]["id"].as_str().unwrap().to_string();
    let parsed = api_key::parse(SecretKind::ApiKey, "dev", &full).unwrap();
    assert_eq!(parsed.id, id);
    let secret = full.rsplit_once('.').unwrap().1.to_string();
    // Shape of the answer: 90 days by default, the scopes as asked, no digest, no second copy.
    assert_eq!(created["api_key"]["scopes"], json!(["events:read"]));
    assert_eq!(created["api_key"]["name"], json!("ci"));
    assert_eq!(created["api_key"]["created_by"], json!(f.owner.user.id));
    let expires: chrono::DateTime<chrono::Utc> = created["api_key"]["expires_at"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let days = (expires - chrono::Utc::now()).num_hours() as f64 / 24.0;
    assert!((89.0..=90.1).contains(&days), "{days}");
    assert_eq!(
        created.to_string().matches(&secret).count(),
        1,
        "the secret appears once, in `key`"
    );
    assert!(created["api_key"].get("secret_hash").is_none());
    assert!(created["api_key"].get("key").is_none());

    // Stored as a digest of the secret and nothing else.
    let found = f
        .state
        .storage
        .org_api_keys()
        .find_for_verify(&id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.secret_hash, parsed.secret_hash.to_vec());

    // Listed with a short display (marker, 6 characters of the id, last 4 of the secret).
    let listed = f.call(&f.admin, Method::GET, "/api-keys", None, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    let text = listed.text();
    assert!(!text.contains(&secret), "the list never shows the secret");
    assert!(!text.contains(&full));
    let digest_hex = hex::encode(parsed.secret_hash);
    assert!(!text.contains(&digest_hex));
    let item = &listed.json()["api_keys"][0];
    assert_eq!(item["id"], json!(id));
    assert_eq!(
        item["display"],
        json!(format!(
            "lsk_dev_{}…{}",
            &id[..6],
            &secret[secret.len() - 4..]
        ))
    );
    assert_eq!(item["status"], json!("active"));

    // Neither the audit trail nor the logs of the change hold the secret or its digest.
    let events = f.events("ApiKey.Created").await;
    assert_eq!(events.len(), 1);
    let audit = serde_json::to_string(&events[0]).unwrap();
    assert!(!audit.contains(&secret) && !audit.contains(&digest_hex));
    assert!(audit.contains(&id), "{audit}");
    assert!(audit.contains("events:read"));
    assert_eq!(events[0].organization_id, Some(f.org));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn machine_app_secret_is_shown_once_and_the_list_has_hints_only() {
    let Some(f) = fx().await else { return };
    let app = f.machine_app(&f.owner, "feed").await;
    let client_id = app["machine_app"]["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(client_id.starts_with("m2m_") && client_id.len() == 36);
    assert!(app.get("secret").is_none() && app.get("key").is_none());
    let created = f.credential(&f.owner, &client_id).await;
    let secret_value = created["secret"].as_str().unwrap().to_string();
    let parsed = api_key::parse(SecretKind::MachineSecret, "dev", &secret_value).unwrap();
    let cred_id = created["credential"]["id"].as_str().unwrap();
    assert_eq!(parsed.id, cred_id);
    let secret = secret_value.rsplit_once('.').unwrap().1;
    assert_eq!(
        created["credential"]["hint"],
        json!(&secret[secret.len() - 4..])
    );
    let expires: chrono::DateTime<chrono::Utc> = created["credential"]["expires_at"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let days = (expires - chrono::Utc::now()).num_hours() as f64 / 24.0;
    assert!((364.0..=365.1).contains(&days), "{days}");

    let listed = f
        .call(&f.owner, Method::GET, "/machine-apps", None, None)
        .await;
    let text = listed.text();
    assert!(!text.contains(secret) && !text.contains(&secret_value));
    assert!(!text.contains(&hex::encode(parsed.secret_hash)));
    let item = &listed.json()["machine_apps"][0];
    assert_eq!(item["client_id"], json!(client_id));
    assert_eq!(item["credentials"][0]["id"], json!(cred_id));
    assert_eq!(item["credentials"][0]["status"], json!("active"));

    let events = f.events("MachineApp.").await;
    let keys: Vec<&str> = events.iter().map(|e| e.key.as_str()).collect();
    assert!(keys.contains(&"MachineApp.Created"), "{keys:?}");
    assert!(keys.contains(&"MachineApp.CredentialCreated"), "{keys:?}");
    for e in &events {
        let audit = serde_json::to_string(e).unwrap();
        assert!(!audit.contains(secret) && !audit.contains(&hex::encode(parsed.secret_hash)));
    }
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_key_stays_listed_as_revoked_and_revoking_is_audited_once() {
    let Some(f) = fx().await else { return };
    let id = f.key(&f.admin, "ci").await["api_key"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let res = f
        .call(
            &f.admin,
            Method::DELETE,
            &format!("/api-keys/{id}"),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    // Again: nothing more happens, and nothing more is audited.
    let res = f
        .call(
            &f.admin,
            Method::DELETE,
            &format!("/api-keys/{id}"),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = f
        .call(&f.admin, Method::DELETE, "/api-keys/not-a-key", None, None)
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    let listed = f.call(&f.admin, Method::GET, "/api-keys", None, None).await;
    let item = &listed.json()["api_keys"][0];
    assert_eq!(item["status"], json!("revoked"));
    assert_eq!(item["revoked_by"], json!(f.admin.user.id));
    assert_eq!(f.events("ApiKey.Revoked").await.len(), 1);
    // The key of another organization is not found, not forbidden.
    let res = call(
        &f.app,
        &f.parent_admin.token,
        Method::DELETE,
        &format!("/organizations/{}/api-keys/{id}", f.parent),
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn archive_disables_credentials() {
    let Some(f) = fx().await else { return };
    let id = f.key(&f.owner, "ci").await["api_key"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let app = f.machine_app(&f.owner, "feed").await;
    let client_id = app["machine_app"]["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let cred = f.credential(&f.owner, &client_id).await["credential"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let usable = |k: &lullaby_storage::org_api_keys::KeyForVerify| k.is_usable(chrono::Utc::now());
    assert!(usable(
        &f.state
            .storage
            .org_api_keys()
            .find_for_verify(&id)
            .await
            .unwrap()
            .unwrap()
    ));

    // The owner archives the organization (the organization's own route, no proof).
    let res = call(
        &f.app,
        &f.owner.token,
        Method::DELETE,
        &format!("/organizations/{}", f.org),
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());

    let key = f
        .state
        .storage
        .org_api_keys()
        .find_for_verify(&id)
        .await
        .unwrap()
        .unwrap();
    assert!(key.revoked_at.is_some() && !usable(&key));
    let app_row = f
        .state
        .storage
        .machine_apps()
        .get_app(f.org, &client_id)
        .await
        .unwrap()
        .unwrap();
    assert!(app_row.disabled_at.is_some());
    let credential = f
        .state
        .storage
        .machine_apps()
        .credential_for_token(&cred, &client_id)
        .await
        .unwrap()
        .unwrap();
    assert!(credential.revoked_at.is_some() && !credential.is_usable(chrono::Utc::now()));

    // An archived organization takes no new credential.
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/api-keys",
            Some(&proof),
            Some(json!({"name": "late", "scopes": ["events:read"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "organization_archived");

    // Restoring does not revive them.
    f.state
        .storage
        .organizations()
        .restore_organization(f.org)
        .await
        .unwrap();
    let key = f
        .state
        .storage
        .org_api_keys()
        .find_for_verify(&id)
        .await
        .unwrap()
        .unwrap();
    assert!(!usable(&key));
    let app_row = f
        .state
        .storage
        .machine_apps()
        .get_app(f.org, &client_id)
        .await
        .unwrap()
        .unwrap();
    assert!(app_row.disabled_at.is_some());
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn suspended_org_credentials_refused_at_use() {
    let Some(f) = fx().await else { return };
    let id = f.key(&f.owner, "ci").await["api_key"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let app = f.machine_app(&f.owner, "feed").await;
    let client_id = app["machine_app"]["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let cred = f.credential(&f.owner, &client_id).await["credential"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query("UPDATE organizations SET status = 'suspended' WHERE id = $1")
        .bind(f.org)
        .execute(&pool)
        .await
        .unwrap();
    // The rows are kept; every read that decides a use sees the status and refuses.
    let key = f
        .state
        .storage
        .org_api_keys()
        .find_for_verify(&id)
        .await
        .unwrap()
        .unwrap();
    assert!(key.revoked_at.is_none());
    assert_eq!(key.organization_status, "suspended");
    assert!(!key.is_usable(chrono::Utc::now()));
    let credential = f
        .state
        .storage
        .machine_apps()
        .credential_for_token(&cred, &client_id)
        .await
        .unwrap()
        .unwrap();
    assert!(credential.revoked_at.is_none() && credential.app_disabled_at.is_none());
    assert!(!credential.is_usable(chrono::Utc::now()));
    // And no new credential is made.
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/api-keys",
            Some(&proof),
            Some(json!({"name": "late", "scopes": ["events:read"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "organization_not_active");
    // Active again: usable again (nothing was rewritten).
    sqlx::query("UPDATE organizations SET status = 'active' WHERE id = $1")
        .bind(f.org)
        .execute(&pool)
        .await
        .unwrap();
    let key = f
        .state
        .storage
        .org_api_keys()
        .find_for_verify(&id)
        .await
        .unwrap()
        .unwrap();
    assert!(key.is_usable(chrono::Utc::now()));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn limits_enforced() {
    let Some(f) = fx().await else { return };
    // Keys: 25 live ones is the most; seeded through the store, the route answers 409.
    for n in 0..25 {
        let hint = format!("{n:04}");
        f.state
            .storage
            .org_api_keys()
            .create(lullaby_storage::org_api_keys::NewOrgApiKey {
                id: &format!("seed-{}", Uuid::new_v4().simple()),
                organization_id: f.org,
                name: "seed",
                secret_hash: [3u8; 32],
                secret_hint: &hint,
                scopes: &["events:read".to_string()],
                created_by: f.owner.user.id,
                expires_at: chrono::Utc::now() + chrono::Duration::days(30),
            })
            .await
            .unwrap();
    }
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/api-keys",
            Some(&proof),
            Some(json!({"name": "26th", "scopes": ["events:read"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "api_key_limit_reached");

    // Machine apps: two live credentials, a third is refused.
    let app = f.machine_app(&f.owner, "feed").await;
    let client_id = app["machine_app"]["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    f.credential(&f.owner, &client_id).await;
    f.credential(&f.owner, &client_id).await;
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            &format!("/machine-apps/{client_id}/credentials"),
            Some(&proof),
            Some(json!({})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "credential_limit_reached");
    // Ten apps (one exists): nine more, then the eleventh is refused.
    for n in 0..9 {
        f.machine_app(&f.owner, &format!("app {n}")).await;
    }
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/machine-apps",
            Some(&proof),
            Some(json!({"name": "11th", "scopes": ["events:read"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "machine_app_limit_reached");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn creation_has_its_own_hourly_budget_apart_from_invitations() {
    let Some(f) = fx().await else { return };
    // 20 creations an hour per organization, counted on `org_credentials:<org_id>`. Revoke as we
    // go so the live-key limit (25) is not what stops the 21st.
    for n in 0..20 {
        let id = f.key(&f.owner, &format!("k{n}")).await["api_key"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        f.call(
            &f.owner,
            Method::DELETE,
            &format!("/api-keys/{id}"),
            None,
            None,
        )
        .await;
    }
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/api-keys",
            Some(&proof),
            Some(json!({"name": "21st", "scopes": ["events:read"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(code(&res), "rate_limited");
    // The invitation budget is a different counter.
    let (allowed, _) = f
        .state
        .storage
        .audit()
        .check_email_rate_limit(&format!("org_invite:{}", f.org), 3600, 50)
        .await
        .unwrap();
    assert!(allowed);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn input_is_validated_and_registry_scopes_only() {
    let Some(f) = fx().await else { return };
    let cases: Vec<(Value, &str)> = vec![
        (
            json!({"name": "", "scopes": ["events:read"]}),
            "invalid_name",
        ),
        (
            json!({"name": "  ", "scopes": ["events:read"]}),
            "invalid_name",
        ),
        (
            json!({"name": "x".repeat(101), "scopes": ["events:read"]}),
            "invalid_name",
        ),
        (
            json!({"name": "a\u{7}b", "scopes": ["events:read"]}),
            "invalid_name",
        ),
        (json!({"name": "ok", "scopes": []}), "invalid_scopes"),
        (
            json!({"name": "ok", "scopes": ["Bad Scope"]}),
            "invalid_scopes",
        ),
        (
            json!({"name": "ok", "scopes": (0..21).map(|n| format!("test:s{n}")).collect::<Vec<_>>()}),
            "invalid_scopes",
        ),
        (
            json!({"name": "ok", "scopes": ["records:read"]}),
            "unknown_scope",
        ),
        (
            json!({"name": "ok", "scopes": ["events:read"], "expires_in_days": 0}),
            "invalid_expiry",
        ),
        (
            json!({"name": "ok", "scopes": ["events:read"], "expires_in_days": 366}),
            "invalid_expiry",
        ),
        (
            json!({"name": "ok", "scopes": ["events:read"], "organization_id": Uuid::new_v4()}),
            "invalid_request",
        ),
    ];
    for (body, expected) in cases {
        let proof = f.proof(&f.owner).await;
        let res = f
            .call(
                &f.owner,
                Method::POST,
                "/api-keys",
                Some(&proof),
                Some(body.clone()),
            )
            .await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{body}: {}",
            res.text()
        );
        assert_eq!(code(&res), expected, "{body}");
        assert!(
            !res.text().contains("a\u{7}b"),
            "the error does not echo the name"
        );
    }
    // Nothing was stored.
    assert!(f
        .state
        .storage
        .org_api_keys()
        .list(f.org)
        .await
        .unwrap()
        .is_empty());
    // 365 days is the most, and duplicates in the scope list collapse.
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/api-keys",
            Some(&proof),
            Some(json!({"name": "ok", "scopes": ["events:read", "events:read"], "expires_in_days": 365})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(res.json()["api_key"]["scopes"], json!(["events:read"]));
    // A machine credential lasts at most 730 days.
    let app = f.machine_app(&f.owner, "feed").await;
    let client_id = app["machine_app"]["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            &format!("/machine-apps/{client_id}/credentials"),
            Some(&proof),
            Some(json!({"expires_in_days": 731})),
        )
        .await;
    assert_eq!(code(&res), "invalid_expiry");
    // A retired scope is not offered and not accepted.
    let name = format!("test:retired_{}", &Uuid::new_v4().simple().to_string()[..8]);
    f.state
        .storage
        .developer_scopes()
        .create(&name, "soon gone", f.platform.user.id)
        .await
        .unwrap();
    let listed = f
        .call(&f.owner, Method::GET, "/developer/scopes", None, None)
        .await;
    let names: Vec<String> = listed.json()["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&name) && names.contains(&"events:read".to_string()));
    f.state
        .storage
        .developer_scopes()
        .update(&name, None, Some(true))
        .await
        .unwrap();
    let listed = f
        .call(&f.owner, Method::GET, "/developer/scopes", None, None)
        .await;
    assert!(!listed.text().contains(&name));
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/api-keys",
            Some(&proof),
            Some(json!({"name": "ok", "scopes": [name]})),
        )
        .await;
    assert_eq!(code(&res), "unknown_scope");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn machine_app_can_be_renamed_narrowed_disabled_and_deleted() {
    let Some(f) = fx().await else { return };
    let app = f.machine_app(&f.owner, "feed").await;
    let client_id = app["machine_app"]["client_id"]
        .as_str()
        .unwrap()
        .to_string();
    let cred = f.credential(&f.owner, &client_id).await["credential"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let path = format!("/machine-apps/{client_id}");

    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &path,
            None,
            Some(json!({"name": "renamed", "scopes": ["events:read"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["machine_app"]["name"], json!("renamed"));
    assert_eq!(res.json()["machine_app"]["scopes"], json!(["events:read"]));
    // Unknown scopes and unknown fields are refused.
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &path,
            Some(&proof),
            Some(json!({"scopes": ["records:read"]})),
        )
        .await;
    assert_eq!(code(&res), "unknown_scope");
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &path,
            None,
            Some(json!({"client_id": "m2m_x"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    let res = f
        .call(&f.owner, Method::PATCH, &path, None, Some(json!({})))
        .await;
    assert_eq!(code(&res), "invalid_request");

    // Disable: the credentials go with it. Re-enable needs a proof and brings none back.
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &path,
            None,
            Some(json!({"disabled": true})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(!res.json()["machine_app"]["disabled_at"].is_null());
    let store = f.state.storage.machine_apps();
    let found = store
        .credential_for_token(&cred, &client_id)
        .await
        .unwrap()
        .unwrap();
    assert!(found.revoked_at.is_some());
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &path,
            None,
            Some(json!({"disabled": false})),
        )
        .await;
    assert_eq!(code(&res), "step_up_required");
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &path,
            Some(&proof),
            Some(json!({"disabled": false})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["machine_app"]["disabled_at"].is_null());
    let found = store
        .credential_for_token(&cred, &client_id)
        .await
        .unwrap()
        .unwrap();
    assert!(found.revoked_at.is_some());

    // Revoke a credential, then delete (= disable and revoke) the app.
    let proof = f.proof(&f.owner).await;
    let second = f
        .call(
            &f.owner,
            Method::POST,
            &format!("{path}/credentials"),
            Some(&proof),
            Some(json!({"expires_in_days": 30})),
        )
        .await
        .json()["credential"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let res = f
        .call(
            &f.owner,
            Method::DELETE,
            &format!("{path}/credentials/{second}"),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = f
        .call(
            &f.owner,
            Method::DELETE,
            &format!("{path}/credentials/{second}"),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    let res = f.call(&f.owner, Method::DELETE, &path, None, None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = f
        .call(
            &f.owner,
            Method::DELETE,
            "/machine-apps/m2m_00000000000000000000000000000000",
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());

    let keys: Vec<String> = f
        .events("MachineApp.")
        .await
        .into_iter()
        .map(|e| e.key)
        .collect();
    for expected in [
        "MachineApp.Created",
        "MachineApp.CredentialCreated",
        "MachineApp.Updated",
        "MachineApp.Disabled",
        "MachineApp.CredentialRevoked",
    ] {
        assert!(keys.iter().any(|k| k == expected), "{expected} in {keys:?}");
    }
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_scope_registry_is_managed_by_platform_admins_only() {
    let Some(f) = fx().await else { return };
    let name = format!("test:reg_{}", &Uuid::new_v4().simple().to_string()[..8]);
    // Every write to the registry needs a `console_developer_scope_change` step-up proof,
    // spent once, so each write mints its own.
    let proof = || {
        mint_step_up_proof(
            &f.state,
            f.platform.user.id,
            f.platform.session,
            "console_developer_scope_change",
            Some("totp"),
            None,
        )
    };
    // Not for an ordinary person, whatever they own.
    let res = call(
        &f.app,
        &f.owner.token,
        Method::GET,
        "/admin/developer-scopes",
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = call(
        &f.app,
        &f.owner.token,
        Method::POST,
        "/admin/developer-scopes",
        None,
        Some(json!({"name": name, "description": "x"})),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());

    let p = &f.platform.token;
    let res = call(
        &f.app,
        p,
        Method::GET,
        "/admin/developer-scopes",
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let names: Vec<String> = res.json()["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"events:read".to_string()));
    assert!(names.contains(&"org:members:read".to_string()));

    let res = call(
        &f.app,
        p,
        Method::POST,
        "/admin/developer-scopes",
        Some(&proof().await),
        Some(json!({"name": name, "description": "for a test"})),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let res = call(
        &f.app,
        p,
        Method::POST,
        "/admin/developer-scopes",
        Some(&proof().await),
        Some(json!({"name": name})),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "scope_exists");
    let res = call(
        &f.app,
        p,
        Method::POST,
        "/admin/developer-scopes",
        Some(&proof().await),
        Some(json!({"name": "Not A Scope"})),
    )
    .await;
    assert_eq!(code(&res), "invalid_scope_name");

    let uri = format!("/admin/developer-scopes/{name}");
    let res = call(
        &f.app,
        p,
        Method::PUT,
        &uri,
        Some(&proof().await),
        Some(json!({"description": "changed"})),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["scope"]["description"], json!("changed"));
    let res = call(&f.app, p, Method::DELETE, &uri, Some(&proof().await), None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let stored = f
        .state
        .storage
        .developer_scopes()
        .get(&name)
        .await
        .unwrap()
        .unwrap();
    assert!(
        stored.retired_at.is_some(),
        "delete retires, it never removes"
    );
    let res = call(
        &f.app,
        p,
        Method::PUT,
        &uri,
        Some(&proof().await),
        Some(json!({"retired": false})),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["scope"]["retired_at"].is_null());
    let res = call(
        &f.app,
        p,
        Method::DELETE,
        "/admin/developer-scopes/test:missing",
        Some(&proof().await),
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());

    let events = state_events(&f, "DeveloperScope.").await;
    assert!(events.len() >= 3, "{events:?}");
    f.cleanup().await;
}

async fn state_events(f: &Fx, prefix: &str) -> Vec<String> {
    f.state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            key_prefix: Some(prefix.to_string()),
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
        .into_iter()
        .map(|e| e.key)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn personal_api_keys_stay_unavailable_and_point_to_organization_keys() {
    let Some(f) = fx().await else { return };
    let res = call(
        &f.app,
        &f.owner.token,
        Method::POST,
        "/account/api-keys",
        None,
        Some(json!({"name": "mine"})),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_IMPLEMENTED, "{}", res.text());
    assert_eq!(res.json()["error"], "api_keys_not_available");
    let message = res.json()["message"].as_str().unwrap().to_lowercase();
    assert!(message.contains("organization"), "{message}");
    f.cleanup().await;
}

/// A create that is refused for a reason known before the proof is spent leaves the proof usable:
/// the registry, the cap on live keys, apps and secrets, a disabled app and the hourly budget are
/// all checked first. One proof serves the next create of the same session.
#[tokio::test(flavor = "multi_thread")]
async fn a_create_refused_before_it_spends_leaves_the_proof_usable() {
    let Some(f) = fx().await else { return };
    let proof = f.proof(&f.owner).await;
    let key_body = json!({"name": "ci", "scopes": ["events:read"]});

    // An unregistered scope.
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/api-keys",
            Some(&proof),
            Some(json!({"name": "ci", "scopes": ["records:read"]})),
        )
        .await;
    assert_eq!(code(&res), "unknown_scope", "{}", res.text());

    // The cap on live keys: 25 seeded through the store, then one revoked.
    let mut seeded = Vec::new();
    for n in 0..25 {
        let id = format!("seed-{}", Uuid::new_v4().simple());
        f.state
            .storage
            .org_api_keys()
            .create(lullaby_storage::org_api_keys::NewOrgApiKey {
                id: &id,
                organization_id: f.org,
                name: "seed",
                secret_hash: [3u8; 32],
                secret_hint: &format!("{n:04}"),
                scopes: &["events:read".to_string()],
                created_by: f.owner.user.id,
                expires_at: chrono::Utc::now() + chrono::Duration::days(30),
            })
            .await
            .unwrap();
        seeded.push(id);
    }
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/api-keys",
            Some(&proof),
            Some(key_body.clone()),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "api_key_limit_reached");
    f.call(
        &f.owner,
        Method::DELETE,
        &format!("/api-keys/{}", seeded[0]),
        None,
        None,
    )
    .await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/api-keys",
            Some(&proof),
            Some(key_body.clone()),
        )
        .await;
    assert_eq!(
        res.status,
        StatusCode::CREATED,
        "the same proof still worked: {}",
        res.text()
    );
    // And now it is spent (a slot is freed first: the cap is checked before the proof).
    f.call(
        &f.owner,
        Method::DELETE,
        &format!("/api-keys/{}", seeded[1]),
        None,
        None,
    )
    .await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/api-keys",
            Some(&proof),
            Some(key_body.clone()),
        )
        .await;
    assert_eq!(code(&res), "step_up_required");

    // The cap on machine apps: ten seeded, then one disabled.
    let proof = f.proof(&f.owner).await;
    let mut apps = Vec::new();
    for _ in 0..10 {
        let id = lullaby_core::api_key::new_machine_client_id();
        f.state
            .storage
            .machine_apps()
            .create_app(lullaby_storage::machine_apps::NewMachineApp {
                client_id: &id,
                organization_id: f.org,
                name: "seed",
                scopes: &["events:read".to_string()],
                created_by: f.owner.user.id,
            })
            .await
            .unwrap();
        apps.push(id);
    }
    let app_body = json!({"name": "feed", "scopes": ["events:read"]});
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/machine-apps",
            Some(&proof),
            Some(app_body.clone()),
        )
        .await;
    assert_eq!(code(&res), "machine_app_limit_reached", "{}", res.text());
    f.call(
        &f.owner,
        Method::DELETE,
        &format!("/machine-apps/{}", apps[0]),
        None,
        None,
    )
    .await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "/machine-apps",
            Some(&proof),
            Some(app_body),
        )
        .await;
    assert_eq!(
        res.status,
        StatusCode::CREATED,
        "the same proof still worked: {}",
        res.text()
    );

    // Re-enabling over the cap is refused before the proof is spent too.
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &format!("/machine-apps/{}", apps[0]),
            Some(&proof),
            Some(json!({"disabled": false})),
        )
        .await;
    assert_eq!(code(&res), "machine_app_limit_reached", "{}", res.text());

    // The cap on live secrets of an app, and a disabled app.
    let target = &apps[1];
    for _ in 0..2 {
        let p = f.proof(&f.owner).await;
        let res = f
            .call(
                &f.owner,
                Method::POST,
                &format!("/machine-apps/{target}/credentials"),
                Some(&p),
                Some(json!({})),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    }
    let res = f
        .call(
            &f.owner,
            Method::POST,
            &format!("/machine-apps/{target}/credentials"),
            Some(&proof),
            Some(json!({})),
        )
        .await;
    assert_eq!(code(&res), "credential_limit_reached", "{}", res.text());
    f.call(
        &f.owner,
        Method::DELETE,
        &format!("/machine-apps/{}", apps[0]),
        None,
        None,
    )
    .await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            &format!("/machine-apps/{}/credentials", apps[0]),
            Some(&proof),
            Some(json!({})),
        )
        .await;
    assert_eq!(code(&res), "machine_app_disabled", "{}", res.text());
    // The proof from all those refusals still creates something.
    let res = f
        .call(
            &f.owner,
            Method::POST,
            &format!("/machine-apps/{}/credentials", apps[2]),
            Some(&proof),
            Some(json!({})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());

    // The hourly budget: spent, the create is a 429 and the proof is untouched.
    let proof = f.proof(&f.owner).await;
    let budget_key = format!("org_credentials:{}", f.org);
    for _ in 0..25 {
        f.state
            .storage
            .audit()
            .check_email_rate_limit(&budget_key, 3600, 20)
            .await
            .unwrap();
    }
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &format!("/machine-apps/{}", apps[3]),
            Some(&proof),
            Some(json!({"scopes": ["events:read", "org:members:read"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    f.state
        .storage
        .audit()
        .reset_email_rate_limit(&budget_key)
        .await
        .unwrap();
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &format!("/machine-apps/{}", apps[3]),
            Some(&proof),
            Some(json!({"scopes": ["events:read", "org:members:read"]})),
        )
        .await;
    assert_eq!(
        res.status,
        StatusCode::OK,
        "the same proof still worked: {}",
        res.text()
    );
    f.cleanup().await;
}
