//! An organization's webhooks through the real router (`site/content/docs/clients/webhooks.mdx`): who may
//! manage them, the anchored step-up proof, the owner-only personal-data rules, the allow-list,
//! the URL checks, the cap and the budget, another organization's ids, a platform administrator's
//! narrow power, the one-time secret and the audit trail.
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
use lullaby_storage::audit::AuditEventFilter;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::console_guard::STEP_UP_HEADER;
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{
    app_for, mint_step_up_proof, send, test_database_url, test_state_with, TestResponse,
};
use crate::AppState;

const PURPOSE: &str = "org_webhook_change";
const URL: &str = "https://hooks.example.invalid/org";

struct Person {
    user: User,
    token: String,
    session: Uuid,
}

struct Fx {
    state: AppState,
    app: Router,
    /// The organization under test (a child of `parent`); `owner` is its primary owner.
    org: Uuid,
    parent: Uuid,
    /// Another organization, with its own admin.
    other: Uuid,
    owner: Person,
    admin: Person,
    member: Person,
    parent_admin: Person,
    other_admin: Person,
    platform: Person,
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
    let other_admin = person(&state, UserRole::User).await;
    let platform = person(&state, UserRole::SuperAdmin).await;
    let tag = Uuid::new_v4().simple().to_string();
    let orgs = state.storage.organizations();
    let parent = Organization::new(format!("OW {tag}"), format!("ow-{tag}"), owner.user.id);
    orgs.create_organization(&parent).await.unwrap();
    let child = Organization::new(
        format!("OW child {tag}"),
        format!("owc-{tag}"),
        owner.user.id,
    );
    let child = orgs.create_child(parent.id, &child).await.unwrap();
    let other = Organization::new(
        format!("OW other {tag}"),
        format!("owo-{tag}"),
        Uuid::new_v4(),
    );
    orgs.create_organization(&other).await.unwrap();
    for (in_org, who, role) in [
        (child.id, &owner, MemberRole::Owner),
        (child.id, &admin, MemberRole::Admin),
        (child.id, &member, MemberRole::Member),
        (parent.id, &parent_admin, MemberRole::Admin),
        (other.id, &other_admin, MemberRole::Admin),
    ] {
        orgs.add_member(&OrganizationMember::new(in_org, who.user.id, role))
            .await
            .unwrap();
    }
    let users = [
        &owner,
        &admin,
        &member,
        &parent_admin,
        &other_admin,
        &platform,
    ]
    .iter()
    .map(|p| p.user.id)
    .collect();
    Some(Fx {
        state,
        app,
        org: child.id,
        parent: parent.id,
        other: other.id,
        owner,
        admin,
        member,
        parent_admin,
        other_admin,
        platform,
        orgs: vec![child.id, parent.id, other.id],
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
        format!("/organizations/{}/webhooks{tail}", self.org)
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

    /// A passkey-made proof anchored for the organization under test.
    async fn proof(&self, who: &Person) -> String {
        self.proof_with(who, PURPOSE, Some("passkey"), Some(self.org))
            .await
    }

    async fn proof_with(
        &self,
        who: &Person,
        purpose: &str,
        method: Option<&str>,
        anchor: Option<Uuid>,
    ) -> String {
        mint_step_up_proof(
            &self.state,
            who.user.id,
            who.session,
            purpose,
            method,
            anchor,
        )
        .await
    }

    /// Create a hook as `who` with a fresh proof.
    async fn hook(&self, who: &Person, body: Value) -> TestResponse {
        let proof = self.proof(who).await;
        self.call(who, Method::POST, "", Some(&proof), Some(body))
            .await
    }

    async fn make(&self, who: &Person) -> Value {
        let res = self
            .hook(
                who,
                json!({"url": URL, "events": ["Organization.Membership.Updated"]}),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
        res.json()
    }

    /// A call to `/admin/webhooks{tail}` as the platform administrator.
    async fn admin_call(
        &self,
        method: Method,
        tail: &str,
        proof: Option<&str>,
        body: Option<Value>,
    ) -> TestResponse {
        call(
            &self.app,
            &self.platform.token,
            method,
            &format!("/admin/webhooks{tail}"),
            proof,
            body,
        )
        .await
    }

    async fn console_proof(&self, who: &Person) -> String {
        self.proof_with(who, "console_webhook_change", Some("totp"), None)
            .await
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

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_and_an_admin_create_a_hook_and_see_the_secret_once() {
    let Some(f) = fx().await else { return };
    for who in [&f.owner, &f.admin] {
        let body = f.make(who).await;
        let secret = body["secret"].as_str().unwrap();
        assert!(secret.starts_with("whsec_"), "generated by the route");
        assert_eq!(body["organization_id"], json!(f.org));
        assert_eq!(body["enabled"], json!(true));
        assert_eq!(body["include_pii"], json!(false));
        assert!(body["suspended_at"].is_null());
        // Neither a list nor a read shows it again.
        let id = body["id"].as_str().unwrap();
        let listed = f.call(who, Method::GET, "", None, None).await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
        assert!(!listed.text().contains(secret));
        let got = f
            .call(who, Method::GET, &format!("/{id}"), None, None)
            .await;
        assert_eq!(got.status, StatusCode::OK);
        assert!(!got.text().contains(secret));
        assert_eq!(got.json()["url"], json!(URL));
    }
    // The list names what may be chosen and the cap.
    let listed = f.call(&f.owner, Method::GET, "", None, None).await.json();
    assert_eq!(listed["webhooks"].as_array().unwrap().len(), 2);
    assert_eq!(listed["limit"], json!(5));
    assert_eq!(listed["can_send_personal_data"], json!(true));
    let events: Vec<&str> = listed["allowed_events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event"].as_str().unwrap())
        .collect();
    assert_eq!(
        events,
        [
            "Organization.Created",
            "Organization.Data.Updated",
            "Organization.Membership.Updated",
            "Organization.Invitation.Created",
            "Organization.Invitation.Accepted",
            "Security.Alert"
        ]
    );
    let admin_view = f.call(&f.admin, Method::GET, "", None, None).await.json();
    assert_eq!(admin_view["can_send_personal_data"], json!(false));
    // Created, audited with the organization and no secret or address.
    let created = f.events("Organization.Webhook.Created").await;
    assert_eq!(created.len(), 2);
    assert!(created
        .iter()
        .all(|e| !serde_json::to_string(e).unwrap().contains("whsec_")
            && !serde_json::to_string(e).unwrap().contains("hooks.example")));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn members_other_organizations_and_a_parents_admin_are_refused() {
    let Some(f) = fx().await else { return };
    let hook = f.make(&f.owner).await;
    let id = hook["id"].as_str().unwrap().to_string();
    // A member without the scope, another organization's admin, and the parent's admin (who
    // inherits the scope but holds no direct seat here) get the same refusal everywhere.
    for who in [&f.member, &f.other_admin, &f.parent_admin] {
        let proof = f.proof(who).await;
        for (method, tail, body) in [
            (Method::GET, String::new(), None),
            (
                Method::POST,
                String::new(),
                Some(json!({"url": URL, "events": ["Security.Alert"]})),
            ),
            (Method::GET, format!("/{id}"), None),
            (
                Method::PATCH,
                format!("/{id}"),
                Some(json!({"description": "x"})),
            ),
            (Method::DELETE, format!("/{id}"), None),
            (Method::POST, format!("/{id}/rotate-secret"), None),
            (Method::POST, format!("/{id}/test"), None),
            (Method::GET, format!("/{id}/deliveries"), None),
        ] {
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
    assert!(f.events("Organization.Webhook.Updated").await.is_empty());
    // Another organization's hook id answers 404 to that organization's own admin.
    let other_uri = format!("/organizations/{}/webhooks/{id}", f.other);
    let res = call(
        &f.app,
        &f.other_admin.token,
        Method::GET,
        &other_uri,
        None,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(code(&res), "webhook_not_found");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn every_write_needs_an_anchored_proof_for_this_organization() {
    let Some(f) = fx().await else { return };
    let hook = f.make(&f.owner).await;
    let id = hook["id"].as_str().unwrap().to_string();
    let writes = |id: &str| {
        vec![
            (
                Method::POST,
                String::new(),
                Some(json!({"url": URL, "events": ["Security.Alert"]})),
            ),
            (
                Method::PATCH,
                format!("/{id}"),
                Some(json!({"description": "x"})),
            ),
            (Method::DELETE, format!("/{id}"), None),
            (Method::POST, format!("/{id}/rotate-secret"), None),
            (Method::POST, format!("/{id}/test"), None),
            (
                Method::POST,
                format!("/{id}/deliveries/{}/replay", Uuid::new_v4()),
                None,
            ),
        ]
    };
    // No proof; a proof for another purpose; one made by a code; one anchored for another
    // organization; one that is not anchored at all.
    let wrong = [
        None,
        Some(
            f.proof_with(
                &f.owner,
                "org_credential_create",
                Some("passkey"),
                Some(f.org),
            )
            .await,
        ),
        Some(
            f.proof_with(&f.owner, PURPOSE, Some("otp"), Some(f.org))
                .await,
        ),
        Some(
            f.proof_with(&f.owner, PURPOSE, Some("passkey"), Some(f.other))
                .await,
        ),
        Some(f.proof_with(&f.owner, PURPOSE, Some("totp"), None).await),
    ];
    for proof in &wrong {
        for (method, tail, body) in writes(&id) {
            let res = f
                .call(&f.owner, method.clone(), &tail, proof.as_deref(), body)
                .await;
            assert_eq!(
                res.status,
                StatusCode::FORBIDDEN,
                "{method} {tail}: {}",
                res.text()
            );
            assert_eq!(code(&res), "step_up_required", "{method} {tail}");
        }
    }
    // Nothing happened.
    assert_eq!(
        f.call(&f.owner, Method::GET, "", None, None).await.json()["webhooks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(f.events("Organization.Webhook.Updated").await.is_empty());
    // The authenticator app anchored for the organization is enough.
    let proof = f
        .proof_with(&f.owner, PURPOSE, Some("totp"), Some(f.org))
        .await;
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &format!("/{id}"),
            Some(&proof),
            Some(json!({"description": "ok"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // A proof is spent once.
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &format!("/{id}"),
            Some(&proof),
            Some(json!({"description": "again"})),
        )
        .await;
    assert_eq!(code(&res), "step_up_required");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn personal_data_is_for_the_primary_owner() {
    let Some(f) = fx().await else { return };
    // An admin cannot create a hook with it; the owner can.
    let res = f
        .hook(
            &f.admin,
            json!({"url": URL, "events": ["Security.Alert"], "include_pii": true}),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(code(&res), "owner_required");
    let res = f
        .hook(
            &f.owner,
            json!({"url": URL, "events": ["Security.Alert"], "include_pii": true}),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let pii_id = res.json()["id"].as_str().unwrap().to_string();
    // The refusal came before the proof was spent: an admin's refused request leaves it usable.
    let admin_hook = f.make(&f.admin).await;
    let plain_id = admin_hook["id"].as_str().unwrap().to_string();
    let proof = f.proof(&f.admin).await;
    for body in [
        json!({"include_pii": true}),
        json!({"url": "https://other.example.invalid/x"}),
    ] {
        let res = f
            .call(
                &f.admin,
                Method::PATCH,
                &format!("/{pii_id}"),
                Some(&proof),
                Some(body.clone()),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{body}: {}", res.text());
        assert_eq!(code(&res), "owner_required");
    }
    let res = f
        .call(
            &f.admin,
            Method::PATCH,
            &format!("/{plain_id}"),
            Some(&proof),
            Some(json!({"include_pii": true})),
        )
        .await;
    assert_eq!(code(&res), "owner_required");
    // The proof is still good: an admin's harmless change on the plain hook spends it.
    let res = f
        .call(
            &f.admin,
            Method::PATCH,
            &format!("/{plain_id}"),
            Some(&proof),
            Some(json!({"description": "mine"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // An admin turns a hook with personal data off and cannot turn it back on.
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &format!("/{pii_id}"),
            Some(&f.proof(&f.owner).await),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    let res = f
        .call(
            &f.admin,
            Method::PATCH,
            &format!("/{pii_id}"),
            Some(&f.proof(&f.admin).await),
            Some(json!({"enabled": true})),
        )
        .await;
    assert_eq!(code(&res), "owner_required");
    // The owner changes the address and switches it on; personal data stays.
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &format!("/{pii_id}"),
            Some(&f.proof(&f.owner).await),
            Some(json!({"enabled": true, "url": "https://moved.example.invalid/x"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["include_pii"], json!(true));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn events_urls_and_descriptions_are_checked_before_a_proof_is_spent() {
    let Some(f) = fx().await else { return };
    let proof = f.proof(&f.owner).await;
    let bad: Vec<(Value, &str)> = vec![
        // Outside the allow-list: person, session, application, sign-in and platform events.
        (
            json!({"url": URL, "events": ["User.Created"]}),
            "event_not_allowed",
        ),
        (
            json!({"url": URL, "events": ["PostSignIn"]}),
            "event_not_allowed",
        ),
        (
            json!({"url": URL, "events": ["Session.Revoked"]}),
            "event_not_allowed",
        ),
        (
            json!({"url": URL, "events": ["Application.Created"]}),
            "event_not_allowed",
        ),
        (
            json!({"url": URL, "events": ["SignInExperience.Updated"]}),
            "event_not_allowed",
        ),
        (
            json!({"url": URL, "events": ["Organization.Membership.Updated", "Identifier.Lockout"]}),
            "event_not_allowed",
        ),
        (
            json!({"url": URL, "events": ["Nonsense.Event"]}),
            "unknown_hook_event",
        ),
        // An empty list would be "everything" on a platform hook.
        (json!({"url": URL, "events": []}), "events_required"),
        (json!({"url": URL}), "events_required"),
        // Addresses: https only, never this machine or a private network.
        (
            json!({"url": "http://hooks.example.invalid/x", "events": ["Security.Alert"]}),
            "invalid_webhook_url",
        ),
        (
            json!({"url": "https://localhost/x", "events": ["Security.Alert"]}),
            "invalid_webhook_url",
        ),
        (
            json!({"url": "https://127.0.0.1/x", "events": ["Security.Alert"]}),
            "invalid_webhook_url",
        ),
        (
            json!({"url": "https://[::1]/x", "events": ["Security.Alert"]}),
            "invalid_webhook_url",
        ),
        (
            json!({"url": "https://10.1.2.3/x", "events": ["Security.Alert"]}),
            "invalid_webhook_url",
        ),
        (
            json!({"url": "https://169.254.169.254/x", "events": ["Security.Alert"]}),
            "invalid_webhook_url",
        ),
        (
            json!({"url": "https://user:pw@hooks.example.invalid/x", "events": ["Security.Alert"]}),
            "invalid_webhook_url",
        ),
        (
            json!({"url": "ftp://hooks.example.invalid/x", "events": ["Security.Alert"]}),
            "invalid_webhook_url",
        ),
        (
            json!({"url": URL, "events": ["Security.Alert"], "description": "x".repeat(201)}),
            "invalid_description",
        ),
        (json!({"events": ["Security.Alert"]}), "invalid_request"),
    ];
    for (body, expect) in bad {
        let res = f
            .call(&f.owner, Method::POST, "", Some(&proof), Some(body.clone()))
            .await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{body}: {}",
            res.text()
        );
        assert_eq!(code(&res), expect, "{body}");
    }
    // The same proof still works.
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "",
            Some(&proof),
            Some(json!({"url": URL, "events": ["Security.Alert", "Security.Alert"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(res.json()["events"], json!(["Security.Alert"]));
    // Updates are held to the same lists.
    let id = res.json()["id"].as_str().unwrap().to_string();
    for (body, expect) in [
        (json!({"events": ["User.Created"]}), "event_not_allowed"),
        (json!({"events": []}), "events_required"),
        (
            json!({"url": "http://hooks.example.invalid/x"}),
            "invalid_webhook_url",
        ),
        (json!({}), "nothing_to_update"),
    ] {
        let proof = f.proof(&f.owner).await;
        let res = f
            .call(
                &f.owner,
                Method::PATCH,
                &format!("/{id}"),
                Some(&proof),
                Some(body.clone()),
            )
            .await;
        assert_eq!(code(&res), expect, "{body}");
    }
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sixth_hook_is_refused() {
    let Some(f) = fx().await else { return };
    for _ in 0..5 {
        f.make(&f.owner).await;
    }
    let proof = f.proof(&f.owner).await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            "",
            Some(&proof),
            Some(json!({"url": URL, "events": ["Security.Alert"]})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(code(&res), "webhook_limit_reached");
    // Refused before the proof was spent: it deletes one, then creates with the same kind of proof.
    let listed = f.call(&f.owner, Method::GET, "", None, None).await.json();
    let first = listed["webhooks"][0]["id"].as_str().unwrap().to_string();
    let del = f
        .call(
            &f.owner,
            Method::DELETE,
            &format!("/{first}"),
            Some(&proof),
            None,
        )
        .await;
    assert_eq!(del.status, StatusCode::NO_CONTENT, "{}", del.text());
    f.make(&f.owner).await;
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rotate_test_replay_and_delete_work_on_the_organizations_own_hook() {
    let Some(f) = fx().await else { return };
    let hook = f.make(&f.owner).await;
    let id = hook["id"].as_str().unwrap().to_string();
    // Rotate: a new secret, shown once, audited without it.
    let res = f
        .call(
            &f.admin,
            Method::POST,
            &format!("/{id}/rotate-secret"),
            Some(&f.proof(&f.admin).await),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let rotated = res.json()["secret"].as_str().unwrap().to_string();
    assert!(rotated.starts_with("whsec_") && rotated != hook["secret"].as_str().unwrap());
    // Test: a Test event, attempted now. The address does not resolve, so it stays pending for
    // a retry; the request itself is a 200.
    let res = f
        .call(
            &f.admin,
            Method::POST,
            &format!("/{id}/test"),
            Some(&f.proof(&f.admin).await),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["delivery"]["event_type"], "Test");
    assert_eq!(res.json()["status"], "pending");
    // The deliveries list shows it, and a replay of a Test delivery queues a copy.
    let listed = f
        .call(
            &f.admin,
            Method::GET,
            &format!("/{id}/deliveries"),
            None,
            None,
        )
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    let delivery = listed.json()["deliveries"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let res = f
        .call(
            &f.admin,
            Method::POST,
            &format!("/{id}/deliveries/{delivery}/replay"),
            Some(&f.proof(&f.admin).await),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.text());
    assert_eq!(res.json()["replay_of"], json!(delivery));
    // Another organization's delivery id is not found.
    let res = f
        .call(
            &f.admin,
            Method::POST,
            &format!("/{id}/deliveries/{}/replay", Uuid::new_v4()),
            Some(&f.proof(&f.admin).await),
            None,
        )
        .await;
    assert_eq!(code(&res), "delivery_not_found");
    for key in [
        "Organization.Webhook.Secret.Rotated",
        "Organization.Webhook.Tested",
        "Organization.Webhook.Replayed",
    ] {
        let events = f.events(key).await;
        assert_eq!(events.len(), 1, "{key}");
        assert!(!serde_json::to_string(&events[0])
            .unwrap()
            .contains("whsec_"));
    }
    // Delete.
    let res = f
        .call(
            &f.admin,
            Method::DELETE,
            &format!("/{id}"),
            Some(&f.proof(&f.admin).await),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let res = f
        .call(&f.admin, Method::GET, &format!("/{id}"), None, None)
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(f.events("Organization.Webhook.Deleted").await.len(), 1);
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tests_and_replays_have_an_hourly_budget() {
    let Some(f) = fx().await else { return };
    let hook = f.make(&f.owner).await;
    let id = hook["id"].as_str().unwrap().to_string();
    // The create above was the first of twenty.
    let mut refused = None;
    for n in 0..20 {
        let proof = f.proof(&f.owner).await;
        let res = f
            .call(
                &f.owner,
                Method::POST,
                &format!("/{id}/test"),
                Some(&proof),
                None,
            )
            .await;
        if res.status == StatusCode::TOO_MANY_REQUESTS {
            refused = Some(n);
            assert_eq!(code(&res), "rate_limited");
            break;
        }
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }
    assert_eq!(refused, Some(19), "19 tests after the create make twenty");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_hook_stays_suspended_and_is_neither_tested_nor_replayed() {
    let Some(f) = fx().await else { return };
    let hook = f.make(&f.owner).await;
    let id: Uuid = hook["id"].as_str().unwrap().parse().unwrap();
    f.state
        .storage
        .webhooks()
        .suspend_org_hook(id, &f.platform.user.id.to_string())
        .await
        .unwrap()
        .unwrap();
    // The organization sees it, cannot clear it by switching the hook on, and cannot test or
    // replay it.
    let got = f
        .call(&f.owner, Method::GET, &format!("/{id}"), None, None)
        .await
        .json();
    assert!(got["suspended_at"].is_string());
    // The organization is told "platform", not which administrator.
    assert_eq!(got["suspended_by"], json!("platform"));
    let res = f
        .call(
            &f.owner,
            Method::PATCH,
            &format!("/{id}"),
            Some(&f.proof(&f.owner).await),
            Some(json!({"enabled": true})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(res.json()["suspended_at"].is_string());
    let res = f
        .call(
            &f.owner,
            Method::POST,
            &format!("/{id}/test"),
            Some(&f.proof(&f.owner).await),
            None,
        )
        .await;
    assert_eq!(code(&res), "webhook_suspended");
    let res = f
        .call(
            &f.owner,
            Method::POST,
            &format!("/{id}/deliveries/{}/replay", Uuid::new_v4()),
            Some(&f.proof(&f.owner).await),
            None,
        )
        .await;
    assert_eq!(code(&res), "webhook_suspended");
    // A disabled one is not tested either.
    let other = f.make(&f.owner).await;
    let oid = other["id"].as_str().unwrap().to_string();
    f.call(
        &f.owner,
        Method::PATCH,
        &format!("/{oid}"),
        Some(&f.proof(&f.owner).await),
        Some(json!({"enabled": false})),
    )
    .await;
    let res = f
        .call(
            &f.owner,
            Method::POST,
            &format!("/{oid}/test"),
            Some(&f.proof(&f.owner).await),
            None,
        )
        .await;
    assert_eq!(code(&res), "webhook_disabled");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_platform_administrator_reads_here_and_acts_in_the_console() {
    let Some(f) = fx().await else { return };
    let hook = f.make(&f.owner).await;
    let id = hook["id"].as_str().unwrap().to_string();
    let secret = hook["secret"].as_str().unwrap().to_string();
    // On the organization's routes: reads, with the address cut to scheme and host; no writes.
    let listed = f.call(&f.platform, Method::GET, "", None, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
    assert_eq!(
        listed.json()["webhooks"][0]["url"],
        json!("https://hooks.example.invalid")
    );
    assert_eq!(listed.json()["webhooks"][0]["url_masked"], json!(true));
    assert!(!listed.text().contains(&secret));
    let proof = f.proof(&f.platform).await;
    for (method, tail, body) in [
        (
            Method::POST,
            String::new(),
            Some(json!({"url": URL, "events": ["Security.Alert"]})),
        ),
        (
            Method::PATCH,
            format!("/{id}"),
            Some(json!({"description": "x"})),
        ),
        (Method::DELETE, format!("/{id}"), None),
        (Method::POST, format!("/{id}/rotate-secret"), None),
        (Method::POST, format!("/{id}/test"), None),
    ] {
        let res = f
            .call(&f.platform, method.clone(), &tail, Some(&proof), body)
            .await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "{method} {tail}: {}",
            res.text()
        );
        assert_eq!(code(&res), "seat_required");
    }

    // The console lists it with its organization, and suspends, lifts and deletes it.
    let all = f.admin_call(Method::GET, "", None, None).await;
    assert_eq!(all.status, StatusCode::OK, "{}", all.text());
    let ours = all
        .json()
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h["id"] == json!(id))
        .cloned()
        .expect("listed in the console");
    assert_eq!(ours["organization_id"], json!(f.org));
    // Named, so the console need not show a bare id.
    assert!(
        ours["organization_name"]
            .as_str()
            .is_some_and(|n| n.starts_with("OW child ")),
        "{ours}"
    );
    assert_eq!(ours["url"], json!("https://hooks.example.invalid"));
    // Nothing but a suspension can be changed, tested, replayed or rotated from here.
    for (method, tail, body) in [
        (
            Method::PATCH,
            format!("/{id}"),
            json!({"url": "https://x.example.invalid"}),
        ),
        (Method::PATCH, format!("/{id}"), json!({"enabled": false})),
        (Method::PATCH, format!("/{id}"), json!({"description": "x"})),
    ] {
        let proof = f.console_proof(&f.platform).await;
        let res = f
            .admin_call(method, &tail, Some(&proof), Some(body.clone()))
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{body}: {}", res.text());
        assert_eq!(code(&res), "org_webhook_read_only");
    }
    let rotate_proof = f
        .proof_with(&f.platform, "console_secret_rotate", Some("totp"), None)
        .await;
    for (tail, proof) in [
        (format!("/{id}/rotate-secret"), Some(rotate_proof)),
        (format!("/{id}/test"), None),
        (format!("/{id}/deliveries/{}/replay", Uuid::new_v4()), None),
    ] {
        let res = f
            .admin_call(Method::POST, &tail, proof.as_deref(), None)
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{tail}: {}", res.text());
        assert_eq!(code(&res), "org_webhook_read_only", "{tail}");
    }
    // Suspend (no proof), then the organization sees it.
    let res = f
        .admin_call(
            Method::PATCH,
            &format!("/{id}"),
            None,
            Some(json!({"suspended": true})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        res.json()["suspended_by"],
        json!(f.platform.user.id.to_string())
    );
    let got = f
        .call(&f.owner, Method::GET, &format!("/{id}"), None, None)
        .await
        .json();
    assert!(got["suspended_at"].is_string());
    // Lifting needs a console proof.
    let res = f
        .admin_call(
            Method::PATCH,
            &format!("/{id}"),
            None,
            Some(json!({"suspended": false})),
        )
        .await;
    assert_eq!(code(&res), "step_up_required");
    let proof = f.console_proof(&f.platform).await;
    let res = f
        .admin_call(
            Method::PATCH,
            &format!("/{id}"),
            Some(&proof),
            Some(json!({"suspended": false})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["suspended_at"].is_null());
    // Delete.
    let proof = f.console_proof(&f.platform).await;
    let res = f
        .admin_call(Method::DELETE, &format!("/{id}"), Some(&proof), None)
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    let res = f
        .call(&f.owner, Method::GET, &format!("/{id}"), None, None)
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    // The organization's own audit shows what the platform did.
    let updated = f.events("Webhook.Updated").await;
    assert_eq!(updated.len(), 2, "suspend and lift");
    assert_eq!(f.events("Webhook.Deleted").await.len(), 1);
    // A platform webhook cannot be suspended: that is what `enabled` is for.
    let platform_hook = f
        .admin_call(
            Method::POST,
            "",
            Some(&f.console_proof(&f.platform).await),
            Some(json!({"url": URL, "events": ["User.Created"]})),
        )
        .await;
    assert_eq!(
        platform_hook.status,
        StatusCode::CREATED,
        "{}",
        platform_hook.text()
    );
    assert!(platform_hook.json()["organization_id"].is_null());
    let pid = platform_hook.json()["id"].as_str().unwrap().to_string();
    let res = f
        .admin_call(
            Method::PATCH,
            &format!("/{pid}"),
            None,
            Some(json!({"suspended": true})),
        )
        .await;
    assert_eq!(code(&res), "not_an_organization_webhook");
    let proof = f.console_proof(&f.platform).await;
    f.admin_call(Method::DELETE, &format!("/{pid}"), Some(&proof), None)
        .await;
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_parents_hook_hears_the_childs_events_but_its_admin_cannot_manage_the_childs() {
    let Some(f) = fx().await else { return };
    // The parent's own owner is the owner of both here; the parent hook is made by a seat on the
    // parent (the owner holds the owner seat on the child only, so give the parent a seat).
    f.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            f.parent,
            f.owner.user.id,
            MemberRole::Owner,
        ))
        .await
        .unwrap();
    let proof = mint_step_up_proof(
        &f.state,
        f.owner.user.id,
        f.owner.session,
        PURPOSE,
        Some("passkey"),
        Some(f.parent),
    )
    .await;
    let res = call(
        &f.app,
        &f.owner.token,
        Method::POST,
        &format!("/organizations/{}/webhooks", f.parent),
        Some(&proof),
        Some(json!({"url": URL, "events": ["Organization.Membership.Updated"]})),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let parent_hook: Uuid = res.json()["id"].as_str().unwrap().parse().unwrap();
    // Its child's event reaches it, with the child's id.
    let event = lullaby_common::audit::AuditEvent::new(
        lullaby_common::audit::key::ORGANIZATION_MEMBERSHIP_UPDATED,
    )
    .actor(lullaby_common::audit::AuditActor::user(f.owner.user.id))
    .org(f.org);
    f.state.storage.audit().record_event(&event).await.unwrap();
    let page = f
        .state
        .storage
        .webhooks()
        .list_org_deliveries(f.parent, parent_hook, None, 10)
        .await
        .unwrap()
        .unwrap();
    let hit = page
        .deliveries
        .iter()
        .find(|d| d.audit_id == Some(event.id))
        .expect("delivered to the parent's hook");
    assert_eq!(hit.event_type, "Organization.Membership.Updated");
    // The parent's admin has no say over the child's hooks (see the refusal test above), and the
    // child's hook list does not show the parent's.
    let listed = f.call(&f.owner, Method::GET, "", None, None).await.json();
    assert!(listed["webhooks"].as_array().unwrap().is_empty());
    let _ = &f.parent_admin;
    f.cleanup().await;
}
