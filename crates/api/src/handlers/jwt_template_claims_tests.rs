//! JWT templates in access tokens (Wave 4, T2): a template's claims ride in `lullaby.custom` of its
//! own client's access tokens and nowhere else, read only the closed sources, and a bound
//! (SSO) session reads only its bound organization.
//!
//! DB-backed: every test returns at once without `LULLABY_TEST_DATABASE_URL`.

use axum::http::{Method, StatusCode};
use base64::Engine;
use lullaby_common::jwt_template::JwtTemplate;
use lullaby_common::{MemberRole, OAuthClient, Organization, OrganizationMember, User};
use lullaby_core::PasswordService;
use serde_json::{json, Value};
use uuid::Uuid;

use super::claims::{build_lullaby_claims_for_session, ClaimsRequest};
use crate::sso_binding::SessionBinding;
use crate::test_support::{app_for, request_json, test_database_url, test_state};
use crate::AppState;

const PASSWORD: &str = "Str0ng-Passw0rd";
/// Strings that must never reach a token: they sit in private metadata.
const USER_SECRET: &str = "user-private-marker-7731";
const ORG_SECRET: &str = "org-private-marker-5519";

fn payload(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).expect("a JWT");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(part)
        .expect("base64url payload");
    serde_json::from_slice(&bytes).expect("json payload")
}

struct Fx {
    state: AppState,
    app: axum::Router,
    user: User,
    /// The user's organization, with public metadata `{"plan": "pro"}`.
    org: Organization,
    /// A second one, `{"plan": "enterprise"}`.
    other: Organization,
    /// A client with a template.
    with: String,
    /// A client with none.
    without: String,
}

async fn org_for(state: &AppState, user: &User, plan: &str) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Tpl {tag}"), format!("tpl-{tag}"), user.id);
    let orgs = state.storage.organizations();
    orgs.create_organization(&org).await.unwrap();
    orgs.add_member(&OrganizationMember::new(org.id, user.id, MemberRole::Admin))
        .await
        .unwrap();
    orgs.set_metadata(
        org.id,
        Some(&json!({ "plan": plan })),
        Some(&json!({ "internal_note": ORG_SECRET })),
    )
    .await
    .unwrap();
    org
}

async fn client(state: &AppState, tag: &str) -> String {
    let id = format!("tpl-{tag}-{}", Uuid::new_v4().simple());
    state
        .storage
        .clients()
        .upsert(&OAuthClient::new(
            id.clone(),
            "Template test".into(),
            vec!["https://app.example.invalid/cb".into()],
            vec!["openid".into(), "profile".into()],
        ))
        .await
        .unwrap();
    id
}

/// The template every test saves: both metadata sources, org facts, a literal, and names that try
/// to look like registered and Lullaby claims.
fn template() -> Value {
    json!({
        "department": {"from": "user.public_metadata.department", "default": "general"},
        "plan":      {"from": "org.public_metadata.plan"},
        "org_slug":  {"from": "org.slug"},
        "role":      {"from": "membership.role"},
        "tier":      {"literal": "gold"},
        "roles":     {"literal": "shadow"},
        "org_id":    {"literal": "shadow"},
        "scope":     {"literal": "shadow"},
        "sub":       {"literal": "shadow"},
    })
}

async fn fx() -> Fx {
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let hash = PasswordService::hash_async(PASSWORD.to_string())
        .await
        .unwrap();
    let mut user = User::new(
        format!("tpl-{}@example.invalid", Uuid::new_v4().simple()),
        hash,
    );
    user.email_verified = true;
    state.storage.users().create(&user).await.unwrap();
    crate::test_support::ensure_test_vocabulary().await;
    state
        .storage
        .rbac()
        .assign_global_role(user.id, crate::test_support::TEST_GLOBAL_ROLE, None)
        .await
        .unwrap();
    state
        .storage
        .user_admin()
        .set_metadata(
            user.id,
            Some(&json!({"department": "engineering"})),
            Some(&json!({"ssn": USER_SECRET})),
            user.id,
        )
        .await
        .unwrap();
    let org = org_for(&state, &user, "pro").await;
    let other = org_for(&state, &user, "enterprise").await;
    let with = client(&state, "with").await;
    let without = client(&state, "without").await;
    state
        .storage
        .jwt_templates()
        .save(&with, &template(), 0, None)
        .await
        .unwrap();
    Fx {
        state,
        app,
        user,
        org,
        other,
        with,
        without,
    }
}

impl Fx {
    async fn login(&self, client_id: &str) -> Value {
        let res = request_json(
            &self.app,
            Method::POST,
            "/login",
            &json!({"email": self.user.email, "password": PASSWORD, "client_id": client_id}),
        )
        .await;
        assert_eq!(
            res.status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&res.body)
        );
        res.json()
    }

    async fn claims(
        &self,
        binding: &SessionBinding,
        org: Option<Uuid>,
        client_id: Option<&str>,
    ) -> Value {
        let claims = build_lullaby_claims_for_session(
            &self.state,
            &ClaimsRequest::new(self.user.id, binding)
                .org(org, None)
                .client(client_id),
        )
        .await
        .expect("a lullaby block");
        serde_json::to_value(claims).unwrap()
    }

    async fn cleanup(self) {
        let orgs = self.state.storage.organizations();
        let _ = orgs.delete_organization(self.org.id).await;
        let _ = orgs.delete_organization(self.other.id).await;
        let _ = self.state.storage.clients().delete(&self.with).await;
        let _ = self.state.storage.clients().delete(&self.without).await;
        let _ = self.state.storage.users().delete(self.user.id).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn template_adds_custom_for_its_client_only() {
    if test_database_url().is_none() {
        return;
    }
    let f = fx().await;

    // Signed in on the client with the template: its claims are in lullaby.custom.
    let body = f.login(&f.with).await;
    let with = payload(body["access_token"].as_str().unwrap());
    assert_eq!(
        with["lullaby"]["custom"],
        json!({
            "department": "engineering",
            "tier": "gold",
            "roles": "shadow",
            "org_id": "shadow",
            "scope": "shadow",
            "sub": "shadow",
        }),
        "no active organization on a fresh sign-in: the org sources leave their claims out"
    );
    // Nothing the template named reached the top level of the token (a template cannot shadow
    // `sub`, `roles`, `org_id` or `scope`), and the registered claims are the user's.
    assert_eq!(with["sub"], f.user.id.to_string());
    for name in ["department", "tier", "plan", "roles", "org_id", "scope"] {
        assert!(with.get(name).is_none(), "{name} leaked to the top level");
    }
    assert_eq!(
        with["lullaby"]["global_roles"],
        json!([crate::test_support::TEST_GLOBAL_ROLE])
    );

    // The same user on a client with no template: the same block without `custom`.
    let body_without = f.login(&f.without).await;
    let mut without = payload(body_without["access_token"].as_str().unwrap());
    assert!(without["lullaby"].get("custom").is_none());
    let mut stripped = with.clone();
    stripped["lullaby"]
        .as_object_mut()
        .unwrap()
        .remove("custom");
    for v in [&mut stripped, &mut without] {
        for field in ["iat", "exp", "jti", "sid", "aud"] {
            v.as_object_mut().unwrap().remove(field);
        }
    }
    assert_eq!(
        stripped, without,
        "only lullaby.custom differs between the two apps"
    );

    // A refresh keeps the app's claims, and a change to the template shows in the next mint.
    let res = request_json(
        &f.app,
        Method::POST,
        "/refresh",
        &json!({"refresh_token": body["refresh_token"], "client_id": f.with}),
    )
    .await;
    assert_eq!(
        res.status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&res.body)
    );
    let refreshed: Value = res.json();
    let refreshed = payload(refreshed["access_token"].as_str().unwrap());
    assert_eq!(refreshed["lullaby"]["custom"], with["lullaby"]["custom"]);
    f.state
        .storage
        .jwt_templates()
        .save(&f.with, &json!({"tier": {"literal": "silver"}}), 1, None)
        .await
        .unwrap();
    let again = f.login(&f.with).await;
    assert_eq!(
        payload(again["access_token"].as_str().unwrap())["lullaby"]["custom"],
        json!({"tier": "silver"})
    );

    // Private metadata is not a source: no token carries either marker.
    let all = format!("{with}{without}{refreshed}");
    assert!(!all.contains(USER_SECRET) && !all.contains(ORG_SECRET));
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn org_sources_read_the_active_organization_and_only_for_the_templates_client() {
    if test_database_url().is_none() {
        return;
    }
    let f = fx().await;
    let free = SessionBinding::unbound(Uuid::new_v4());

    let claims = f.claims(&free, Some(f.org.id), Some(&f.with)).await;
    assert_eq!(claims["custom"]["plan"], "pro");
    assert_eq!(claims["custom"]["org_slug"], f.org.slug);
    assert_eq!(claims["custom"]["role"], claims["active_org"]["role"]);
    assert_eq!(claims["custom"]["department"], "engineering");

    // The other organization is the active one: its facts.
    let claims = f.claims(&free, Some(f.other.id), Some(&f.with)).await;
    assert_eq!(claims["custom"]["plan"], "enterprise");
    assert_eq!(claims["custom"]["org_slug"], f.other.slug);

    // No client, another client, a client with no template: no `custom`.
    for client_id in [None, Some(f.without.as_str()), Some("not-a-client")] {
        let claims = f.claims(&free, Some(f.org.id), client_id).await;
        assert!(claims.get("custom").is_none(), "{client_id:?}");
        assert!(claims.get("custom_truncated").is_none());
    }
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bound_session_reads_bound_org_only() {
    if test_database_url().is_none() {
        return;
    }
    let f = fx().await;
    let bound = SessionBinding::for_new_session(Uuid::new_v4(), Some(f.org.id));

    // Active organization = the bound one: its metadata.
    let claims = f.claims(&bound, Some(f.org.id), Some(&f.with)).await;
    assert_eq!(claims["sso_org"], f.org.id.to_string());
    assert_eq!(claims["custom"]["plan"], "pro");
    assert_eq!(claims["custom"]["org_slug"], f.org.slug);

    // Asking for the other organization drops it from the claims (the bound builder's rule), so
    // the org sources read nothing: the claims are left out, never read from `other`.
    let claims = f.claims(&bound, Some(f.other.id), Some(&f.with)).await;
    assert!(claims["active_org"].is_null());
    let custom = &claims["custom"];
    assert!(custom.get("plan").is_none() && custom.get("org_slug").is_none());
    assert!(!custom.to_string().contains("enterprise"));
    assert!(!custom.to_string().contains(&f.other.slug));
    // The user's own public metadata and literals still render.
    assert_eq!(custom["department"], "engineering");
    assert_eq!(custom["tier"], "gold");
    f.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stored_template_that_no_longer_validates_changes_nothing() {
    if test_database_url().is_none() {
        return;
    }
    let f = fx().await;
    // A row written around the model (a source that is not in the closed list).
    sqlx_set_claims(&f, &json!({"leak": {"from": "user.private_metadata.ssn"}})).await;
    let claims = f
        .claims(
            &SessionBinding::unbound(Uuid::new_v4()),
            None,
            Some(&f.with),
        )
        .await;
    assert!(claims.get("custom").is_none());
    assert!(!claims.to_string().contains(USER_SECRET));
    // And the mint did not fail.
    let body = f.login(&f.with).await;
    assert!(!body["access_token"].as_str().unwrap().is_empty());
    f.cleanup().await;
}

async fn sqlx_set_claims(f: &Fx, claims: &Value) {
    let url = test_database_url().unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    sqlx::query("UPDATE jwt_templates SET claims = $2 WHERE client_id = $1")
        .bind(&f.with)
        .bind(claims)
        .execute(&pool)
        .await
        .unwrap();
}

#[test]
fn the_model_used_here_is_the_closed_one() {
    // The fixture template is valid, so a failure above is the code's, not the fixture's.
    assert!(JwtTemplate::parse(&json!({ "claims": template() })).is_ok());
}
