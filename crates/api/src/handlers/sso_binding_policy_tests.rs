//! The deny-by-default check for SSO-bound sessions (enterprise SSO design §A.5, part 2, commit
//! A7): the route-policy table equals the registered routes, a `Refuse` route is refused, every
//! handler the design names as refused is refused (in the bound org and out of it), and a route
//! with no declaration is refused. Bound sessions are bound by hand (SSO sign-in does not set
//! `sessions.sso_org_id` until A8); each runs with a bearer and a cookie session.
//!
//! DB-backed except the pure checks: DB tests return at once without `TREATO_TEST_DATABASE_URL`.

use axum::http::{Method, StatusCode};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::sso_binding_tests::env;
use crate::middleware::suspension_tests::session_token;
use crate::route_policy::{verify_declared, BoundPolicy, PROTECTED_ROUTES};
use crate::sso_binding::{check, SessionBinding};
use crate::test_support::{test_database_url, test_state, Via};

const BOUND: &str = "sso_session_org_bound";

/// Every protected route has a policy and every policy a route, so a new route is refused until
/// it is classified (and the server will not boot with one that is not).
#[tokio::test(flavor = "multi_thread")]
async fn every_protected_route_has_a_policy_and_every_policy_a_route() {
    let state = test_state().await;
    let (_, recorded) = crate::routes::create_router_recorded(state);
    verify_declared(&recorded).unwrap();
    let protected = recorded
        .iter()
        .filter(|r| r.class == crate::route_policy::RouteClass::Protected)
        .count();
    assert_eq!(protected, PROTECTED_ROUTES.len());
    // The same builder is the source of the boot check.
    assert!(crate::routes::verify_protected_routes(&test_state().await).is_ok());
}

#[test]
fn a_bound_session_on_an_undeclared_route_or_with_no_matched_path_is_refused() {
    let org = Uuid::new_v4();
    let bound = SessionBinding::for_new_session(Uuid::new_v4(), Some(org));
    let free = SessionBinding::unbound(Uuid::new_v4());
    for (method, matched, raw, want_ok) in [
        // Declared, allowed.
        ("GET", Some("/profile"), "/profile", true),
        // Declared Refuse.
        ("GET", Some("/security-score"), "/security-score", false),
        // Not declared at all: refused.
        ("GET", Some("/brand-new-route"), "/brand-new-route", false),
        ("PATCH", Some("/profile"), "/profile", false),
        // No matched path: refused.
        ("GET", None, "/profile", false),
    ] {
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        assert_eq!(
            check(&bound, &method, matched, raw).is_ok(),
            want_ok,
            "bound {method} {matched:?}"
        );
        // An unbound session is never touched by the check.
        assert!(check(&free, &method, matched, raw).is_ok());
    }
    // Rule 1: an `:org_id` that is not the bound org is refused whatever the policy.
    let in_org = format!("/organizations/{org}/members");
    let elsewhere = format!("/organizations/{}/members", Uuid::new_v4());
    let m = Method::GET;
    assert!(check(&bound, &m, Some("/organizations/:org_id/members"), &in_org).is_ok());
    let err = check(
        &bound,
        &m,
        Some("/organizations/:org_id/members"),
        &elsewhere,
    )
    .unwrap_err();
    assert_eq!(err.code(), BOUND);
    // An `:org_id` that is not a uuid is not the bound org either.
    assert!(check(
        &bound,
        &m,
        Some("/organizations/:org_id/members"),
        "/organizations/zzz/members"
    )
    .is_err());
    // Only a template's own `:org_id` segment counts; a literal segment is not compared.
    assert!(check(&bound, &m, Some("/organizations"), "/organizations").is_ok());
    // Every `AllowInOrg` policy is checked with rule 1, so none can be reached out of the org.
    for r in PROTECTED_ROUTES
        .iter()
        .filter(|r| r.bound == BoundPolicy::AllowInOrg)
    {
        let method = Method::from_bytes(r.method.as_bytes()).unwrap();
        let raw = r
            .path
            .replace(":org_id", &Uuid::new_v4().to_string())
            .replace(":user_id", &Uuid::new_v4().to_string())
            .replace(":invitation_id", &Uuid::new_v4().to_string());
        assert!(
            check(&bound, &method, Some(r.path), &raw).is_err(),
            "{} {}",
            r.method,
            r.path
        );
    }
}

/// One test of a `Refuse` route: `GET /security-score` for a bound bearer and a bound cookie
/// session; the same account on an ordinary session reaches it.
#[tokio::test(flavor = "multi_thread")]
async fn a_refuse_route_is_refused_to_a_bound_session() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    for via in Via::BOTH {
        let res = e
            .bound
            .call(&e.app, via, Method::GET, "/security-score", None)
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{via:?}: {}", res.text());
        assert_eq!(res.json()["error"], BOUND, "{via:?}");
    }
    let (plain, _) = session_token(&e.state, &e.user).await;
    let res = crate::handlers::sign_in_experience::tests::authed(
        &e.app,
        Method::GET,
        "/security-score",
        &plain,
        None,
    )
    .await;
    assert_ne!(res.json()["error"], BOUND, "{}", res.text());
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    e.cleanup().await;
}

/// Every route and handler §A.5 names as refused, in the bound org and out of it, with a bound
/// bearer and a bound cookie session. A name is one row of the table in the design.
#[tokio::test(flavor = "multi_thread")]
async fn every_refused_by_name_route_is_refused() {
    if test_database_url().is_none() {
        return;
    }
    let e = env(&[]).await;
    let (o, p) = (e.org, e.other);
    let id = Uuid::new_v4();
    let empty = || Some(json!({}));
    #[allow(clippy::type_complexity)]
    let rows: Vec<(&str, Method, String, Option<Value>)> = vec![
        // The organization itself.
        (
            "update_organization",
            Method::PUT,
            format!("/organizations/{o}"),
            empty(),
        ),
        (
            "archive_organization",
            Method::DELETE,
            format!("/organizations/{o}"),
            None,
        ),
        (
            "remove_sso",
            Method::DELETE,
            format!("/organizations/{o}/sso"),
            None,
        ),
        (
            "configure_saml",
            Method::POST,
            format!("/organizations/{o}/sso/saml"),
            empty(),
        ),
        (
            "refresh_saml_metadata",
            Method::POST,
            format!("/organizations/{o}/sso/saml/refresh-metadata"),
            None,
        ),
        (
            "prepare_saml",
            Method::POST,
            format!("/organizations/{o}/sso/saml/prepare"),
            None,
        ),
        (
            "rotate_sp_key",
            Method::POST,
            format!("/organizations/{o}/sso/saml/sp-key/rotate"),
            None,
        ),
        (
            "promote_sp_key",
            Method::POST,
            format!("/organizations/{o}/sso/saml/sp-key/promote"),
            None,
        ),
        (
            "revoke_sp_key",
            Method::POST,
            format!("/organizations/{o}/sso/saml/sp-key/revoke"),
            None,
        ),
        (
            "cancel_next_sp_key",
            Method::DELETE,
            format!("/organizations/{o}/sso/saml/sp-key/next"),
            None,
        ),
        (
            "configure_oidc",
            Method::POST,
            format!("/organizations/{o}/sso/oidc"),
            empty(),
        ),
        (
            "refresh_oidc_discovery",
            Method::POST,
            format!("/organizations/{o}/sso/oidc/refresh"),
            None,
        ),
        (
            "discard_draft",
            Method::DELETE,
            format!("/organizations/{o}/sso/draft"),
            None,
        ),
        (
            "approve_domain",
            Method::POST,
            format!("/organizations/{o}/domains/{}/approve", Uuid::new_v4()),
            None,
        ),
        (
            "remove_domain",
            Method::DELETE,
            format!("/organizations/{o}/domains/{}", Uuid::new_v4()),
            None,
        ),
        (
            "submit_draft",
            Method::POST,
            format!("/organizations/{o}/sso/draft/submit"),
            None,
        ),
        (
            "approve_draft",
            Method::POST,
            format!("/organizations/{o}/sso/draft/approve"),
            None,
        ),
        (
            "start_test",
            Method::POST,
            format!("/organizations/{o}/sso/tests"),
            Some(json!({ "target": "live", "return_to": "/dashboard" })),
        ),
        (
            "leave",
            Method::POST,
            format!("/organizations/{o}/leave"),
            None,
        ),
        (
            "transfer-ownership",
            Method::POST,
            format!("/organizations/{o}/transfer-ownership"),
            empty(),
        ),
        // One group: children, jit, audit, audit export, domain writes.
        (
            "children",
            Method::POST,
            format!("/organizations/{o}/children"),
            empty(),
        ),
        (
            "jit read",
            Method::GET,
            format!("/organizations/{o}/jit"),
            None,
        ),
        (
            "jit write",
            Method::PUT,
            format!("/organizations/{o}/jit"),
            empty(),
        ),
        (
            "audit",
            Method::GET,
            format!("/organizations/{o}/audit"),
            None,
        ),
        (
            "audit export",
            Method::GET,
            format!("/organizations/{o}/audit/export"),
            None,
        ),
        (
            "domain add",
            Method::POST,
            format!("/organizations/{o}/domains"),
            empty(),
        ),
        (
            "domain verify",
            Method::POST,
            format!("/organizations/{o}/domains/{id}/verify"),
            None,
        ),
        // Another org's people handlers: rule 1.
        (
            "add_member of another org",
            Method::POST,
            format!("/organizations/{p}/members"),
            empty(),
        ),
        (
            "update_member_role of another org",
            Method::PUT,
            format!("/organizations/{p}/members/{id}"),
            Some(json!("member")),
        ),
        (
            "remove_member of another org",
            Method::DELETE,
            format!("/organizations/{p}/members/{id}"),
            None,
        ),
        (
            "members of another org",
            Method::GET,
            format!("/organizations/{p}/members"),
            None,
        ),
        (
            "create an organization",
            Method::POST,
            "/organizations".into(),
            empty(),
        ),
        (
            "accept an invitation",
            Method::POST,
            "/organizations/invitations/token/accept".into(),
            None,
        ),
        // Credentials, social, sessions, consents, export, apps.
        (
            "add_credential",
            Method::POST,
            "/credentials".into(),
            empty(),
        ),
        (
            "set_primary_credential",
            Method::PUT,
            format!("/credentials/{id}/primary"),
            None,
        ),
        (
            "detach_credential",
            Method::DELETE,
            format!("/credentials/{id}"),
            None,
        ),
        (
            "link_social_account",
            Method::POST,
            "/social/link".into(),
            empty(),
        ),
        (
            "unlink_social_account",
            Method::DELETE,
            "/social/accounts/google".into(),
            None,
        ),
        (
            "revoke_all_sessions",
            Method::POST,
            "/sessions/revoke-all".into(),
            None,
        ),
        (
            "revoke_other_health_sessions",
            Method::POST,
            "/v1/sessions/revoke-others".into(),
            None,
        ),
        (
            "withdraw_consent",
            Method::DELETE,
            "/account/consents/marketing".into(),
            None,
        ),
        (
            "grant_consent (marketing)",
            Method::POST,
            "/account/consents".into(),
            Some(json!({"purpose": "marketing", "channel": "web"})),
        ),
        (
            "list_consents",
            Method::GET,
            "/account/consents".into(),
            None,
        ),
        ("export_data", Method::GET, "/account/export".into(), None),
        (
            "create_rights_request",
            Method::POST,
            "/account/rights-requests".into(),
            empty(),
        ),
        (
            "revoke_app",
            Method::DELETE,
            "/apps/some-client".into(),
            None,
        ),
        // Factor routes, password, phone, email change, recovery, merge, api keys, deletion,
        // devices, groups: one row each.
        ("totp_setup", Method::POST, "/2fa/totp/setup".into(), None),
        (
            "totp_enable",
            Method::POST,
            "/2fa/totp/enable".into(),
            empty(),
        ),
        ("totp_disable", Method::DELETE, "/2fa/totp".into(), None),
        (
            "passkey_register_start",
            Method::POST,
            "/2fa/passkey/register/start".into(),
            None,
        ),
        (
            "passkey_delete",
            Method::DELETE,
            format!("/2fa/passkeys/{id}"),
            None,
        ),
        (
            "backup_regenerate",
            Method::POST,
            "/2fa/backup/regenerate".into(),
            None,
        ),
        (
            "passkey_promote",
            Method::GET,
            "/passkey/promote".into(),
            None,
        ),
        (
            "start_enrollment",
            Method::POST,
            "/v1/security/passkey-enrollments".into(),
            empty(),
        ),
        ("change_password", Method::PUT, "/password".into(), empty()),
        (
            "set_phone_password",
            Method::POST,
            "/phone/password".into(),
            empty(),
        ),
        (
            "phone_attach_send",
            Method::POST,
            "/phone/attach/send".into(),
            empty(),
        ),
        (
            "request_email_change",
            Method::POST,
            "/account/email/change".into(),
            empty(),
        ),
        (
            "add_recovery_contact",
            Method::POST,
            "/recovery/contacts".into(),
            empty(),
        ),
        (
            "initiate_merge",
            Method::POST,
            "/merge/initiate".into(),
            empty(),
        ),
        (
            "create_api_key",
            Method::POST,
            "/account/api-keys".into(),
            empty(),
        ),
        ("delete_account", Method::DELETE, "/account".into(), None),
        (
            "start_deletion_otp",
            Method::POST,
            "/v1/security/deletion-otp".into(),
            None,
        ),
        (
            "revoke_all_trusted_devices",
            Method::POST,
            "/account/devices/revoke-all".into(),
            None,
        ),
        ("create_group", Method::POST, "/groups".into(), empty()),
        ("update_profile", Method::PUT, "/profile".into(), empty()),
        // The code route stays refused; the step-up route (A13a) serves a bound session only the
        // org-scoped purposes and widening, so a person-scoped purpose is refused by name.
        (
            "send_step_up_code",
            Method::POST,
            "/account/step-up/otp".into(),
            None,
        ),
        (
            "complete_step_up_person_scoped",
            Method::POST,
            "/account/step-up".into(),
            Some(json!({"purpose": "password_change", "method": "totp", "code": "123456"})),
        ),
    ];
    for via in Via::BOTH {
        for (name, method, uri, body) in &rows {
            let res = e
                .bound
                .call(&e.app, via, method.clone(), uri, body.clone())
                .await;
            assert_eq!(
                res.status,
                StatusCode::FORBIDDEN,
                "{via:?} {name}: {}",
                res.text()
            );
            assert_eq!(res.json()["error"], BOUND, "{via:?} {name}: {}", res.text());
        }
    }
    // None of the refusals changed anything: the organization is still there and active.
    let org = e
        .state
        .storage
        .organizations()
        .get_organization(o)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(org.status, treato_common::OrganizationStatus::Active);
    e.cleanup().await;
}
