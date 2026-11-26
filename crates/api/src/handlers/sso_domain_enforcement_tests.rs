//! Enforcement per domain (enterprise SSO design, Phase B, commit B3c): `enforce_sso` applies
//! to the addresses of an **enforced** approved domain only, and only through the first branch of
//! the sign-in policy; password-off still applies to every governed domain.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use chrono::Utc;
use lullaby_common::OrganizationSettings;
use uuid::Uuid;

use super::org_sign_in::{require_org_sign_in, SignInError, SignInMethod, SSO_REQUIRED};
use super::sso_approval_tests::{fx, Fx};
use super::sso_domain_approval_tests::{add_domain, identify, user_on};
use crate::test_support::test_database_url;

async fn set_settings(fx: &Fx, enforce_sso: bool, allow_password_login: bool) {
    let org = fx
        .state
        .storage
        .organizations()
        .get_organization(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    let settings = OrganizationSettings {
        enforce_sso,
        allow_password_login,
        ..org.settings.clone()
    };
    fx.state
        .storage
        .organizations()
        .update_profile_and_settings(fx.org.id, &org.name, &org.slug, &settings, Utc::now())
        .await
        .unwrap();
}

async fn set_enforced(id: Uuid, enforced: bool) {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query("UPDATE domain_verifications SET enforced = $2 WHERE id = $1")
        .bind(id)
        .bind(enforced)
        .execute(&pool)
        .await
        .unwrap();
}

/// `Some(error)` when the policy refuses the sign-in, `None` when it lets it through.
async fn refusal(fx: &Fx, user: &lullaby_common::User, method: SignInMethod) -> Option<String> {
    match require_org_sign_in(&fx.state, user, method).await {
        Ok(()) => None,
        Err(SignInError::OrgPolicy(r)) => Some(r.error.to_string()),
        Err(other) => panic!("{other:?}"),
    }
}

const ALL_FIRST_FACTORS: [SignInMethod; 6] = [
    SignInMethod::Password,
    SignInMethod::EmailOtp,
    SignInMethod::MagicLink,
    SignInMethod::PhoneOtp,
    SignInMethod::Passkey,
    SignInMethod::Ldap,
];

#[tokio::test(flavor = "multi_thread")]
async fn enforce_sso_applies_to_the_enforced_domain_and_password_off_to_both() {
    let Some(fx) = fx().await else { return };
    fx.go_live("live-client").await;
    // Two approved domains: the first enforced (as the migration leaves existing ones), the
    // second approved and not yet enforced (how a newly approved domain starts).
    let (_, enforced_domain) = add_domain(&fx, "hosp", true, true).await;
    let (second_id, second_domain) = add_domain(&fx, "annex", true, true).await;
    set_enforced(second_id, false).await;
    let on_enforced = user_on(&fx, &enforced_domain).await;
    let on_second = user_on(&fx, &second_domain).await;

    // Enforcement on, the password kept as the IdP-outage fallback.
    set_settings(&fx, true, true).await;
    for method in ALL_FIRST_FACTORS {
        let fallback = matches!(
            method,
            SignInMethod::Password | SignInMethod::Ldap | SignInMethod::Passkey
        );
        assert_eq!(
            refusal(&fx, &on_enforced, method).await,
            (!fallback).then(|| SSO_REQUIRED.to_string()),
            "enforced domain, {method:?}"
        );
        assert_eq!(
            refusal(&fx, &on_second, method).await,
            None,
            "unenforced domain, {method:?}"
        );
    }

    // The password off: every refused method on the enforced domain, and on the other domain
    // only the password and LDAP (the password-off branch ignores `enforced`, QB2).
    set_settings(&fx, true, false).await;
    for method in ALL_FIRST_FACTORS {
        assert_eq!(
            refusal(&fx, &on_enforced, method).await.as_deref(),
            Some(SSO_REQUIRED),
            "enforced domain, password off, {method:?}"
        );
        let password = matches!(method, SignInMethod::Password | SignInMethod::Ldap);
        assert_eq!(
            refusal(&fx, &on_second, method).await.is_some(),
            password,
            "unenforced domain, password off, {method:?}"
        );
    }

    // Enforcement off: nothing is refused but the password-off branch.
    set_settings(&fx, false, false).await;
    assert_eq!(
        refusal(&fx, &on_enforced, SignInMethod::EmailOtp).await,
        None
    );
    assert!(refusal(&fx, &on_enforced, SignInMethod::Password)
        .await
        .is_some());
    for u in [on_enforced, on_second] {
        let _ = fx.state.storage.users().delete(u.id).await;
    }
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn identify_reports_required_and_the_methods_per_domain() {
    let Some(fx) = fx().await else { return };
    fx.go_live("live-client").await;
    let (_, enforced_domain) = add_domain(&fx, "hosp", true, true).await;
    let (second_id, second_domain) = add_domain(&fx, "annex", true, true).await;
    set_enforced(second_id, false).await;
    set_settings(&fx, true, false).await;

    let on_enforced = identify(&fx, &format!("a@{enforced_domain}")).await;
    assert_eq!(on_enforced["status"], "sso");
    assert_eq!(on_enforced["sso"]["required"], true);
    assert_eq!(on_enforced["methods"], serde_json::json!(["sso"]));

    let on_second = identify(&fx, &format!("b@{second_domain}")).await;
    assert_eq!(on_second["status"], "sso");
    assert_eq!(on_second["sso"]["required"], false);
    let methods = on_second["methods"].as_array().unwrap();
    assert_eq!(methods[0], "sso");
    assert!(
        methods.len() > 1,
        "the email methods are offered: {methods:?}"
    );
    fx.cleanup().await;
}
