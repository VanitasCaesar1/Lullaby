//! The SP key life cycle through the router (enterprise SSO phase C, C9): rotate, promote,
//! cancel, revoke, who may do it and with what proof, what each step does to the metadata and to
//! decryption, and the alerts. Children of `sso_saml_tests` for its fixture and IdP.

use super::encrypted::{encrypted_response, sp_cert, Cipher_};
use super::*;

use crate::middleware::suspension_tests::session_token;
use crate::test_support::mint_step_up_proof;

const PURPOSE: &str = "sso_sp_key_change";

fn verified() -> OrgOpts {
    OrgOpts {
        verified_domain: true,
        ..OrgOpts::default()
    }
}

fn uri(fx: &Fixture, suffix: &str) -> String {
    format!("/organizations/{}/sso/saml/sp-key{suffix}", fx.org.id)
}

#[derive(Clone, Copy)]
enum Proof {
    None,
    /// An anchored authenticator proof for the fixture's organization, purpose `sso_sp_key_change`.
    Anchored,
    /// The same, anchored for another organization.
    OtherOrg,
    /// The right purpose, but not an anchored method (an e-mail code).
    EmailCode,
    /// An anchored proof of another purpose.
    OtherPurpose,
}

async fn as_owner(
    env: &Env,
    fx: &Fixture,
    method: Method,
    suffix: &str,
    proof: Proof,
) -> TestResponse {
    let (token, session) = session_token(&env.state, &fx.owner).await;
    let minted = |purpose: &str, method: Option<&str>, anchor: Option<Uuid>| {
        let state = env.state.clone();
        let (user, purpose, method) =
            (fx.owner.id, purpose.to_string(), method.map(str::to_string));
        async move {
            mint_step_up_proof(&state, user, session, &purpose, method.as_deref(), anchor).await
        }
    };
    let proof = match proof {
        Proof::None => None,
        Proof::Anchored => Some(minted(PURPOSE, Some("totp"), Some(fx.org.id)).await),
        Proof::OtherOrg => Some(minted(PURPOSE, Some("totp"), Some(Uuid::new_v4())).await),
        Proof::EmailCode => Some(minted(PURPOSE, Some("email_code"), Some(fx.org.id)).await),
        Proof::OtherPurpose => {
            Some(minted("sso_policy_change", Some("totp"), Some(fx.org.id)).await)
        }
    };
    send_as(env, &uri(fx, suffix), method, &token, proof.as_deref()).await
}

async fn send_as(
    env: &Env,
    uri: &str,
    method: Method,
    token: &str,
    proof: Option<&str>,
) -> TestResponse {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-real-ip", "49.36.10.50");
    if let Some(p) = proof {
        b = b.header("x-lullaby-step-up", p);
    }
    send(&env.app, b.body(Body::empty()).unwrap()).await
}

async fn rows(env: &Env, fx: &Fixture) -> Vec<lullaby_storage::saml_sp_keys::SpKeyRow> {
    env.state
        .storage
        .saml_sp_keys()
        .list_for_org(fx.org.id)
        .await
        .unwrap()
}

fn status_of(rows: &[lullaby_storage::saml_sp_keys::SpKeyRow], s: &str) -> Vec<Uuid> {
    rows.iter()
        .filter(|r| r.status.map(|x| x.as_str()) == Some(s))
        .map(|r| r.id)
        .collect()
}

async fn metadata(env: &Env, fx: &Fixture) -> String {
    request(
        &env.app,
        Method::GET,
        &format!("/sso/saml/{}/metadata", fx.slug),
    )
    .await
    .text()
}

fn b64_der(der: &[u8]) -> String {
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der)
}

async fn events(
    env: &Env,
    fx: &Fixture,
    key: &str,
) -> Vec<lullaby_common::audit::StoredAuditEvent> {
    env.state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(fx.org.id),
            key_prefix: Some(key.to_string()),
            limit: 50,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
}

#[tokio::test(flavor = "multi_thread")]
async fn rotate_creates_a_next_key_and_metadata_lists_both() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    let old = sp_cert(&env, &fx).await;
    let res = as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["sp_key"]["status"], "ready");
    assert!(
        body["sp_key"]["next"]["certificate_sha256"].is_string(),
        "{body}"
    );
    assert!(!res.text().contains("PRIVATE"));
    let all = rows(&env, &fx).await;
    assert_eq!(status_of(&all, "active").len(), 1);
    assert_eq!(status_of(&all, "next").len(), 1);
    // Both certificates are published, each as a signing and an encryption descriptor.
    let xml = metadata(&env, &fx).await;
    assert_eq!(xml.matches("<md:KeyDescriptor").count(), 4, "{xml}");
    let next_der = env
        .state
        .saml_keys
        .keys_for(fx.org.id)
        .await
        .unwrap()
        .unwrap()
        .next
        .clone()
        .expect("a next key")
        .certificate_der;
    assert!(xml.contains(&b64_der(&old)) && xml.contains(&b64_der(&next_der)));
    // One at a time.
    let again = as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.json()["error"], "next_key_exists");
    // Audited, with the step and no key.
    let rotated = events(&env, &fx, "Organization.Sso.SpKeyRotated").await;
    assert_eq!(rotated.len(), 1);
    assert_eq!(rotated[0].metadata.as_ref().unwrap()["step"], "published");
    assert!(!format!("{rotated:?}").contains(&b64_der(&next_der)));
    // Cancel drops it again.
    let res = as_owner(&env, &fx, Method::DELETE, "/next", Proof::Anchored).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(status_of(&rows(&env, &fx).await, "next").len(), 0);
    assert_eq!(
        metadata(&env, &fx)
            .await
            .matches("<md:KeyDescriptor")
            .count(),
        2
    );
    let none = as_owner(&env, &fx, Method::DELETE, "/next", Proof::Anchored).await;
    assert_eq!(none.json()["error"], "no_next_key");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rotate_without_an_active_key_is_refused() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(
        &env,
        OrgOpts {
            client_without_redirect: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "sp_key_missing");
    assert!(rows(&env, &fx).await.is_empty());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn promote_makes_next_active_and_retires_the_old_for_seven_days() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    let none = as_owner(&env, &fx, Method::POST, "/promote", Proof::Anchored).await;
    assert_eq!(none.json()["error"], "no_next_key");
    let old_id = status_of(&rows(&env, &fx).await, "active")[0];
    let old_der = sp_cert(&env, &fx).await;
    as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored).await;
    let next_id = status_of(&rows(&env, &fx).await, "next")[0];
    let res = as_owner(&env, &fx, Method::POST, "/promote", Proof::Anchored).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let all = rows(&env, &fx).await;
    assert_eq!(status_of(&all, "active"), vec![next_id]);
    assert_eq!(status_of(&all, "retired"), vec![old_id]);
    assert!(status_of(&all, "next").is_empty());
    let retired = all.iter().find(|r| r.id == old_id).unwrap();
    let hours = (retired.wipe_after.unwrap() - Utc::now()).num_hours();
    assert!((166..=168).contains(&hours), "{hours} hours");
    assert!(
        retired.private_sealed.is_some(),
        "kept for decryption until it is wiped"
    );
    // The metadata publishes the new certificate only (two descriptors), never the retired one.
    let xml = metadata(&env, &fx).await;
    assert_eq!(xml.matches("<md:KeyDescriptor").count(), 2, "{xml}");
    assert!(!xml.contains(&b64_der(&old_der)));
    assert_ne!(sp_cert(&env, &fx).await, old_der, "the signing key changed");
    let promoted = events(&env, &fx, "Organization.Sso.SpKeyRotated").await;
    assert!(promoted
        .iter()
        .any(|e| e.metadata.as_ref().unwrap()["step"] == "promoted"));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_promote_while_a_retired_key_is_unwiped_is_409() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored).await;
    assert_eq!(
        as_owner(&env, &fx, Method::POST, "/promote", Proof::Anchored)
            .await
            .status,
        StatusCode::OK
    );
    // A rotation inside the week is allowed; promoting it is not: it would need a second
    // retired key.
    as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored).await;
    let before = rows(&env, &fx).await;
    let res = as_owner(&env, &fx, Method::POST, "/promote", Proof::Anchored).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "retired_key_pending");
    let after = rows(&env, &fx).await;
    assert_eq!(
        before.iter().map(|r| (r.id, r.status)).collect::<Vec<_>>(),
        after.iter().map(|r| (r.id, r.status)).collect::<Vec<_>>(),
        "nothing changed"
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_retired_key_still_decrypts_then_is_wiped() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    let old_cert = sp_cert(&env, &fx).await;
    as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored).await;
    as_owner(&env, &fx, Method::POST, "/promote", Proof::Anchored).await;
    // An IdP that has not imported the new certificate yet still encrypts to the old one: the
    // retired key decrypts it, through the whole ACS.
    let sign_in = |cipher: Cipher_| {
        let (env, fx, cert) = (&env, &fx, old_cert.clone());
        async move {
            let (relay, request_id, cookie) = start(env, fx).await;
            let response = encrypted_response(env, &fx.spec(&request_id), &cert, cipher);
            post_acs_with(env, &fx.slug, &response, Some(&relay), Some(&cookie)).await
        }
    };
    assert_signed_in(&sign_in(Cipher_::Aes128Gcm).await);
    // A week later the daily task wipes it, and the same message no longer decrypts.
    sqlx::query("UPDATE saml_sp_keys SET wipe_after = NOW() - interval '1 minute' WHERE organization_id = $1 AND status = 'retired'")
        .bind(fx.org.id)
        .execute(&sqlx::PgPool::connect(&test_database_url().unwrap()).await.unwrap())
        .await
        .unwrap();
    let wiped = crate::handlers::sso_cert_notice::wipe_sp_keys(&env.state, Utc::now())
        .await
        .unwrap();
    assert!(wiped >= 1);
    let all = rows(&env, &fx).await;
    let gone = all
        .iter()
        .filter(|r| r.status.map(|s| s.as_str()) == Some("revoked"))
        .count();
    assert_eq!(gone, 1);
    assert!(all
        .iter()
        .filter(|r| r.status.map(|s| s.as_str()) == Some("revoked"))
        .all(|r| r.private_sealed.is_none() && r.wiped_at.is_some()));
    assert_refused(&sign_in(Cipher_::Aes128Gcm).await, "sso_provider_error");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_daily_wipe_runs_for_an_org_whose_connection_is_gone() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored).await;
    as_owner(&env, &fx, Method::POST, "/promote", Proof::Anchored).await;
    // The connection is removed; the retired key's week is over.
    sqlx::query("UPDATE organizations SET sso_config = NULL WHERE id = $1")
        .bind(fx.org.id)
        .execute(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    sqlx::query("UPDATE saml_sp_keys SET wipe_after = NOW() - interval '1 minute' WHERE organization_id = $1 AND status = 'retired'")
        .bind(fx.org.id)
        .execute(&sqlx::PgPool::connect(&test_database_url().unwrap()).await.unwrap())
        .await
        .unwrap();
    crate::handlers::sso_cert_notice::wipe_sp_keys(&env.state, Utc::now())
        .await
        .unwrap();
    assert!(status_of(&rows(&env, &fx).await, "retired").is_empty());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_wipes_every_key_and_creates_a_new_one_in_one_transaction() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    let old = sp_cert(&env, &fx).await;
    // An active, a next and a retired key: three to wipe.
    as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored).await;
    as_owner(&env, &fx, Method::POST, "/promote", Proof::Anchored).await;
    as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored).await;
    assert_eq!(rows(&env, &fx).await.len(), 3);
    let res = as_owner(&env, &fx, Method::POST, "/revoke", Proof::Anchored).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["wiped"], 3);
    let all = rows(&env, &fx).await;
    assert_eq!(all.len(), 4);
    assert_eq!(status_of(&all, "active").len(), 1);
    assert_eq!(status_of(&all, "revoked").len(), 3);
    assert!(all
        .iter()
        .filter(|r| r.status.map(|s| s.as_str()) == Some("revoked"))
        .all(|r| r.private_sealed.is_none() && r.wiped_at.is_some()));
    // The new key is in place at once: the metadata shows it and not the old one.
    let xml = metadata(&env, &fx).await;
    assert_eq!(xml.matches("<md:KeyDescriptor").count(), 2);
    assert!(!xml.contains(&b64_der(&old)));
    assert_ne!(sp_cert(&env, &fx).await, old);
    // A server that cannot generate a key changes nothing: the keys are still there.
    let mut env = env;
    let url = test_database_url().unwrap();
    let storage =
        lullaby_storage::Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
            .await
            .unwrap()
            .with_secret_box(std::sync::Arc::new(
                lullaby_common::SecretBox::parse("").unwrap(),
            ));
    let keep = std::mem::replace(
        &mut env.state.saml_keys,
        lullaby_core::SamlKeys::new(std::sync::Arc::new(storage)),
    );
    env.app = app_for(env.state.clone()).await;
    let res = as_owner(&env, &fx, Method::POST, "/revoke", Proof::Anchored).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "secrets_master_key_required");
    assert_eq!(rows(&env, &fx).await.len(), 4, "nothing was wiped");
    assert_eq!(status_of(&rows(&env, &fx).await, "active").len(), 1);
    env.state.saml_keys = keep;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rotate_needs_an_anchored_proof_and_a_setup_link_cannot_call_it() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    for (proof, what) in [
        (Proof::None, "no proof"),
        (Proof::OtherOrg, "a proof anchored for another organization"),
        (Proof::EmailCode, "a proof that is not anchored to a factor"),
        (Proof::OtherPurpose, "a proof for another purpose"),
    ] {
        let res = as_owner(&env, &fx, Method::POST, "/rotate", proof).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{what}: {}", res.text());
        assert_eq!(res.json()["error"], "step_up_required", "{what}");
        assert_eq!(rows(&env, &fx).await.len(), 1, "{what}: nothing changed");
    }
    assert_eq!(
        as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored)
            .await
            .status,
        StatusCode::OK
    );
    // A proof is spent once.
    let (token, session) = session_token(&env.state, &fx.owner).await;
    let proof = mint_step_up_proof(
        &env.state,
        fx.owner.id,
        session,
        PURPOSE,
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    assert_eq!(
        send_as(
            &env,
            &uri(&fx, "/promote"),
            Method::POST,
            &token,
            Some(&proof)
        )
        .await
        .status,
        StatusCode::OK
    );
    let again = send_as(
        &env,
        &uri(&fx, "/rotate"),
        Method::POST,
        &token,
        Some(&proof),
    )
    .await;
    assert_eq!(again.status, StatusCode::FORBIDDEN, "{}", again.text());
    // A plain member and an admin are not owners.
    let (member, member_token) = user_with_token(&env.state, UserRole::User).await;
    for role in [MemberRole::Admin, MemberRole::Member] {
        env.state
            .storage
            .organizations()
            .add_member(&OrganizationMember::new(fx.org.id, member.id, role))
            .await
            .unwrap();
        let res = send_as(
            &env,
            &uri(&fx, "/rotate"),
            Method::POST,
            &member_token,
            None,
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{role:?}");
        let _ = env
            .state
            .storage
            .organizations()
            .remove_member(fx.org.id, member.id)
            .await;
    }
    // The setup portal has no route for any of it, and its cookie is no Lullaby session.
    let (_, recorded) = crate::routes::create_router_recorded(env.state.clone());
    for r in &recorded {
        assert!(
            !(r.class == crate::route_policy::RouteClass::Setup && r.path.contains("sp-key")),
            "{} {} is a setup route",
            r.method,
            r.path
        );
    }
    let res = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri(uri(&fx, "/rotate"))
            .header(header::COOKIE, "__Host-lullaby_setup=anything")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
    let _ = env.state.storage.users().delete(member.id).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_platform_admin_acting_by_power_needs_a_console_org_sp_key_change_proof() {
    let Some(mut env) = env(false).await else {
        return;
    };
    // The console step-up guard on (the test default is off).
    let cache = lullaby_storage::CacheStore::connect(&lullaby_common::CacheConfig {
        enabled: false,
        ..lullaby_common::CacheConfig::default()
    })
    .await;
    env.state = crate::test_support::test_state_with_cache(cache, |c| {
        c.security.console_step_up_required = true
    })
    .await;
    env.app = app_for(env.state.clone()).await;
    let fx = fixture(&env, verified()).await;
    let (admin, _) = user_with_token(&env.state, UserRole::Admin).await;
    let call = |proof: Option<String>, token: String| {
        let (env, fx) = (&env, &fx);
        async move {
            send_as(
                env,
                &uri(fx, "/rotate"),
                Method::POST,
                &token,
                proof.as_deref(),
            )
            .await
        }
    };
    let (token, session) = session_token(&env.state, &admin).await;
    // No proof: refused. The owners' anchored purpose is not a platform admin's.
    let res = call(None, token.clone()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let wrong = mint_step_up_proof(
        &env.state,
        admin.id,
        session,
        PURPOSE,
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    assert_eq!(
        call(Some(wrong), token.clone()).await.status,
        StatusCode::FORBIDDEN
    );
    let other = mint_step_up_proof(
        &env.state,
        admin.id,
        session,
        "console_org_sso_change",
        None,
        None,
    )
    .await;
    assert_eq!(
        call(Some(other), token.clone()).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(rows(&env, &fx).await.len(), 1);
    // The console purpose works, once.
    let proof = mint_step_up_proof(
        &env.state,
        admin.id,
        session,
        "console_org_sp_key_change",
        None,
        None,
    )
    .await;
    let res = call(Some(proof.clone()), token.clone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(status_of(&rows(&env, &fx).await, "next").len(), 1);
    assert_eq!(call(Some(proof), token).await.status, StatusCode::FORBIDDEN);
    // Recorded as the platform admin, not as an owner.
    let rotated = events(&env, &fx, "Organization.Sso.SpKeyRotated").await;
    assert_eq!(rotated.len(), 1);
    let _ = env.state.storage.users().delete(admin.id).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_alerts_owners_with_fixed_text() {
    let Some(mut env) = env(true).await else {
        return;
    };
    // A mail stand-in, and a second owner with an address outside the organization to tell.
    let (base, mail) = crate::handlers::security_alert_tests::mail_stub().await;
    let mut email = env.state.config.email.clone();
    email.api_key = "test-key".into();
    email.api_base = base;
    env.state.email_service =
        std::sync::Arc::new(lullaby_core::EmailService::new(email, "Lullaby"));
    env.app = app_for(env.state.clone()).await;
    let fx = fixture(&env, verified()).await;
    let (mut boss, _) = user_with_token(&env.state, UserRole::User).await;
    boss.email = format!("boss-{}@outside.example.invalid", Uuid::new_v4().simple());
    boss.email_verified = true;
    env.state.storage.users().update(&boss).await.unwrap();
    env.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            boss.id,
            MemberRole::Owner,
        ))
        .await
        .unwrap();
    let old = sp_cert(&env, &fx).await;
    let res = as_owner(&env, &fx, Method::POST, "/revoke", Proof::Anchored).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(mail.wait_for(&boss.email, 1).await, 1);
    let sent = mail.to(&boss.email).remove(0).to_string();
    assert!(
        sent.contains("single sign-on service key was revoked"),
        "{sent}"
    );
    // Fixed text: no key, certificate or fingerprint in it.
    assert!(!sent.contains(&b64_der(&old)) && !sent.contains("PRIVATE"));
    let alerts = events(&env, &fx, "Organization.Sso.SpKeyRevoked").await;
    assert_eq!(alerts.len(), 1);
    let metadata = alerts[0].metadata.as_ref().unwrap();
    assert_eq!(metadata["alert"], "sso_sp_key_revoked");
    assert_eq!(metadata["wiped"], 1);
    let _ = env.state.storage.users().delete(boss.id).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_concurrent_rotations_create_one_next() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    let (a, b) = tokio::join!(
        as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored),
        as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored),
    );
    let mut statuses = [a.status, b.status];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::CONFLICT],
        "{} / {}",
        a.text(),
        b.text()
    );
    assert_eq!(status_of(&rows(&env, &fx).await, "next").len(), 1);
    fx.cleanup(&env).await;
}

/// The console step-up guard on (the test default is off), which a platform admin's proof needs.
async fn with_console_step_up(env: &mut Env) {
    let cache = lullaby_storage::CacheStore::connect(&lullaby_common::CacheConfig {
        enabled: false,
        ..lullaby_common::CacheConfig::default()
    })
    .await;
    env.state = crate::test_support::test_state_with_cache(cache, |c| {
        c.security.console_step_up_required = true
    })
    .await;
    env.app = app_for(env.state.clone()).await;
}

fn generations(env: &Env) -> u64 {
    env.state.saml_keys.generations_started()
}

/// Making an RSA-3072 key is the costliest thing a request can ask of the server, and the two
/// generation slots are shared with a first save and `prepare`. A rotate or revoke that carries
/// no proof, or one the change could never spend, is refused before any key is made.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_without_a_spendable_proof_makes_no_key() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    let before = generations(&env);
    for (proof, what) in [
        (Proof::None, "no proof"),
        (Proof::OtherOrg, "a proof anchored for another organization"),
        (Proof::EmailCode, "a proof that is not anchored to a factor"),
        (Proof::OtherPurpose, "a proof for another purpose"),
    ] {
        for suffix in ["/rotate", "/revoke"] {
            let res = as_owner(&env, &fx, Method::POST, suffix, proof).await;
            assert_eq!(
                res.status,
                StatusCode::FORBIDDEN,
                "{suffix} {what}: {}",
                res.text()
            );
            assert_eq!(res.json()["error"], "step_up_required", "{suffix} {what}");
            assert_eq!(generations(&env), before, "{suffix} {what}: a key was made");
        }
    }
    // An admin and a plain member are refused before the proof is looked at.
    let (member, member_token) = user_with_token(&env.state, UserRole::User).await;
    env.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            member.id,
            MemberRole::Admin,
        ))
        .await
        .unwrap();
    for suffix in ["/rotate", "/revoke"] {
        let res = send_as(&env, &uri(&fx, suffix), Method::POST, &member_token, None).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{suffix}");
        assert_eq!(generations(&env), before, "{suffix}: an admin made a key");
    }
    // A proof that is good once makes exactly one key, and is no good again.
    let (token, session) = session_token(&env.state, &fx.owner).await;
    let proof = mint_step_up_proof(
        &env.state,
        fx.owner.id,
        session,
        PURPOSE,
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    let res = send_as(
        &env,
        &uri(&fx, "/rotate"),
        Method::POST,
        &token,
        Some(&proof),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(generations(&env), before + 1);
    let again = send_as(
        &env,
        &uri(&fx, "/revoke"),
        Method::POST,
        &token,
        Some(&proof),
    )
    .await;
    assert_eq!(again.status, StatusCode::FORBIDDEN, "{}", again.text());
    assert_eq!(generations(&env), before + 1, "a spent proof made a key");
    let _ = env.state.storage.users().delete(member.id).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_platform_admin_without_a_console_proof_makes_no_key() {
    let Some(mut env) = env(false).await else {
        return;
    };
    with_console_step_up(&mut env).await;
    let fx = fixture(&env, verified()).await;
    let (admin, _) = user_with_token(&env.state, UserRole::Admin).await;
    let (token, session) = session_token(&env.state, &admin).await;
    let before = generations(&env);
    let owners_purpose = mint_step_up_proof(
        &env.state,
        admin.id,
        session,
        PURPOSE,
        Some("totp"),
        Some(fx.org.id),
    )
    .await;
    for (proof, what) in [
        (None, "no proof"),
        (Some(owners_purpose), "the owners' purpose"),
    ] {
        for suffix in ["/rotate", "/revoke"] {
            let res = send_as(
                &env,
                &uri(&fx, suffix),
                Method::POST,
                &token,
                proof.as_deref(),
            )
            .await;
            assert_eq!(
                res.status,
                StatusCode::FORBIDDEN,
                "{suffix} {what}: {}",
                res.text()
            );
            assert_eq!(generations(&env), before, "{suffix} {what}: a key was made");
        }
    }
    let good = mint_step_up_proof(
        &env.state,
        admin.id,
        session,
        "console_org_sp_key_change",
        None,
        None,
    )
    .await;
    let res = send_as(
        &env,
        &uri(&fx, "/revoke"),
        Method::POST,
        &token,
        Some(&good),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(generations(&env), before + 1);
    let _ = env.state.storage.users().delete(admin.id).await;
    fx.cleanup(&env).await;
}

/// A platform admin's console proof is spent outside the change's transaction, so a change that is
/// refused with a `409` must refuse before it: the same proof then still works for the next step.
#[tokio::test(flavor = "multi_thread")]
async fn a_platform_admins_proof_survives_a_409() {
    let Some(mut env) = env(false).await else {
        return;
    };
    with_console_step_up(&mut env).await;
    let fx = fixture(&env, verified()).await;
    let (admin, _) = user_with_token(&env.state, UserRole::Admin).await;
    let (token, session) = session_token(&env.state, &admin).await;
    let proof = || {
        let (state, admin_id) = (env.state.clone(), admin.id);
        async move {
            mint_step_up_proof(
                &state,
                admin_id,
                session,
                "console_org_sp_key_change",
                None,
                None,
            )
            .await
        }
    };
    let call = |method: Method, suffix: &'static str, proof: String| {
        let (env, fx, token) = (&env, &fx, token.clone());
        async move { send_as(env, &uri(fx, suffix), method, &token, Some(&proof)).await }
    };
    // Each pair: a step the keys refuse with a 409, then the same proof pays for one they allow.
    let a = proof().await;
    assert_eq!(
        call(Method::POST, "/rotate", a).await.status,
        StatusCode::OK
    );
    // A next key exists: rotate is refused, promote takes the proof.
    let b = proof().await;
    let res = call(Method::POST, "/rotate", b.clone()).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "next_key_exists");
    let res = call(Method::POST, "/promote", b).await;
    assert_eq!(
        res.status,
        StatusCode::OK,
        "a refused rotate spent the proof: {}",
        res.text()
    );
    // A retired key is held and there is no next: promote is refused (retired pending), and so is
    // cancel (no next); revoke takes the proof.
    let c = proof().await;
    let res = call(Method::POST, "/promote", c.clone()).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "retired_key_pending");
    let res = call(Method::DELETE, "/next", c.clone()).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "no_next_key");
    let res = call(Method::POST, "/revoke", c).await;
    assert_eq!(
        res.status,
        StatusCode::OK,
        "a refused step spent the proof: {}",
        res.text()
    );
    // One active key and no next: promote is refused (no next key), rotate takes the proof.
    let d = proof().await;
    let res = call(Method::POST, "/promote", d.clone()).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(res.json()["error"], "no_next_key");
    let res = call(Method::POST, "/rotate", d).await;
    assert_eq!(
        res.status,
        StatusCode::OK,
        "a refused promote spent the proof: {}",
        res.text()
    );
    let _ = env.state.storage.users().delete(admin.id).await;
    fx.cleanup(&env).await;
}

/// A holder of a good proof is limited too: an organization's owners may make a few keys an hour.
#[tokio::test(flavor = "multi_thread")]
async fn key_generation_is_limited_per_organization() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    let limiter = env.state.public_rate_limiter.sp_key_generation();
    let key = fx.org.id.to_string();
    while limiter.check_shared(&env.state.cache, &key).await {}
    let before = generations(&env);
    for suffix in ["/rotate", "/revoke"] {
        let res = as_owner(&env, &fx, Method::POST, suffix, Proof::Anchored).await;
        assert_eq!(
            res.status,
            StatusCode::TOO_MANY_REQUESTS,
            "{suffix}: {}",
            res.text()
        );
        assert_eq!(res.json()["error"], "sp_key_rate_limited", "{suffix}");
        assert_eq!(generations(&env), before, "{suffix}: a key was made");
    }
    assert_eq!(rows(&env, &fx).await.len(), 1, "nothing changed");
    fx.cleanup(&env).await;
}

/// What the console reads to pick the proof of an SP key change: `change_as` says whether the
/// caller is an owner (any owner seat, not only `owner_id`: an anchored `sso_sp_key_change`
/// proof) or a platform admin by power (a console proof), and is null for anyone who may not
/// change the key at all.
#[tokio::test(flavor = "multi_thread")]
async fn the_sso_answer_says_how_the_caller_changes_the_sp_key() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    let change_as = |res: &TestResponse| res.json()["sp_key"]["change_as"].clone();
    let get = |token: String| {
        let (env, fx) = (&env, &fx);
        async move {
            send_as(
                env,
                &format!("/organizations/{}/sso", fx.org.id),
                Method::GET,
                &token,
                None,
            )
            .await
        }
    };
    // The primary owner.
    let res = get(fx.owner_token.clone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(change_as(&res), "owner");
    // A co-owner holds an Owner seat without being `owner_id`: the server treats them as an owner.
    let (co_owner, co_token) = user_with_token(&env.state, UserRole::User).await;
    env.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            co_owner.id,
            MemberRole::Owner,
        ))
        .await
        .unwrap();
    let res = get(co_token.clone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(change_as(&res), "owner");
    // An admin sees the key but cannot change it.
    let (admin_member, admin_token) = user_with_token(&env.state, UserRole::User).await;
    env.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            admin_member.id,
            MemberRole::Admin,
        ))
        .await
        .unwrap();
    let res = get(admin_token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.json()["sp_key"]["status"] == "ready", "{}", res.text());
    assert!(change_as(&res).is_null(), "{}", res.text());
    // A platform admin who is not a member acts by power.
    let (platform, platform_token) = user_with_token(&env.state, UserRole::Admin).await;
    let res = get(platform_token).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(change_as(&res), "platform_admin");
    // The answer of a change says it too, so the page keeps the right proof after one.
    let res = as_owner(&env, &fx, Method::POST, "/rotate", Proof::Anchored).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(change_as(&res), "owner");
    for id in [co_owner.id, admin_member.id, platform.id] {
        let _ = env.state.storage.users().delete(id).await;
    }
    fx.cleanup(&env).await;
}

#[test]
fn the_console_purpose_list_has_the_new_purpose() {
    use crate::handlers::console_guard::ConsolePurpose;
    // At least the 29 purposes this phase left; later phases add more.
    assert!(ConsolePurpose::ALL.len() >= 29);
    assert_eq!(
        ConsolePurpose::OrgSpKeyChange.as_str(),
        "console_org_sp_key_change"
    );
    assert!(ConsolePurpose::ALL.contains(&ConsolePurpose::OrgSpKeyChange));
    for purpose in ["console_org_sp_key_change", "sso_sp_key_change"] {
        assert!(
            lullaby_common::step_up::valid_step_up_purpose(purpose),
            "{purpose}"
        );
    }
    // The owners' purpose is an anchored one: a passkey or the authenticator app only.
    assert!(lullaby_common::step_up::ANCHORED_STEP_UP_PURPOSES.contains(&"sso_sp_key_change"));
    assert!(
        !lullaby_common::step_up::ANCHORED_STEP_UP_PURPOSES.contains(&"console_org_sp_key_change")
    );
}
