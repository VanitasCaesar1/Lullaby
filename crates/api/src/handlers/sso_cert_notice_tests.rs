//! Certificate-expiry notices (enterprise SSO design, Phase B, commit B8), with a fixed clock: one
//! mail per owner per threshold, a passed threshold recorded without a mail, a rolled certificate
//! and an archived or OIDC organization left alone, two concurrent runs sending one set, and a
//! failed send retried.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::{extract::State, http::StatusCode, Json, Router};
use chrono::{DateTime, Duration, Utc};
use lullaby_common::{
    NameIdFormat, Organization, SamlAttributeMapping, SamlConfig, SsoConfig, User,
};
use serde_json::Value;
use uuid::Uuid;

use super::sso_cert_notice::run_among;
use crate::test_support::{test_database_url, test_state_with};
use crate::AppState;

#[derive(Clone, Default)]
struct Stub {
    mail: Arc<Mutex<Vec<Value>>>,
    fail: Arc<AtomicBool>,
}

async fn stub() -> (String, Stub) {
    use axum::routing::post;
    async fn emails(State(s): State<Stub>, Json(body): Json<Value>) -> StatusCode {
        if s.fail.load(Ordering::SeqCst) {
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
        s.mail.lock().unwrap().push(body);
        StatusCode::OK
    }
    let s = Stub::default();
    let app = Router::new()
        .route("/emails", post(emails))
        .with_state(s.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, s)
}

/// The mails sent to `to` so far: their subjects.
fn subjects(s: &Stub, to: &str) -> Vec<String> {
    s.mail
        .lock()
        .unwrap()
        .iter()
        .filter(|m| m["to"].to_string().contains(to))
        .map(|m| m["subject"].as_str().unwrap_or_default().to_string())
        .collect()
}

fn cert_pem(not_after: DateTime<Utc>) -> String {
    use openssl::asn1::Asn1Time;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::x509::{X509Builder, X509NameBuilder};

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "idp.example.test")
        .unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::from_unix(Utc::now().timestamp() - 86_400).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::from_unix(not_after.timestamp()).unwrap())
        .unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    String::from_utf8(b.build().to_pem().unwrap()).unwrap()
}

fn saml(certs: Vec<String>) -> SsoConfig {
    SsoConfig::Saml(SamlConfig {
        entity_id: "https://id.example.test/sso/saml/x/metadata".into(),
        idp_entity_id: format!("https://idp.example.test/{}", Uuid::new_v4().simple()),
        idp_sso_url: "https://idp.example.test/sso".into(),
        idp_slo_url: None,
        idp_certificate: certs[0].clone(),
        name_id_format: NameIdFormat::EmailAddress,
        attribute_mapping: SamlAttributeMapping::default(),
        sign_requests: false,
        want_assertions_signed: true,
        idp_certificates: certs,
        metadata_url: None,
        allow_idp_initiated: false,
        idp_initiated_client_id: None,
        metadata_fetched_at: None,
        idp_enforces_mfa: false,
        mfa_context_classes: Vec::new(),
    })
}

struct Org {
    org: Organization,
    owner: User,
}

/// An organization whose live SAML connection holds `certs`, owned by a user with a verified
/// address.
async fn org_with(state: &AppState, config: Option<SsoConfig>) -> Org {
    let mut owner = User::new(
        format!("cert-{}@example.invalid", Uuid::new_v4().simple()),
        String::new(),
    );
    owner.email_verified = true;
    state.storage.users().create(&owner).await.unwrap();
    let tag = Uuid::new_v4().simple().to_string();
    let mut org = Organization::new(format!("Cert {tag}"), format!("cert-{tag}"), owner.id);
    org.sso_config = config;
    state
        .storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    Org { org, owner }
}

async fn cleanup(state: &AppState, orgs: &[&Org]) {
    for o in orgs {
        let _ = state
            .storage
            .organizations()
            .delete_organization(o.org.id)
            .await;
        let _ = state.storage.users().delete(o.owner.id).await;
    }
}

async fn env() -> Option<(AppState, Stub)> {
    test_database_url()?;
    let (base, s) = stub().await;
    let state = test_state_with(move |c| {
        c.email.api_key = "test-key".into();
        c.email.api_base = base;
    })
    .await;
    Some((state, s))
}

#[tokio::test(flavor = "multi_thread")]
async fn each_threshold_mails_each_owner_once() {
    let Some((state, s)) = env().await else {
        return;
    };
    let now = Utc::now();
    // 29 days out: the 30-day notice, once.
    let a = org_with(&state, Some(saml(vec![cert_pem(now + Duration::days(29))]))).await;
    let b = org_with(&state, Some(saml(vec![cert_pem(now + Duration::days(13))]))).await;
    let ids = [a.org.id, b.org.id];
    let run_once = |at| run_among(&state, Some(&ids), at);
    run_once(now).await.unwrap();
    assert_eq!(
        subjects(&s, &a.owner.email),
        ["Your identity provider's certificate runs out soon"]
    );
    run_once(now + Duration::days(1)).await.unwrap();
    assert_eq!(
        subjects(&s, &a.owner.email).len(),
        1,
        "not again the next day"
    );

    // First seen 13 days out (the first run above): one mail, the 14-day one; the 30-day one
    // was recorded unsent.
    assert_eq!(subjects(&s, &b.owner.email).len(), 1);
    let body = s
        .mail
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|m| m["to"].to_string().contains(&b.owner.email))
        .cloned()
        .unwrap();
    assert!(body.to_string().contains("in 13 days"), "{body}");
    // At 6 days, the 7-day one; after it ran out, one "expired" mail.
    run_once(now + Duration::days(7)).await.unwrap();
    assert_eq!(subjects(&s, &b.owner.email).len(), 2);
    run_once(now + Duration::days(14)).await.unwrap();
    run_once(now + Duration::days(15)).await.unwrap();
    let all = subjects(&s, &b.owner.email);
    assert_eq!(all.len(), 3, "{all:?}");
    assert_eq!(all[2], "Your identity provider's certificate has run out");
    cleanup(&state, &[&a, &b]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_certificate_an_oidc_or_archived_org_gets_nothing() {
    let Some((state, s)) = env().await else {
        return;
    };
    let now = Utc::now();
    // An older certificate 5 days out beside a newer one a year out: a normal roll-over.
    let rolled = org_with(
        &state,
        Some(saml(vec![
            cert_pem(now + Duration::days(5)),
            cert_pem(now + Duration::days(365)),
        ])),
    )
    .await;
    // Archived, with a certificate 5 days out.
    let archived = org_with(&state, Some(saml(vec![cert_pem(now + Duration::days(5))]))).await;
    state
        .storage
        .organizations()
        .archive_organization(archived.org.id, archived.owner.id)
        .await
        .unwrap();
    // OIDC.
    let oidc = org_with(
        &state,
        Some(SsoConfig::Oidc(lullaby_common::OidcConfig {
            issuer: "https://idp.example.test".into(),
            client_id: "c".into(),
            client_secret: "s".into(),
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            jwks_uri: None,
            scopes: vec!["openid".into()],
            claim_mapping: lullaby_common::OidcClaimMapping::default(),
            idp_enforces_mfa: false,
        })),
    )
    .await;
    run_among(
        &state,
        Some(&[rolled.org.id, archived.org.id, oidc.org.id]),
        now,
    )
    .await
    .unwrap();
    for o in [&rolled, &archived, &oidc] {
        assert!(subjects(&s, &o.owner.email).is_empty(), "{}", o.org.name);
    }
    cleanup(&state, &[&rolled, &archived, &oidc]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_runs_at_once_send_one_set_and_a_failed_send_is_retried() {
    let Some((state, s)) = env().await else {
        return;
    };
    let now = Utc::now();
    let o = org_with(&state, Some(saml(vec![cert_pem(now + Duration::days(20))]))).await;

    // The mail provider fails: the claim is given back, nothing counted as sent.
    let ids = [o.org.id];
    let run_once = || run_among(&state, Some(&ids), now);
    s.fail.store(true, Ordering::SeqCst);
    run_once().await.unwrap();
    assert!(subjects(&s, &o.owner.email).is_empty());
    s.fail.store(false, Ordering::SeqCst);

    // Two runs at once: one mail.
    let (x, y) = tokio::join!(run_once(), run_once());
    x.unwrap();
    y.unwrap();
    assert_eq!(subjects(&s, &o.owner.email).len(), 1);
    cleanup(&state, &[&o]).await;
}

// ── The SP certificates (phase C, C10) ───────────────────────────────────────────────────────

/// A key row for `org` as `status`, with a certificate that runs out at `not_after`. Written by
/// hand: these notices read the certificate and the status, not the sealed key.
async fn sp_key(org: Uuid, status: &str, not_after: DateTime<Utc>, sealed: bool) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO saml_sp_keys (id, organization_id, status, private_sealed, certificate_pem, \
                                   cert_sha256, not_after) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(id)
    .bind(org)
    .bind(status)
    .bind(sealed.then_some("v1.t1.not-opened-here.not-opened-here"))
    .bind(cert_pem(not_after))
    .bind(id.simple().to_string())
    .bind(not_after)
    .execute(
        &sqlx::PgPool::connect(&test_database_url().unwrap())
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    id
}

const SP_SOON: &str = "Your single sign-on service certificate runs out soon";
const IDP_SOON: &str = "Your identity provider's certificate runs out soon";

#[tokio::test(flavor = "multi_thread")]
async fn an_sp_certificate_30_days_from_expiry_mails_owners_once() {
    let Some((state, s)) = env().await else {
        return;
    };
    let now = Utc::now();
    // The IdP's certificate is a year out: only the SP side has something to say.
    let o = org_with(
        &state,
        Some(saml(vec![cert_pem(now + Duration::days(365))])),
    )
    .await;
    sp_key(o.org.id, "active", now + Duration::days(29), true).await;
    let ids = [o.org.id];
    run_among(&state, Some(&ids), now).await.unwrap();
    assert_eq!(subjects(&s, &o.owner.email), [SP_SOON]);
    let body = s.mail.lock().unwrap().last().cloned().unwrap().to_string();
    assert!(
        body.contains("service certificate") && body.contains("in 29 days"),
        "{body}"
    );
    // Not again the next day, and not from a second run at once.
    run_among(&state, Some(&ids), now + Duration::days(1))
        .await
        .unwrap();
    run_among(&state, Some(&ids), now + Duration::days(1))
        .await
        .unwrap();
    assert_eq!(subjects(&s, &o.owner.email).len(), 1);
    // The seven-day notice and the one after it ran out follow, as for the IdP's.
    run_among(&state, Some(&ids), now + Duration::days(23))
        .await
        .unwrap();
    run_among(&state, Some(&ids), now + Duration::days(30))
        .await
        .unwrap();
    let all = subjects(&s, &o.owner.email);
    assert_eq!(all.len(), 3, "{all:?}");
    assert_eq!(
        all[2],
        "Your single sign-on service certificate has run out"
    );
    cleanup(&state, &[&o]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn idp_and_sp_notices_do_not_collide() {
    let Some((state, s)) = env().await else {
        return;
    };
    let now = Utc::now();
    let o = org_with(&state, Some(saml(vec![cert_pem(now + Duration::days(29))]))).await;
    sp_key(o.org.id, "active", now + Duration::days(29), true).await;
    run_among(&state, Some(&[o.org.id]), now).await.unwrap();
    let mut got = subjects(&s, &o.owner.email);
    got.sort();
    let mut want = vec![SP_SOON.to_string(), IDP_SOON.to_string()];
    want.sort();
    assert_eq!(
        got, want,
        "one each: the claim rows are keyed by certificate"
    );
    cleanup(&state, &[&o]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_next_certificate_is_included() {
    let Some((state, s)) = env().await else {
        return;
    };
    let now = Utc::now();
    let o = org_with(
        &state,
        Some(saml(vec![cert_pem(now + Duration::days(365))])),
    )
    .await;
    sp_key(o.org.id, "active", now + Duration::days(900), true).await;
    sp_key(o.org.id, "next", now + Duration::days(9), true).await;
    run_among(&state, Some(&[o.org.id]), now).await.unwrap();
    assert_eq!(subjects(&s, &o.owner.email), [SP_SOON]);
    let body = s.mail.lock().unwrap().last().cloned().unwrap().to_string();
    assert!(body.contains("in 9 days"), "{body}");
    cleanup(&state, &[&o]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_key_sends_nothing() {
    let Some((state, s)) = env().await else {
        return;
    };
    let now = Utc::now();
    let o = org_with(
        &state,
        Some(saml(vec![cert_pem(now + Duration::days(365))])),
    )
    .await;
    // A wiped (revoked) key, a retired one, and an active row with no private half: none is
    // anyone's to renew.
    sp_key(o.org.id, "revoked", now + Duration::days(5), false).await;
    sp_key(o.org.id, "retired", now + Duration::days(5), true).await;
    let active = sp_key(o.org.id, "active", now + Duration::days(5), false).await;
    run_among(&state, Some(&[o.org.id]), now).await.unwrap();
    assert!(subjects(&s, &o.owner.email).is_empty());
    let _ = active;
    cleanup(&state, &[&o]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sp_check_runs_when_the_idp_certificate_has_no_threshold_due() {
    let Some((state, s)) = env().await else {
        return;
    };
    let now = Utc::now();
    // The IdP side returns early (a year out); the SP check is not behind that return.
    let o = org_with(
        &state,
        Some(saml(vec![cert_pem(now + Duration::days(400))])),
    )
    .await;
    sp_key(o.org.id, "active", now + Duration::days(5), true).await;
    run_among(&state, Some(&[o.org.id]), now).await.unwrap();
    assert_eq!(subjects(&s, &o.owner.email), [SP_SOON]);
    // And an unreadable IdP certificate does not silence it either.
    let broken = org_with(&state, Some(saml(vec!["not a certificate".into()]))).await;
    sp_key(broken.org.id, "active", now + Duration::days(5), true).await;
    run_among(&state, Some(&[broken.org.id]), now)
        .await
        .unwrap();
    assert_eq!(subjects(&s, &broken.owner.email), [SP_SOON]);
    cleanup(&state, &[&o, &broken]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_draft_only_connection_sends_no_sp_notice() {
    let Some((state, s)) = env().await else {
        return;
    };
    let now = Utc::now();
    // A key made by `prepare` or a first save, and no live connection: the runner reads live
    // SAML connections only, so nothing is sent.
    let o = org_with(&state, None).await;
    sp_key(o.org.id, "active", now + Duration::days(5), true).await;
    run_among(&state, Some(&[o.org.id]), now).await.unwrap();
    assert!(subjects(&s, &o.owner.email).is_empty());
    cleanup(&state, &[&o]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_wipe_runs_for_an_org_whose_connection_is_not_live() {
    let Some((state, _s)) = env().await else {
        return;
    };
    let now = Utc::now();
    let o = org_with(&state, None).await;
    let retired = sp_key(o.org.id, "retired", now + Duration::days(300), true).await;
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query("UPDATE saml_sp_keys SET wipe_after = $2 WHERE id = $1")
        .bind(retired)
        .bind(now - Duration::minutes(1))
        .execute(&pool)
        .await
        .unwrap();
    // Not due before its time: a pass at an earlier clock leaves it.
    assert_eq!(
        super::sso_cert_notice::wipe_sp_keys(&state, now - Duration::days(1))
            .await
            .unwrap(),
        0
    );
    assert!(
        super::sso_cert_notice::wipe_sp_keys(&state, now)
            .await
            .unwrap()
            >= 1
    );
    let (status, sealed): (String, Option<String>) =
        sqlx::query_as("SELECT status, private_sealed FROM saml_sp_keys WHERE id = $1")
            .bind(retired)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((status.as_str(), sealed), ("revoked", None));
    cleanup(&state, &[&o]).await;
}
