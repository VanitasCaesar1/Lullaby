//! IdP-initiated single logout through the real router (enterprise SSO phase C, C7): what a
//! verified request ends, what it must not end, and that every refusal looks the same. Children
//! of `sso_saml_tests` for its fixture and IdP. Most tests need the cache (the replay guard and
//! the limiters), so they use `env(true)`.

use super::*;

use openssl::pkey::{PKey, Private};
use samael::signature::{DigestAlgorithm, Signature};
use treato_common::config::DatabaseConfig;
use treato_common::{SecretBox, Session};
use treato_storage::Storage;

const SLO_URL: &str = "https://idp.example.test/slo";

fn verified() -> OrgOpts {
    OrgOpts {
        verified_domain: true,
        ..OrgOpts::default()
    }
}

fn enc(v: &str) -> String {
    urlencoding::encode(v).into_owned()
}

fn idp_key(env: &Env) -> PKey<Private> {
    PKey::from_rsa(
        openssl::rsa::Rsa::private_key_from_der(
            &env.idp.provider.export_private_key_der().unwrap(),
        )
        .unwrap(),
    )
    .unwrap()
}

/// The `LogoutRequest` of the fixture's IdP for `name_id`, answering to this organization's SLO.
fn logout_xml(fx: &Fixture, id: &str, name_id: &str, indexes: &[&str], signature: &str) -> String {
    let indexes: String = indexes
        .iter()
        .map(|s| format!("<samlp:SessionIndex>{s}</samlp:SessionIndex>"))
        .collect();
    format!(
        r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="{}" Destination="{ISSUER}/sso/saml/{}/slo"><saml:Issuer>{IDP_ENTITY}</saml:Issuer>{signature}<saml:NameID>{name_id}</saml:NameID>{indexes}</samlp:LogoutRequest>"#,
        Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        fx.slug,
    )
}

fn deflate_b64(xml: &str) -> String {
    use std::io::Write as _;
    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(xml.as_bytes()).unwrap();
    base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        e.finish().unwrap(),
    )
}

/// A Redirect-binding query, signed by the IdP (or unsigned).
fn query(env: &Env, xml: &str, signed: bool, relay: Option<&str>) -> String {
    let request = enc(&deflate_b64(xml));
    let sig_alg = enc("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256");
    let mut octets = format!("SAMLRequest={request}");
    if let Some(r) = relay {
        octets.push_str(&format!("&RelayState={}", enc(r)));
    }
    if !signed {
        return octets;
    }
    octets.push_str(&format!("&SigAlg={sig_alg}"));
    let mut signer =
        openssl::sign::Signer::new(openssl::hash::MessageDigest::sha256(), &idp_key(env)).unwrap();
    signer.update(octets.as_bytes()).unwrap();
    let signature = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        signer.sign_to_vec().unwrap(),
    );
    format!("{octets}&Signature={}", enc(&signature))
}

async fn slo_get(env: &Env, fx: &Fixture, query: &str) -> TestResponse {
    request(
        &env.app,
        Method::GET,
        &format!("/sso/saml/{}/slo?{query}", fx.slug),
    )
    .await
}

/// The POST binding: an enveloped signature, the request in the form body.
async fn slo_post(
    env: &Env,
    fx: &Fixture,
    id: &str,
    name_id: &str,
    relay: Option<&str>,
) -> TestResponse {
    let mut template = Signature::template(id, &env.idp.cert);
    for reference in &mut template.signed_info.reference {
        reference.digest_method.algorithm = DigestAlgorithm::Sha256;
    }
    let xml = logout_xml(
        fx,
        id,
        name_id,
        &["s-1"],
        &samael::traits::ToXml::to_string(&template).unwrap(),
    );
    let signed = sign_xml(&env.idp, &xml);
    let mut body = format!("SAMLRequest={}", enc(&b64(&signed)));
    if let Some(r) = relay {
        body.push_str(&format!("&RelayState={}", enc(r)));
    }
    send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri(format!("/sso/saml/{}/slo", fx.slug))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap(),
    )
    .await
}

/// The fixture's organization with the IdP's logout URL set (published at once).
async fn with_slo_url(env: &Env, fx: &Fixture) {
    let res = configure(
        env,
        fx,
        &json!({
            "idp_entity_id": IDP_ENTITY,
            "idp_sso_url": "https://idp.example.test/sso",
            "idp_slo_url": SLO_URL,
            "idp_certificate": env.idp.pem,
        }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
}

fn name_id(fx: &Fixture) -> String {
    format!("nameid-{}", fx.slug)
}

/// Sign the person in; returns their user id and the hosted session's id.
async fn sign_in(env: &Env, fx: &Fixture) -> (Uuid, Uuid) {
    let finished = assert_signed_in(&sp_initiated(env, fx, |_| {}).await);
    let (_, session) = handoff_session(&env.state, &finished.secret).await;
    (session.user_id, session.id)
}

/// A live session of `user` bound to `org` (an app session), or unbound with `None`.
async fn session_bound_to(env: &Env, user: Uuid, org: Option<Uuid>) -> Uuid {
    let mut session = Session::new(
        user,
        format!("h-{}", Uuid::new_v4()),
        Utc::now() + Duration::days(60),
    );
    session.sso_org_id = org;
    env.state.storage.sessions().create(&session).await.unwrap();
    session.id
}

async fn revoked(env: &Env, id: Uuid) -> bool {
    env.state
        .storage
        .sessions()
        .get(id)
        .await
        .unwrap()
        .map(|s| s.is_revoked)
        .unwrap_or(true)
}

async fn idp_rows(env: &Env, org: Uuid) -> i64 {
    env.state
        .storage
        .sso_idp_sessions()
        .count_for_org(org)
        .await
        .unwrap()
}

/// A row for `user` in `org` as the identity `name_id`, as a sign-in leaves it.
async fn seed_row(env: &Env, org: Uuid, user: Uuid, name_id: &str) {
    let hash = env.state.protection_key.idp_session_key(org, name_id);
    let mut tx = env.state.storage.begin().await.unwrap();
    env.state
        .storage
        .sso_idp_sessions()
        .upsert_in(&mut tx, org, user, &hash, Utc::now() + Duration::days(91))
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

fn is_neutral_page(res: &TestResponse) -> bool {
    res.status == StatusCode::OK && res.text().contains("You can close this window")
}

fn redirect_to_idp(res: &TestResponse) -> reqwest::Url {
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    let url = reqwest::Url::parse(&location(res)).unwrap();
    assert!(url.as_str().starts_with(SLO_URL), "{url}");
    url
}

async fn audit_reasons(env: &Env, fx: &Fixture, key: &str) -> Vec<String> {
    env.state
        .storage
        .audit()
        .list_events(&treato_storage::audit::AuditEventFilter {
            organization_id: Some(fx.org.id),
            key_prefix: Some(key.to_string()),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
        .iter()
        .map(|e| {
            e.metadata
                .as_ref()
                .map(|m| {
                    m["reason"]
                        .as_str()
                        .map(str::to_string)
                        .unwrap_or_else(|| m.to_string())
                })
                .unwrap_or_default()
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_upserts_one_idp_session_row_with_a_keyed_hash_only() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    let (user, _) = sign_in(&env, &fx).await;
    assert_eq!(idp_rows(&env, fx.org.id).await, 1);
    let (hash, org, owner): (String, Uuid, Uuid) = sqlx::query_as(
        "SELECT name_id_hash, organization_id, user_id FROM sso_idp_sessions WHERE organization_id = $1",
    )
    .bind(fx.org.id)
    .fetch_one(&sqlx::PgPool::connect(&test_database_url().unwrap()).await.unwrap())
    .await
    .unwrap();
    assert_eq!((org, owner), (fx.org.id, user));
    assert_eq!(
        hash,
        env.state
            .protection_key
            .idp_session_key(fx.org.id, &name_id(&fx))
    );
    // The hash is 64 bits of hex: not the NameID and not derived from it in the open.
    assert_eq!(hash.len(), 16);
    assert!(!hash.contains(&name_id(&fx)));
    // The same person signing in again keeps one row.
    sign_in(&env, &fx).await;
    assert_eq!(idp_rows(&env, fx.org.id).await, 1);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_row_expires_after_the_longest_bound_session_lifetime() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    sign_in(&env, &fx).await;
    let expires: DateTime<Utc> =
        sqlx::query_scalar("SELECT expires_at FROM sso_idp_sessions WHERE organization_id = $1")
            .bind(fx.org.id)
            .fetch_one(
                &sqlx::PgPool::connect(&test_database_url().unwrap())
                    .await
                    .unwrap(),
            )
            .await
            .unwrap();
    // The native session's 90 days and one more: the row outlives every session the sign-in made.
    let days = (expires - Utc::now()).num_hours();
    assert!((24 * 91 - 2..=24 * 91).contains(&days), "{days} hours");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn slo_still_ends_the_app_session_after_the_hosted_session_was_cleaned_up() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    with_slo_url(&env, &fx).await;
    let (user, hosted) = sign_in(&env, &fx).await;
    // The app session made from the handoff: native, 60 more days.
    let app = session_bound_to(&env, user, Some(fx.org.id)).await;
    // A day later the hosted session is gone: expired and hard-deleted by the retention step.
    sqlx::query("UPDATE sessions SET expires_at = NOW() - interval '2 days' WHERE id = $1")
        .bind(hosted)
        .execute(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    env.state
        .storage
        .sessions()
        .cleanup_expired_sessions(Utc::now().timestamp())
        .await
        .unwrap();
    assert!(env
        .state
        .storage
        .sessions()
        .get(hosted)
        .await
        .unwrap()
        .is_none());
    assert!(!revoked(&env, app).await);
    // The IdP row survived the cleanup, and the logout ends the app session.
    assert_eq!(idp_rows(&env, fx.org.id).await, 1);
    let xml = logout_xml(&fx, "id-lr-1", &name_id(&fx), &[], "");
    let res = slo_get(&env, &fx, &query(&env, &xml, true, None)).await;
    redirect_to_idp(&res);
    assert!(revoked(&env, app).await);
    assert_eq!(idp_rows(&env, fx.org.id).await, 0);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_logout_request_ends_every_bound_session_of_the_person_in_that_org_only() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    with_slo_url(&env, &fx).await;
    let (user, hosted) = sign_in(&env, &fx).await;
    let app = session_bound_to(&env, user, Some(fx.org.id)).await;
    let other_org = session_bound_to(&env, user, Some(Uuid::new_v4())).await;
    let unbound = session_bound_to(&env, user, None).await;
    let xml = logout_xml(&fx, "id-lr-2", &name_id(&fx), &["s-1"], "");
    let res = slo_get(&env, &fx, &query(&env, &xml, true, Some("relay-xyz"))).await;
    let url = redirect_to_idp(&res);
    // Both bound sessions ended, nothing else.
    assert!(revoked(&env, hosted).await && revoked(&env, app).await);
    assert!(
        !revoked(&env, other_org).await,
        "another organization's session survives"
    );
    assert!(!revoked(&env, unbound).await, "an unbound session survives");
    // The answer is a signed LogoutResponse for the request, with the relay state echoed.
    let pairs: std::collections::HashMap<_, _> = url.query_pairs().into_owned().collect();
    assert!(pairs.contains_key("SAMLResponse") && pairs.contains_key("Signature"));
    assert_eq!(pairs["RelayState"], "relay-xyz");
    assert_eq!(
        pairs["SigAlg"],
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
    );
    // Audited with a count and no name.
    let ended = audit_reasons(&env, &fx, "Organization.Sso.SessionsEnded").await;
    assert_eq!(ended.len(), 1);
    assert!(
        ended[0].contains("\"count\":2") && !ended[0].contains(&name_id(&fx)),
        "{ended:?}"
    );
    // The POST binding does the same for the next sign-in.
    let (_, again) = sign_in(&env, &fx).await;
    let res = slo_post(&env, &fx, "id-lr-post-1", &name_id(&fx), Some("post-relay")).await;
    let url = redirect_to_idp(&res);
    assert_eq!(
        url.query_pairs()
            .find(|(k, _)| k == "RelayState")
            .unwrap()
            .1,
        "post-relay"
    );
    assert!(revoked(&env, again).await);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn session_index_does_not_narrow_the_set() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    let (user, hosted) = sign_in(&env, &fx).await;
    let app = session_bound_to(&env, user, Some(fx.org.id)).await;
    // The assertion carried `session-1`; the request names a different index, and several.
    let xml = logout_xml(
        &fx,
        "id-lr-3",
        &name_id(&fx),
        &["not-the-one", "nor-this"],
        "",
    );
    slo_get(&env, &fx, &query(&env, &xml, true, None)).await;
    assert!(revoked(&env, hosted).await && revoked(&env, app).await);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn another_orgs_sessions_and_unbound_sessions_survive() {
    let Some(env) = env(true).await else { return };
    let (a, b) = (
        fixture(&env, verified()).await,
        fixture(&env, verified()).await,
    );
    let user = {
        let (user, _) = user_with_token(&env.state, UserRole::User).await;
        user.id
    };
    // The same person, the same NameID text at two organizations: two rows, two bound sessions.
    let shared = "shared-name-id";
    seed_row(&env, a.org.id, user, shared).await;
    seed_row(&env, b.org.id, user, shared).await;
    let (in_a, in_b) = (
        session_bound_to(&env, user, Some(a.org.id)).await,
        session_bound_to(&env, user, Some(b.org.id)).await,
    );
    let xml = logout_xml(&a, "id-lr-4", shared, &[], "");
    slo_get(&env, &a, &query(&env, &xml, true, None)).await;
    assert!(revoked(&env, in_a).await);
    assert!(
        !revoked(&env, in_b).await,
        "the other organization's session survives"
    );
    assert_eq!(idp_rows(&env, a.org.id).await, 0);
    assert_eq!(idp_rows(&env, b.org.id).await, 1, "and its IdP row");
    let _ = env.state.storage.users().delete(user).await;
    a.cleanup(&env).await;
    b.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_name_id_answers_like_a_known_one() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    with_slo_url(&env, &fx).await;
    sign_in(&env, &fx).await;
    let known = slo_get(
        &env,
        &fx,
        &query(
            &env,
            &logout_xml(&fx, "id-known-1", &name_id(&fx), &[], ""),
            true,
            Some("r"),
        ),
    )
    .await;
    let unknown = slo_get(
        &env,
        &fx,
        &query(
            &env,
            &logout_xml(&fx, "id-unknown-1", "nobody-at-all", &[], ""),
            true,
            Some("r"),
        ),
    )
    .await;
    assert_eq!(known.status, unknown.status);
    let (k, u) = (redirect_to_idp(&known), redirect_to_idp(&unknown));
    let names = |url: &reqwest::Url| {
        let mut n: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
        n.sort();
        n
    };
    assert_eq!(names(&k), names(&u));
    assert_eq!(known.text(), unknown.text());
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replayed_request_ends_nothing_the_second_time() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    with_slo_url(&env, &fx).await;
    sign_in(&env, &fx).await;
    let q = query(
        &env,
        &logout_xml(&fx, "id-replay-1", &name_id(&fx), &[], ""),
        true,
        None,
    );
    redirect_to_idp(&slo_get(&env, &fx, &q).await);
    // The person signs in again; the captured request is sent again.
    let (_, fresh) = sign_in(&env, &fx).await;
    let res = slo_get(&env, &fx, &q).await;
    assert!(is_neutral_page(&res), "{}", res.text());
    assert!(
        !revoked(&env, fresh).await,
        "a replayed request ends nothing"
    );
    assert!(audit_reasons(&env, &fx, "Organization.Sso.LogoutRefused")
        .await
        .contains(&"replayed".to_string()));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsigned_request_does_not_burn_the_request_id() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    with_slo_url(&env, &fx).await;
    let (_, hosted) = sign_in(&env, &fx).await;
    let xml = logout_xml(&fx, "id-burn-1", &name_id(&fx), &[], "");
    // Anyone can send the id unsigned: the neutral page, nothing ended, nothing claimed.
    let res = slo_get(&env, &fx, &query(&env, &xml, false, None)).await;
    assert!(is_neutral_page(&res));
    assert!(!revoked(&env, hosted).await);
    // The IdP's own request with that id is still honoured.
    redirect_to_idp(&slo_get(&env, &fx, &query(&env, &xml, true, None)).await);
    assert!(revoked(&env, hosted).await);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cache_outage_refuses_the_request() {
    // No cache at all: the claim cannot be made, so nothing ends.
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    with_slo_url(&env, &fx).await;
    let user = user_with_token(&env.state, UserRole::User).await.0.id;
    seed_row(&env, fx.org.id, user, &name_id(&fx)).await;
    let session = session_bound_to(&env, user, Some(fx.org.id)).await;
    let xml = logout_xml(&fx, "id-outage-1", &name_id(&fx), &[], "");
    let res = slo_get(&env, &fx, &query(&env, &xml, true, None)).await;
    assert!(is_neutral_page(&res), "{}", res.text());
    assert!(!revoked(&env, session).await);
    assert_eq!(idp_rows(&env, fx.org.id).await, 1);
    let _ = env.state.storage.users().delete(user).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_org_without_an_idp_slo_url_ends_sessions_and_answers_the_neutral_page() {
    let Some(env) = env(true).await else { return };
    // The fixture's connection has no logout URL.
    let fx = fixture(&env, verified()).await;
    let (_, hosted) = sign_in(&env, &fx).await;
    let xml = logout_xml(&fx, "id-nourl-1", &name_id(&fx), &[], "");
    let res = slo_get(&env, &fx, &query(&env, &xml, true, None)).await;
    assert!(is_neutral_page(&res), "{}", res.text());
    assert!(res.headers.get(header::LOCATION).is_none());
    assert!(
        revoked(&env, hosted).await,
        "a request the IdP signed still ends the sessions"
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stored_invalid_slo_url_is_treated_as_unset_at_use() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    let (_, hosted) = sign_in(&env, &fx).await;
    // A row written by hand: the connection holds an http URL with credentials.
    sqlx::query(
        "UPDATE organizations SET sso_config = jsonb_set(sso_config, '{idp_slo_url}', \
         '\"http://user:pw@evil.example.test/slo\"') WHERE id = $1",
    )
    .bind(fx.org.id)
    .execute(
        &sqlx::PgPool::connect(&test_database_url().unwrap())
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    let xml = logout_xml(&fx, "id-badurl-1", &name_id(&fx), &[], "");
    let res = slo_get(&env, &fx, &query(&env, &xml, true, None)).await;
    // Never a redirect to it: the neutral page, and the sessions still end.
    assert!(is_neutral_page(&res), "{}", res.text());
    assert!(!res.text().contains("evil.example.test"));
    assert!(revoked(&env, hosted).await);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_org_without_an_active_sp_key_does_nothing() {
    let Some(mut env) = env(true).await else {
        return;
    };
    // The connection is saved while the server cannot hold a key: no key row exists.
    let url = test_database_url().unwrap();
    let storage = Storage::connect(&url, &DatabaseConfig::default())
        .await
        .unwrap()
        .with_secret_box(std::sync::Arc::new(SecretBox::parse("").unwrap()));
    env.state.saml_keys = treato_auth_core::SamlKeys::new(std::sync::Arc::new(storage));
    env.app = app_for(env.state.clone()).await;
    let fx = fixture(&env, verified()).await;
    with_slo_url(&env, &fx).await;
    assert_eq!(
        env.state
            .storage
            .saml_sp_keys()
            .count_for_org(fx.org.id)
            .await
            .unwrap(),
        0
    );
    let user = user_with_token(&env.state, UserRole::User).await.0.id;
    seed_row(&env, fx.org.id, user, &name_id(&fx)).await;
    let session = session_bound_to(&env, user, Some(fx.org.id)).await;
    let xml = logout_xml(&fx, "id-nokey-1", &name_id(&fx), &[], "");
    let res = slo_get(&env, &fx, &query(&env, &xml, true, None)).await;
    assert!(is_neutral_page(&res));
    assert!(!revoked(&env, session).await, "no key, no logout");
    // And the metadata does not advertise the endpoint.
    let metadata = request(
        &env.app,
        Method::GET,
        &format!("/sso/saml/{}/metadata", fx.slug),
    )
    .await
    .text();
    assert!(!metadata.contains("SingleLogoutService"));
    let _ = env.state.storage.users().delete(user).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_metadata_lists_the_logout_endpoints_only_with_a_key_and_a_saml_connection() {
    let Some(env) = env(false).await else { return };
    // No SAML connection (an org that only has a key made by prepare): no endpoint.
    let bare = fixture(
        &env,
        OrgOpts {
            client_without_redirect: true,
            ..OrgOpts::default()
        },
    )
    .await;
    let res = authed(
        &env.app,
        Method::POST,
        &format!("/organizations/{}/sso/saml/prepare", bare.org.id),
        &bare.owner_token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let md = |fx: &Fixture| {
        let app = env.app.clone();
        let slug = fx.slug.clone();
        async move {
            request(&app, Method::GET, &format!("/sso/saml/{slug}/metadata"))
                .await
                .text()
        }
    };
    assert!(!md(&bare).await.contains("SingleLogoutService"));
    // A connection with a key: both bindings, at the organization's SLO URL.
    let fx = fixture(&env, verified()).await;
    let xml = md(&fx).await;
    assert_eq!(xml.matches("<md:SingleLogoutService").count(), 2, "{xml}");
    assert!(xml.contains(&format!("{ISSUER}/sso/saml/{}/slo", fx.slug)));
    assert!(xml.contains("HTTP-Redirect") && xml.contains("HTTP-POST"));
    bare.cleanup(&env).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn forged_slo_requests_do_not_spend_the_sign_in_org_bucket() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    for i in 0..5 {
        let xml = logout_xml(&fx, &format!("id-forged-{i}"), "victim", &[], "");
        let res = slo_get(&env, &fx, &query(&env, &xml, false, None)).await;
        assert!(is_neutral_page(&res));
    }
    let count = |tier: &str| {
        let (cache, org) = (env.state.cache.clone(), fx.org.id);
        let tier = tier.to_string();
        async move {
            let window = Utc::now().timestamp() as u64 / 60;
            let mut total = 0;
            for w in [window - 1, window] {
                total += cache
                    .get_count(&format!("rl:{tier}:{org}:{w}"))
                    .await
                    .unwrap()
                    .unwrap_or(0);
            }
            total
        }
    };
    assert_eq!(count("sso_slo_org").await, 5, "the logout budget was spent");
    // The fixture's own sign-in start used none of it, and the forged requests none of theirs:
    // the sign-in bucket holds only what real starts charged (none, here).
    assert_eq!(count("sso_org").await, 0, "the sign-in budget is untouched");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_refusal_audit_is_written_once_a_minute_per_org_and_reason() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    let xml = logout_xml(&fx, "id-audit-1", "victim", &[], "");
    for _ in 0..4 {
        slo_get(
            &env,
            &fx,
            &query(&env, &xml, true, None).replace("Signature=", "Signature=AAAA"),
        )
        .await;
    }
    // Four bad signatures in a minute: one row.
    let reasons = audit_reasons(&env, &fx, "Organization.Sso.LogoutRefused").await;
    assert_eq!(
        reasons.iter().filter(|r| *r == "bad_signature").count(),
        1,
        "{reasons:?}"
    );
    // Another reason in the same minute is its own row.
    let stale = {
        let mut x = logout_xml(&fx, "id-audit-2", "victim", &[], "");
        x = x.replacen(
            &Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)[..16],
            "2020-01-01T00:00",
            1,
        );
        x
    };
    slo_get(&env, &fx, &query(&env, &stale, true, None)).await;
    let reasons = audit_reasons(&env, &fx, "Organization.Sso.LogoutRefused").await;
    assert!(reasons.contains(&"stale".to_string()), "{reasons:?}");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn executing_an_erasure_deletes_the_users_idp_session_rows() {
    // The erasure list names the table, so a person who asked to be erased has no row left (the
    // user row is only tombstoned, so the cascade would not fire).
    assert!(treato_storage::erasure::ERASED_TABLES.contains(&("sso_idp_sessions", "user_id")));
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    let user = user_with_token(&env.state, UserRole::User).await.0.id;
    seed_row(&env, fx.org.id, user, "erase-me").await;
    assert_eq!(idp_rows(&env, fx.org.id).await, 1);
    // Delete the way `execute` does: by the listed column.
    sqlx::query("DELETE FROM sso_idp_sessions WHERE user_id = $1")
        .bind(user)
        .execute(
            &sqlx::PgPool::connect(&test_database_url().unwrap())
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(idp_rows(&env, fx.org.id).await, 0);
    let _ = env.state.storage.users().delete(user).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_retention_worker_deletes_rows_past_expires_at_in_the_expired_sessions_step() {
    let Some(env) = env(false).await else { return };
    let fx = fixture(&env, verified()).await;
    let user = user_with_token(&env.state, UserRole::User).await.0.id;
    seed_row(&env, fx.org.id, user, "old").await;
    seed_row(&env, fx.org.id, user, "new").await;
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let old = env.state.protection_key.idp_session_key(fx.org.id, "old");
    sqlx::query("UPDATE sso_idp_sessions SET expires_at = NOW() - interval '3 days' WHERE organization_id = $1 AND name_id_hash = $2")
        .bind(fx.org.id)
        .bind(&old)
        .execute(&pool)
        .await
        .unwrap();
    let deleted = env
        .state
        .storage
        .sso_idp_sessions()
        .cleanup_expired(Utc::now() - Duration::days(1))
        .await
        .unwrap();
    assert!(deleted >= 1);
    assert_eq!(
        idp_rows(&env, fx.org.id).await,
        1,
        "only the expired row went"
    );
    // The retention step calls it (its source names the store).
    let source = include_str!("../retention_admin.rs");
    assert!(source.contains("sso_idp_sessions().cleanup_expired(cutoff)"));
    let _ = env.state.storage.users().delete(user).await;
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_the_user_or_the_org_deletes_the_rows() {
    let Some(env) = env(false).await else { return };
    let (a, b) = (
        fixture(&env, verified()).await,
        fixture(&env, verified()).await,
    );
    let user = user_with_token(&env.state, UserRole::User).await.0.id;
    seed_row(&env, a.org.id, user, "n1").await;
    seed_row(&env, b.org.id, user, "n2").await;
    // The organization's deletion takes its rows.
    env.state
        .storage
        .organizations()
        .delete_organization(a.org.id)
        .await
        .unwrap();
    assert_eq!(idp_rows(&env, a.org.id).await, 0);
    assert_eq!(idp_rows(&env, b.org.id).await, 1);
    // The user's takes theirs.
    env.state.storage.users().delete(user).await.unwrap();
    assert_eq!(idp_rows(&env, b.org.id).await, 0);
    b.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn route_recorder_lists_the_slo_routes_as_public() {
    let state = crate::test_support::test_state().await;
    let (_, recorded) = crate::routes::create_router_recorded(state);
    for method in ["GET", "POST"] {
        let found = recorded
            .iter()
            .find(|r| r.method == method && r.path == "/sso/saml/:org_slug/slo")
            .unwrap_or_else(|| panic!("{method} /sso/saml/:org_slug/slo is not registered"));
        assert_eq!(found.class, crate::route_policy::RouteClass::Public);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn with_sso_switched_off_the_endpoint_does_nothing() {
    let Some(mut env) = env(true).await else {
        return;
    };
    let fx = fixture(&env, verified()).await;
    let (_, hosted) = sign_in(&env, &fx).await;
    // The same database and cache, with SSO switched off.
    let cache = env._redis.as_ref().expect("the cache").cache.clone();
    let off = crate::test_support::test_state_with_cache(cache, |c| {
        c.security.enterprise_sso_enabled = false
    })
    .await;
    env.app = app_for(off).await;
    let xml = logout_xml(&fx, "id-off-1", &name_id(&fx), &[], "");
    let res = slo_get(&env, &fx, &query(&env, &xml, true, None)).await;
    assert!(is_neutral_page(&res));
    assert!(!revoked(&env, hosted).await);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_org_a_visit_and_an_empty_post_all_get_the_neutral_page() {
    let Some(env) = env(false).await else { return };
    let res = request(
        &env.app,
        Method::GET,
        "/sso/saml/no-such-org/slo?SAMLRequest=AAAA",
    )
    .await;
    assert!(is_neutral_page(&res));
    let res = request(&env.app, Method::GET, "/sso/saml/no-such-org/slo").await;
    assert!(is_neutral_page(&res));
    let res = send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/sso/saml/no-such-org/slo")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from("RelayState=x"))
            .unwrap(),
    )
    .await;
    assert!(is_neutral_page(&res));
}

// ── C8: a first-link sign-in records its IdP identity after the proof ────────────────────────

const CODE: &str = "482913";

/// The existing, verified account that holds the fixture's address, with a plain member seat.
async fn holder(env: &Env, fx: &mut Fixture) -> User {
    let mut user = User::new(fx.email("asha.rao"), String::new());
    user.role = UserRole::User;
    user.email_verified = true;
    env.state.storage.users().create(&user).await.unwrap();
    fx.users.push(user.id);
    env.state
        .storage
        .organizations()
        .add_member(&OrganizationMember::new(
            fx.org.id,
            user.id,
            MemberRole::Member,
        ))
        .await
        .unwrap();
    user
}

/// Pretend the code mail went out, and take the proof with it: `POST /sso/link/verify`.
async fn prove_by_email_code(env: &Env, fx: &Fixture, pending: &FinishedSignIn) -> TestResponse {
    use treato_auth_core::{email_otp_stored_code, PendingEmailOtp};
    let request_id = Uuid::new_v4();
    let now = Utc::now();
    let record = PendingEmailOtp {
        request_id,
        email: fx.email("asha.rao").to_lowercase(),
        code: email_otp_stored_code(request_id, CODE),
        attempts: 0,
        created_at: now,
        expires_at: now + Duration::minutes(10),
        purpose: "sso_link".to_string(),
    };
    env.state
        .cache
        .set(
            &format!("email_otp:{request_id}"),
            &serde_json::to_string(&record).unwrap(),
            600,
        )
        .await
        .unwrap();
    assert!(env
        .state
        .storage
        .sso_link_pending()
        .set_otp_request(
            &crate::handlers::sso_flow::handoff_hash(&pending.secret),
            request_id
        )
        .await
        .unwrap());
    send(
        &env.app,
        Request::builder()
            .method(Method::POST)
            .uri("/sso/link/verify")
            .header("x-real-ip", "198.51.100.77")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::COOKIE, &pending.cookie)
            .body(Body::from(
                json!({ "pending": pending.secret, "method": "email_code", "proof": CODE })
                    .to_string(),
            ))
            .unwrap(),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_link_sign_in_records_its_idp_session_after_the_proof() {
    let Some(env) = env(true).await else { return };
    let mut fx = fixture(&env, verified()).await;
    with_slo_url(&env, &fx).await;
    let user = holder(&env, &mut fx).await;
    // The first sign-in of an existing account needs a proof: nothing is recorded before it.
    let pending = assert_needs_proof(&sp_initiated(&env, &fx, |_| {}).await);
    assert_eq!(idp_rows(&env, fx.org.id).await, 0);
    let res = prove_by_email_code(&env, &fx, &pending).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // After it: one row, for this account and the keyed hash of the NameID.
    assert_eq!(idp_rows(&env, fx.org.id).await, 1);
    let hash: String = sqlx::query_scalar(
        "SELECT name_id_hash FROM sso_idp_sessions WHERE organization_id = $1 AND user_id = $2",
    )
    .bind(fx.org.id)
    .bind(user.id)
    .fetch_one(
        &sqlx::PgPool::connect(&test_database_url().unwrap())
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        hash,
        env.state
            .protection_key
            .idp_session_key(fx.org.id, &name_id(&fx))
    );
    // And the IdP's logout now ends the session the proof made.
    let sessions = env
        .state
        .storage
        .sessions()
        .get_by_user(user.id)
        .await
        .unwrap();
    let bound: Vec<_> = sessions
        .iter()
        .filter(|s| s.sso_org_id == Some(fx.org.id))
        .collect();
    assert_eq!(bound.len(), 1);
    assert!(!bound[0].is_revoked);
    let xml = logout_xml(&fx, "id-first-link-1", &name_id(&fx), &[], "");
    redirect_to_idp(&slo_get(&env, &fx, &query(&env, &xml, true, None)).await);
    assert!(revoked(&env, bound[0].id).await);
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_pending_row_holds_the_hash_and_never_the_name_id() {
    let Some(env) = env(true).await else { return };
    // The connection maps an id attribute, so the row's `external_id` is that value and the
    // NameID is not stored for the link at all; only its keyed hash rides in the pending row.
    let mut fx = fixture(
        &env,
        OrgOpts {
            verified_domain: true,
            id_attribute: Some("employeeId"),
            ..OrgOpts::default()
        },
    )
    .await;
    holder(&env, &mut fx).await;
    let pending = assert_needs_proof(
        &sp_initiated(&env, &fx, |s| {
            s.attrs
                .push(("employeeId".to_string(), "emp-77".to_string()))
        })
        .await,
    );
    let row = env
        .state
        .storage
        .sso_link_pending()
        .get(&crate::handlers::sso_flow::handoff_hash(&pending.secret))
        .await
        .unwrap()
        .expect("the pending link");
    assert_eq!(
        row.identity["idp_session_hash"],
        env.state
            .protection_key
            .idp_session_key(fx.org.id, &name_id(&fx))
    );
    assert!(
        !row.identity.to_string().contains(&name_id(&fx)),
        "the NameID is not in the row: {}",
        row.identity
    );
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_old_pending_row_without_the_field_still_commits() {
    let Some(env) = env(true).await else { return };
    let mut fx = fixture(&env, verified()).await;
    let user = holder(&env, &mut fx).await;
    let pending = assert_needs_proof(&sp_initiated(&env, &fx, |_| {}).await);
    // A row written before phase C has no `idp_session_hash`.
    sqlx::query(
        "UPDATE sso_link_pending SET identity = identity - 'idp_session_hash' WHERE organization_id = $1",
    )
    .bind(fx.org.id)
    .execute(&sqlx::PgPool::connect(&test_database_url().unwrap()).await.unwrap())
    .await
    .unwrap();
    let res = prove_by_email_code(&env, &fx, &pending).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    // The link and the session exist; there is simply no IdP row for a logout to find.
    assert_eq!(idp_rows(&env, fx.org.id).await, 0);
    let sessions = env
        .state
        .storage
        .sessions()
        .get_by_user(user.id)
        .await
        .unwrap();
    assert!(sessions.iter().any(|s| s.sso_org_id == Some(fx.org.id)));
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failure_after_the_claim_gives_the_id_back_so_the_idps_retry_is_honoured() {
    let Some(env) = env(true).await else { return };
    let fx = fixture(&env, verified()).await;
    with_slo_url(&env, &fx).await;
    let (user, hosted) = sign_in(&env, &fx).await;
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    // The session update fails for this person only (a trigger scoped to their user id), as a
    // database error in the middle of a verified logout would.
    let name = format!("slo_fail_{}", user.simple());
    sqlx::query(&format!(
        "CREATE FUNCTION {name}() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'slo test failure'; END $$ LANGUAGE plpgsql"
    ))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(&format!(
        "CREATE TRIGGER {name} BEFORE UPDATE ON sessions FOR EACH ROW \
         WHEN (NEW.user_id = '{user}') EXECUTE FUNCTION {name}()"
    ))
    .execute(&pool)
    .await
    .unwrap();
    let xml = logout_xml(&fx, "id-retry-1", &name_id(&fx), &[], "");
    let q = query(&env, &xml, true, None);
    let res = slo_get(&env, &fx, &q).await;
    // A 503 (which an IdP may retry), the neutral body, nothing ended, nothing half-done.
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    assert!(res.text().contains("You can close this window"));
    assert!(!revoked(&env, hosted).await);
    assert_eq!(
        idp_rows(&env, fx.org.id).await,
        1,
        "the transaction rolled back"
    );
    // The fault clears; the same request, the same id, is honoured rather than refused as a replay.
    sqlx::query(&format!("DROP TRIGGER {name} ON sessions"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(&format!("DROP FUNCTION {name}()"))
        .execute(&pool)
        .await
        .unwrap();
    redirect_to_idp(&slo_get(&env, &fx, &q).await);
    assert!(revoked(&env, hosted).await);
    fx.cleanup(&env).await;
}
