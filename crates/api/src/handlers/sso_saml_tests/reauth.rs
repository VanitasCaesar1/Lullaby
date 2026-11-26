//! SAML re-authentication for the org-scoped step-ups of an SSO-bound session (enterprise SSO
//! design §A.5 part 4, commit A13a): `ForceAuthn="true"` in the AuthnRequest, and an assertion
//! whose `AuthnInstant` must be fresh. Children of `sso_saml_tests` for its fixture and IdP.

use super::*;

use std::io::Read;

use axum::body::Body;
use base64::Engine;

use crate::handlers::sso_reauth::MAX_AUTH_AGE_SECS;
use crate::test_support::{bound_sessions, Via};

const RETURN_TO: &str = "/clinic/chart/42";

/// The AuthnRequest XML in an IdP redirect URL (HTTP-Redirect binding: deflated, base64).
fn authn_request_xml(url: &str) -> String {
    let url = reqwest::Url::parse(url).unwrap();
    let encoded = url
        .query_pairs()
        .find(|(k, _)| k == "SAMLRequest")
        .map(|(_, v)| v.into_owned())
        .expect("SAMLRequest");
    let compressed = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap();
    let mut xml = String::new();
    flate2::read::DeflateDecoder::new(compressed.as_slice())
        .read_to_string(&mut xml)
        .unwrap();
    xml
}

struct Reauth {
    redirect: String,
    relay: String,
    request_id: String,
    cookie: String,
}

/// A bound session of a user linked to the fixture's NameID, and its bearer.
async fn bound(env: &Env, fx: &mut Fixture) -> (User, crate::test_support::BoundSessions) {
    let subject = fx.spec("").name_id;
    let user = seed_linked_user_at(
        env,
        fx,
        &nameid_key(),
        &subject,
        Some("emailAddress"),
        format!("linked-{}@example.invalid", Uuid::new_v4()),
    )
    .await;
    let sessions = bound_sessions(&env.state, &user, fx.org.id).await;
    (user, sessions)
}

async fn start_reauth(
    env: &Env,
    sessions: &crate::test_support::BoundSessions,
    via: Via,
) -> Reauth {
    let res = sessions
        .call(
            &env.app,
            via,
            Method::POST,
            "/sso/reauth/start",
            Some(json!({ "purpose": "emergency_access", "return_to": RETURN_TO })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{via:?}: {}", res.text());
    let redirect = res.json()["redirect"].as_str().unwrap().to_string();
    let url = reqwest::Url::parse(&redirect).unwrap();
    assert_eq!(url.host_str(), Some("idp.example.test"));
    let relay = url
        .query_pairs()
        .find(|(k, _)| k == "RelayState")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let request_id = env
        .state
        .storage
        .organizations()
        .get_sso_state(&relay)
        .await
        .unwrap()
        .unwrap()
        .request_id
        .unwrap();
    Reauth {
        redirect,
        relay,
        request_id,
        cookie: bind_cookie_pair(&res).expect("the start sets the binding cookie"),
    }
}

/// The IdP answers with `authn_instant`: `Some(Some(t))` says `t`, `Some(None)` says nothing,
/// `None` leaves whatever the template has.
async fn answer(
    env: &Env,
    fx: &Fixture,
    reauth: &Reauth,
    authn_instant: Option<Option<DateTime<Utc>>>,
) -> TestResponse {
    let mut spec = fx.spec(&reauth.request_id);
    spec.authn_instant = authn_instant;
    let response = b64(&sign(&env.idp, &spec));
    post_acs_with(
        env,
        &fx.slug,
        &response,
        Some(&reauth.relay),
        Some(&reauth.cookie),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reauth_request_forces_authentication_and_a_sign_in_does_not() {
    let Some(env) = env(true).await else { return };
    let mut fx = fixture(&env, OrgOpts::default()).await;
    let (_user, sessions) = bound(&env, &mut fx).await;

    let reauth = start_reauth(&env, &sessions, Via::Bearer).await;
    let xml = authn_request_xml(&reauth.redirect);
    assert!(xml.contains(r#"ForceAuthn="true""#), "{xml}");

    // A normal sign-in asks the IdP nothing of the kind.
    let res = request(&env.app, Method::GET, &format!("/sso/{}/login", fx.slug)).await;
    let location = res.headers.get(header::LOCATION).unwrap().to_str().unwrap();
    let xml = authn_request_xml(location);
    assert!(!xml.contains(r#"ForceAuthn="true""#), "{xml}");
    fx.cleanup(&env).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_authn_instant_leaves_a_claim_and_an_old_or_missing_one_does_not() {
    let Some(env) = env(true).await else { return };
    let mut fx = fixture(&env, OrgOpts::default()).await;
    let (user, sessions) = bound(&env, &mut fx).await;

    for (why, instant) in [
        ("an hour old", Some(Some(Utc::now() - Duration::hours(1)))),
        (
            "just past the limit",
            Some(Some(Utc::now() - Duration::seconds(MAX_AUTH_AGE_SECS + 30))),
        ),
        ("missing", Some(None)),
    ] {
        let reauth = start_reauth(&env, &sessions, Via::Bearer).await;
        let res = answer(&env, &fx, &reauth, instant).await;
        assert_eq!(res.status, StatusCode::SEE_OTHER, "{why}: {}", res.text());
        assert_eq!(
            location(&res),
            format!("{RETURN_TO}#reauth_error=idp_reauth_not_fresh"),
            "{why}"
        );
    }

    // A fresh one: a claim, which the same session turns into a proof for this organization.
    let reauth = start_reauth(&env, &sessions, Via::Bearer).await;
    let res = answer(&env, &fx, &reauth, Some(Some(Utc::now()))).await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    let the_claim = location(&res)
        .strip_prefix(&format!("{RETURN_TO}#reauth="))
        .expect("a claim")
        .to_string();
    let res = sessions
        .call(
            &env.app,
            Via::Bearer,
            Method::POST,
            "/account/step-up/reauth/claim",
            Some(json!({ "claim": the_claim })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let spent = env
        .state
        .storage
        .step_up_proofs()
        .consume_step_up_proof_spent(
            &treato_auth_core::JwtService::hash_refresh_token(
                res.json()["proof"].as_str().unwrap(),
            ),
            user.id,
            sessions.bearer_session,
            "emergency_access",
        )
        .await
        .unwrap()
        .expect("the proof is good");
    assert_eq!(spent.sso_org_id, Some(fx.org.id));
    assert_eq!(spent.method.as_deref(), Some("idp_reauth"));

    // Another NameID is another person: refused, and nothing is claimed.
    let reauth = start_reauth(&env, &sessions, Via::Bearer).await;
    let mut spec = fx.spec(&reauth.request_id);
    spec.name_id = "somebody-else".into();
    spec.authn_instant = Some(Some(Utc::now()));
    let res = post_acs_with(
        &env,
        &fx.slug,
        &b64(&sign(&env.idp, &spec)),
        Some(&reauth.relay),
        Some(&reauth.cookie),
    )
    .await;
    assert_eq!(res.status, StatusCode::SEE_OTHER, "{}", res.text());
    assert_eq!(
        location(&res),
        format!("{RETURN_TO}#reauth_error=sso_failed")
    );
    let _ = Body::empty();
    fx.cleanup(&env).await;
}
