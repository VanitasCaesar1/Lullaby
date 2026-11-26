//! The setup portal's directory-sync step (enterprise SSO phase D, D8): `/setup/scim/*`.
//!
//! A link with the `scim` intent, after a fresh emailed code, makes the organization's directory
//! (always `observing`) and tokens, reads counts and the last twenty request errors, and revokes
//! only the tokens its own link made. It never switches the directory, maps groups or reads a
//! person. DB-backed with a real Redis for the codes; each test returns at once without them (see
//! `setup_portal_tests`).

use axum::http::{Method, StatusCode};
use lullaby_core::JwtService;
use lullaby_storage::scim::{NewRequestError, NewScimUser};
use serde_json::{json, Value};
use uuid::Uuid;

use super::security_alert_tests::{mail_config, mail_stub};
use super::setup_portal_tests::{seed, Fx};
use crate::test_support::{test_database_url, test_state_with_redis, TestResponse};

/// A portal fixture whose link carries `intents`, with `SCIM_ENABLED` as given.
async fn fx(scim_enabled: bool, intents: &[&str]) -> Option<Fx> {
    test_database_url()?;
    let (base, mail) = mail_stub().await;
    let mail_cfg = mail_config(base);
    let (state, redis) = test_state_with_redis(move |c| {
        mail_cfg(c);
        c.security.scim_enabled = scim_enabled;
    })
    .await?;
    Some(seed(state, mail, Some(redis), intents).await)
}

fn code(res: &TestResponse) -> String {
    res.json()["error"].as_str().unwrap_or_default().to_string()
}

impl Fx {
    /// A portal session whose fresh code was just verified.
    async fn fresh_session(&self) -> String {
        let cookie = self.session().await;
        self.make_fresh(&cookie).await;
        cookie
    }

    async fn make_fresh(&self, cookie: &str) {
        let (id, code) = self.fresh_code(cookie).await;
        let res = self.fresh_verify(cookie, &id, &code).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    }

    async fn scim_post(&self, cookie: &str, path: &str, body: Option<Value>) -> TestResponse {
        self.call(Method::POST, path, Some(cookie), body).await
    }

    async fn tokens(&self) -> Vec<lullaby_storage::scim::ScimToken> {
        let scim = self.state.storage.scim();
        match scim.directory_for_org(self.org.id).await.unwrap() {
            Some(d) => scim.tokens(d.id).await.unwrap(),
            None => Vec::new(),
        }
    }

    /// The organization's directory made by someone other than the link, with one owner token.
    async fn owners_directory(&self) -> (lullaby_storage::scim::ScimDirectory, Uuid) {
        let scim = self.state.storage.scim();
        let mut tx = self.state.storage.begin().await.unwrap();
        let d = scim
            .create_directory_in(&mut tx, self.org.id, Some(self.owner.id))
            .await
            .unwrap();
        let t = scim
            .create_token_in(
                &mut tx,
                d.id,
                &JwtService::hash_refresh_token(&format!("lscim_owners_{}", Uuid::new_v4())),
                Some("owner"),
                Some(self.owner.id),
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
        (d, t.id)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_with_scim_creates_an_observing_directory_and_one_token_after_a_fresh_code() {
    let Some(fx) = fx(true, &["scim"]).await else {
        return;
    };
    let cookie = fx.fresh_session().await;
    let res = fx.scim_post(&cookie, "/setup/scim/directory", None).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert_eq!(res.json()["state"], "observing");
    let res = fx
        .scim_post(
            &cookie,
            "/setup/scim/tokens",
            Some(json!({ "label": "Entra" })),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let body = res.json();
    assert!(body["token"].as_str().unwrap().starts_with("lscim_"));
    assert_eq!(body["label"], "Entra");

    let directory = fx
        .state
        .storage
        .scim()
        .directory_for_org(fx.org.id)
        .await
        .unwrap()
        .expect("the directory exists");
    assert_eq!(directory.state, "observing");
    assert_eq!(directory.created_by, None, "a link id is not a user id");
    let tokens = fx.tokens().await;
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].via_setup_link, Some(fx.link.id));
    assert_eq!(tokens[0].created_by, None);

    // Both changes are audited as the link, with no name.
    for key in ["Directory.Created", "Directory.Token.Created"] {
        let events = fx.events(key).await;
        assert_eq!(events.len(), 1, "{key}");
        let actor = events[0].actor.as_ref().expect("an actor");
        assert_eq!(actor.kind.as_str(), "setup_link", "{key}");
        assert_eq!(actor.id, fx.link.id.to_string(), "{key}");
        assert_eq!(actor.name, None, "{key}");
    }
    // The token really is the directory's: it opens the SCIM front door.
    let secret = body["token"].as_str().unwrap();
    let found = fx
        .state
        .storage
        .scim()
        .find_live_token(&JwtService::hash_refresh_token(secret))
        .await
        .unwrap();
    assert_eq!(found.map(|t| t.directory_id), Some(directory.id));
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_fresh_code_it_is_403_fresh_code_required() {
    let Some(fx) = fx(true, &["scim"]).await else {
        return;
    };
    // A session that signed in with the open code is not fresh.
    let cookie = fx.session().await;
    for (method, path) in [
        (Method::POST, "/setup/scim/directory".to_string()),
        (Method::POST, "/setup/scim/tokens".to_string()),
        (
            Method::DELETE,
            format!("/setup/scim/tokens/{}", Uuid::new_v4()),
        ),
    ] {
        let res = fx.call(method.clone(), &path, Some(&cookie), None).await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "{method} {path}: {}",
            res.text()
        );
        assert_eq!(code(&res), "fresh_code_required", "{method} {path}");
    }
    assert!(fx
        .state
        .storage
        .scim()
        .directory_for_org(fx.org.id)
        .await
        .unwrap()
        .is_none());
    // Reading needs no fresh code.
    let res = fx
        .call(Method::GET, "/setup/scim", Some(&cookie), None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_token_is_shown_once_and_stored_hashed() {
    let Some(fx) = fx(true, &["domain", "scim"]).await else {
        return;
    };
    let cookie = fx.fresh_session().await;
    fx.scim_post(&cookie, "/setup/scim/directory", None).await;
    let res = fx.scim_post(&cookie, "/setup/scim/tokens", None).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let secret = res.json()["token"].as_str().unwrap().to_string();
    let cache = res
        .headers
        .get("cache-control")
        .and_then(|v| v.to_str().ok());
    assert!(cache.is_some_and(|c| c.contains("no-store")), "{cache:?}");
    // Not in any later answer, and not in the audit.
    for path in ["/setup/scim", "/setup/state"] {
        let again = fx.call(Method::GET, path, Some(&cookie), None).await;
        assert_eq!(again.status, StatusCode::OK, "{path}");
        assert!(!again.text().contains(&secret), "{path} repeats the token");
        assert!(!again.text().contains("token_hash"), "{path}");
    }
    for key in ["Directory.Created", "Directory.Token.Created"] {
        for event in fx.events(key).await {
            assert!(!serde_json::to_string(&event).unwrap().contains(&secret));
        }
    }
    // Stored as the SHA-256 of the secret, not the secret.
    let found = fx
        .state
        .storage
        .scim()
        .find_live_token(&JwtService::hash_refresh_token(&secret))
        .await
        .unwrap()
        .expect("the hash finds the token");
    assert_ne!(found.token_hash, secret);
    assert_eq!(found.token_hash, JwtService::hash_refresh_token(&secret));
    assert!(fx
        .state
        .storage
        .scim()
        .find_live_token(&secret)
        .await
        .unwrap()
        .is_none());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_cannot_switch_the_directory_to_authoritative_or_map_groups() {
    let Some(fx) = fx(true, &["scim"]).await else {
        return;
    };
    let cookie = fx.fresh_session().await;
    fx.scim_post(&cookie, "/setup/scim/directory", None).await;
    // The portal has no such route.
    for (method, path) in [
        (Method::PUT, "/setup/scim/state"),
        (Method::POST, "/setup/scim/state"),
        (Method::POST, "/setup/scim/dry-run"),
        (Method::PUT, "/setup/scim/mappings"),
        (Method::GET, "/setup/scim/mappings"),
        (Method::GET, "/setup/scim/users"),
        (Method::GET, "/setup/scim/groups"),
    ] {
        let res = fx
            .call(
                method.clone(),
                path,
                Some(&cookie),
                Some(json!({ "state": "authoritative" })),
            )
            .await;
        // Not a route: an error, or the page's HTML fallback, never a JSON answer.
        assert!(
            !(res.status.is_success() && res.text().trim_start().starts_with('{')),
            "{method} {path}: {} {}",
            res.status,
            res.text()
        );
    }
    // The owners' routes do not take the setup cookie.
    let org = fx.org.id;
    for (method, path) in [
        (Method::PUT, format!("/organizations/{org}/directory/state")),
        (
            Method::POST,
            format!("/organizations/{org}/directory/dry-run"),
        ),
        (
            Method::PUT,
            format!("/organizations/{org}/directory/mappings"),
        ),
    ] {
        let res = fx
            .call(
                method.clone(),
                &path,
                Some(&cookie),
                Some(json!({ "state": "authoritative" })),
            )
            .await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "{method} {path}: {}",
            res.text()
        );
    }
    // The portal's code never reaches the owner-only handlers: it holds no `MemberActor`.
    let portal = include_str!("setup_scim.rs");
    for forbidden in [
        "scim_authority",
        "scim_mappings",
        "require_owner",
        "MemberActor",
    ] {
        assert!(
            !portal.contains(forbidden),
            "setup_scim.rs must not use {forbidden}"
        );
    }
    let directory = fx
        .state
        .storage
        .scim()
        .directory_for_org(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(directory.state, "observing");
    assert!(directory.authoritative_at.is_none());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_sees_counts_and_twenty_errors_and_no_users() {
    let Some(fx) = fx(true, &["scim"]).await else {
        return;
    };
    let (dir, _) = fx.owners_directory().await;
    let scim = fx.state.storage.scim();
    for i in 0..3 {
        let name = format!("secret.person{i}@acme.example.invalid");
        let resource = json!({ "userName": name });
        let mut tx = fx.state.storage.begin().await.unwrap();
        scim.insert_user_in(
            &mut tx,
            &NewScimUser {
                directory_id: dir.id,
                user_id: None,
                user_name: &name,
                external_id: Some(&format!("ext-{i}")),
                work_email: Some(&name),
                active: true,
                display_name: Some("Asha Rao"),
                link_state: "pending_create",
                resource: &resource,
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    for i in 0..25 {
        scim.record_request_error(&NewRequestError {
            directory_id: dir.id,
            token_id: None,
            method: "POST",
            route: "/scim/v2/:directory_id/Users",
            status: 400,
            scim_type: Some("invalidValue"),
            detail: Some(&format!("error number {i}")),
        })
        .await
        .unwrap();
    }
    let cookie = fx.session().await;
    let res = fx
        .call(Method::GET, "/setup/scim", Some(&cookie), None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["directory"]["counts"]["users"], 3);
    assert_eq!(body["directory"]["state"], "observing");
    assert_eq!(
        body["directory"]["last_errors"].as_array().unwrap().len(),
        20
    );
    // No person: not a name, an address, an id, or a list of them.
    let text = res.text();
    assert!(!text.contains("secret.person"), "{text}");
    assert!(!text.contains("Asha"), "{text}");
    assert!(body["directory"].get("users").is_none());
    assert!(body["directory"].get("groups").is_none());
    // The same summary rides on `/setup/state`.
    let state = fx
        .call(Method::GET, "/setup/state", Some(&cookie), None)
        .await;
    assert_eq!(state.json()["scim"]["directory"]["counts"]["users"], 3);
    assert!(!state.text().contains("secret.person"));
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn scim_enabled_false_answers_409_scim_unavailable() {
    // The link was issued while the switch was on; the switch is off now.
    let Some(fx) = fx(false, &["domain", "scim"]).await else {
        return;
    };
    let cookie = fx.session().await;
    for (method, path) in [
        (Method::GET, "/setup/scim".to_string()),
        (Method::POST, "/setup/scim/directory".to_string()),
        (Method::POST, "/setup/scim/tokens".to_string()),
        (
            Method::DELETE,
            format!("/setup/scim/tokens/{}", Uuid::new_v4()),
        ),
    ] {
        let res = fx.call(method.clone(), &path, Some(&cookie), None).await;
        assert_eq!(
            res.status,
            StatusCode::CONFLICT,
            "{method} {path}: {}",
            res.text()
        );
        assert_eq!(code(&res), "scim_unavailable", "{method} {path}");
    }
    // The link itself is unchanged, and the wizard is told why the step cannot run.
    let state = fx
        .call(Method::GET, "/setup/state", Some(&cookie), None)
        .await;
    assert_eq!(state.status, StatusCode::OK, "{}", state.text());
    assert_eq!(state.json()["scim"], json!({ "available": false }));
    assert!(fx.link_now().await.revoked_at.is_none());
    assert!(fx.tokens().await.is_empty());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_third_live_token_is_refused() {
    let Some(fx) = fx(true, &["scim"]).await else {
        return;
    };
    let cookie = fx.fresh_session().await;
    fx.scim_post(&cookie, "/setup/scim/directory", None).await;
    for _ in 0..2 {
        let res = fx.scim_post(&cookie, "/setup/scim/tokens", None).await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    }
    let res = fx.scim_post(&cookie, "/setup/scim/tokens", None).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "token_limit");
    assert_eq!(fx.tokens().await.len(), 2);
    fx.cleanup().await;
}

impl Fx {
    /// Move the owners' directory (made by `owners_directory`) the way an owner's switch would.
    async fn move_directory(
        &self,
        directory: &lullaby_storage::scim::ScimDirectory,
        state: lullaby_storage::scim::DirectoryState,
        resume: Option<lullaby_storage::scim::DirectoryState>,
    ) {
        let mut tx = self.state.storage.begin().await.unwrap();
        self.state
            .storage
            .scim()
            .set_state_in(&mut tx, directory.id, state, resume, self.owner.id)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
}

/// A link may mint a token only while the directory is `observing` (T-D2: a link's token only
/// watches). An owner who switched to authoritative, or paused an authoritative directory, must
/// not find an outsider's token able to create accounts and deactivate members.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_cannot_mint_a_token_for_an_authoritative_or_paused_directory() {
    use lullaby_storage::scim::DirectoryState::{Authoritative, Observing, Paused};
    let Some(fx) = fx(true, &["scim"]).await else {
        return;
    };
    let (directory, _) = fx.owners_directory().await;
    let cookie = fx.fresh_session().await;
    let before = fx.tokens().await.len();
    for (state, resume) in [
        (Authoritative, None),
        (Paused, Some(Authoritative)),
        (Paused, Some(Observing)),
    ] {
        fx.move_directory(&directory, state, resume).await;
        let res = fx.scim_post(&cookie, "/setup/scim/tokens", None).await;
        assert_eq!(
            res.status,
            StatusCode::CONFLICT,
            "{state:?}/{resume:?}: {}",
            res.text()
        );
        assert_eq!(
            code(&res),
            "directory_not_observing",
            "{state:?}/{resume:?}"
        );
        assert_eq!(fx.tokens().await.len(), before, "{state:?}/{resume:?}");
        // The wizard is told the step is unavailable, so it does not offer the mint.
        let step = fx
            .call(Method::GET, "/setup/state", Some(&cookie), None)
            .await;
        assert_eq!(step.status, StatusCode::OK, "{}", step.text());
        assert_eq!(
            step.json()["scim"]["available"],
            false,
            "{state:?}/{resume:?}"
        );
        assert!(step.json()["scim"]["directory"].is_null());
    }
    // Back to observing, the same link can mint.
    fx.move_directory(&directory, Observing, None).await;
    let res = fx.scim_post(&cookie, "/setup/scim/tokens", None).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_revokes_only_the_tokens_it_created() {
    let Some(fx) = fx(true, &["scim"]).await else {
        return;
    };
    let (_, owners_token) = fx.owners_directory().await;
    let cookie = fx.fresh_session().await;
    // The owners' directory already exists: the link may not make another.
    let res = fx.scim_post(&cookie, "/setup/scim/directory", None).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    assert_eq!(code(&res), "directory_exists");
    let made = fx.scim_post(&cookie, "/setup/scim/tokens", None).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let mine = made.json()["id"].as_str().unwrap().to_string();
    // The owner's token is "not found" to the link, and stays live.
    let res = fx
        .call(
            Method::DELETE,
            &format!("/setup/scim/tokens/{owners_token}"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(code(&res), "token_not_found");
    let live = |tokens: &[lullaby_storage::scim::ScimToken]| {
        tokens.iter().filter(|t| t.revoked_at.is_none()).count()
    };
    assert_eq!(live(&fx.tokens().await), 2);
    // The state names only the link's own token, and counts the others.
    let state = fx
        .call(Method::GET, "/setup/scim", Some(&cookie), None)
        .await
        .json();
    let listed = state["directory"]["tokens"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["id"], mine);
    assert_eq!(state["directory"]["other_live_tokens"], 1);
    assert!(
        !state.to_string().contains("\"owner\""),
        "the owner's label is not shown"
    );
    // Its own goes.
    let res = fx
        .call(
            Method::DELETE,
            &format!("/setup/scim/tokens/{mine}"),
            Some(&cookie),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());
    assert_eq!(live(&fx.tokens().await), 1);
    let events = fx.events("Directory.Token.Revoked").await;
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].actor.as_ref().unwrap().kind.as_str(),
        "setup_link"
    );
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_makes_a_few_tokens_in_all() {
    let Some(fx) = fx(true, &["scim"]).await else {
        return;
    };
    let cookie = fx.fresh_session().await;
    fx.scim_post(&cookie, "/setup/scim/directory", None).await;
    for _ in 0..lullaby_storage::scim::LINK_TOKEN_CAP {
        let made = fx.scim_post(&cookie, "/setup/scim/tokens", None).await;
        assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
        let id = made.json()["id"].as_str().unwrap().to_string();
        let gone = fx
            .call(
                Method::DELETE,
                &format!("/setup/scim/tokens/{id}"),
                Some(&cookie),
                None,
            )
            .await;
        assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.text());
    }
    let res = fx.scim_post(&cookie, "/setup/scim/tokens", None).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.text());
    assert_eq!(code(&res), "setup_scim_token_limit");
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_without_the_scim_intent_cannot_reach_the_step() {
    let Some(fx) = fx(true, &["domain"]).await else {
        return;
    };
    let cookie = fx.fresh_session().await;
    for (method, path) in [
        (Method::GET, "/setup/scim"),
        (Method::POST, "/setup/scim/directory"),
        (Method::POST, "/setup/scim/tokens"),
    ] {
        let res = fx.call(method.clone(), path, Some(&cookie), None).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{method} {path}");
        assert_eq!(code(&res), "intent_not_allowed");
    }
    // No `scim` key in the state either.
    let state = fx
        .call(Method::GET, "/setup/state", Some(&cookie), None)
        .await
        .json();
    assert!(state.get("scim").is_none());
    assert!(fx.tokens().await.is_empty());
    fx.cleanup().await;
}
#[tokio::test(flavor = "multi_thread")]
async fn progress_and_the_completion_summary_count_the_links_tokens() {
    let Some(fx) = fx(true, &["scim"]).await else {
        return;
    };
    let cookie = fx.fresh_session().await;
    fx.scim_post(&cookie, "/setup/scim/directory", None).await;
    fx.scim_post(&cookie, "/setup/scim/tokens", None).await;
    let link = fx.link_now().await;
    let progress = crate::handlers::setup_link::progress_of(&fx.state, &link)
        .await
        .unwrap();
    assert_eq!(
        progress["directory"],
        json!({ "state": "observing", "tokens": 1 })
    );
    let done = fx
        .call(Method::POST, "/setup/complete", Some(&cookie), None)
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert_eq!(done.json()["summary"]["directory"]["tokens"], 1);
    // The one completion event carries the count, and no secret.
    let events = fx.events("Organization.SetupLink.Completed").await;
    assert_eq!(events.len(), 1);
    let event = serde_json::to_value(&events[0]).unwrap();
    assert_eq!(event["metadata"]["directory_tokens"], 1, "{event}");
    assert!(!event.to_string().contains("lscim_"));
    // The tokens outlive the link: the identity provider keeps using them.
    assert_eq!(
        fx.tokens()
            .await
            .iter()
            .filter(|t| t.revoked_at.is_none())
            .count(),
        1
    );
    fx.cleanup().await;
}

/// A mint that commits while Finish is running is in the summary: Finish takes the link's row
/// (the mint holds it, so Finish waits), and only then reads what the link did. Deterministic with
/// a held lock: the "mint" holds the link row, Finish starts, and the token commits a moment later.
/// (Before, the summary was read first and the token was missed.)
#[tokio::test(flavor = "multi_thread")]
async fn the_finish_summary_counts_a_token_minted_while_finishing() {
    let Some(fx) = fx(true, &["scim"]).await else {
        return;
    };
    let cookie = fx.fresh_session().await;
    let made = fx.scim_post(&cookie, "/setup/scim/directory", None).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.text());
    let directory = fx
        .state
        .storage
        .scim()
        .directory_for_org(fx.org.id)
        .await
        .unwrap()
        .unwrap();
    // The mint is in flight: its transaction holds the link's row. `FOR NO KEY UPDATE` is what
    // Finish's own update conflicts with, and it lets the portal's session check (which only takes
    // a key share on the row) through, so the request reaches the handler before it waits.
    let mut minting = fx.state.storage.begin().await.unwrap();
    sqlx::query("SELECT id FROM setup_links WHERE id = $1 FOR NO KEY UPDATE")
        .bind(fx.link.id)
        .fetch_one(&mut *minting)
        .await
        .unwrap();
    let token = fx
        .state
        .storage
        .scim()
        .create_link_token_in(
            &mut minting,
            directory.id,
            &JwtService::hash_refresh_token(&format!("lscim_inflight_{}", Uuid::new_v4())),
            None,
            fx.link.id,
        )
        .await
        .unwrap();
    let finish = fx.call(Method::POST, "/setup/complete", Some(&cookie), None);
    // Commit only once Finish's update is parked behind the held row (never a guess at timing).
    let raw = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    let commit = async {
        let mut waited = 0;
        loop {
            let parked: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pg_stat_activity \
                  WHERE datname = current_database() AND wait_event_type = 'Lock' \
                    AND query LIKE 'UPDATE setup_links SET revoked_at = NOW(), revoked_reason = ''completed''%'",
            )
            .fetch_one(&raw)
            .await
            .unwrap();
            if parked > 0 {
                break;
            }
            waited += 1;
            assert!(waited < 200, "Finish never reached its update");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        minting.commit().await.unwrap();
    };
    let (done, ()) = tokio::join!(finish, commit);
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert_eq!(done.json()["summary"]["directory"]["tokens"], 1);
    let events = fx.events("Organization.SetupLink.Completed").await;
    let event = serde_json::to_value(&events[0]).unwrap();
    assert_eq!(event["metadata"]["directory_tokens"], 1, "{event}");
    // The token it counted is live, and is the link's.
    assert!(fx
        .tokens()
        .await
        .iter()
        .any(|t| t.id == token.id && t.revoked_at.is_none()));
    fx.cleanup().await;
}
