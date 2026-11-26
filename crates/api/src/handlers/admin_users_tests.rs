//! The users console API through the real router (Wave 2, "Users, end to end"): create and
//! invite, profile edits, metadata, verification, second factors, ban with a reason, the
//! per-user feeds and the CSV export.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`. Rows carry a unique
//! tag in the email so searches and cleanup isolate them from whatever else is in the database.

use std::sync::{Arc, Mutex};

use axum::{http::Method, http::StatusCode, Router};
use lullaby_common::{
    LoginAttempt, MemberRole, Organization, OrganizationMember, Session, SocialAccount,
    SocialProvider, User, UserRole, UserStatus,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::test_support::{
    app_for, request_json, test_database_url, test_state_with, TestResponse,
};
use crate::AppState;

/// What the stand-in mail provider received, one JSON body per `POST /emails`.
#[derive(Clone, Default)]
struct Mail(Arc<Mutex<Vec<Value>>>);

impl Mail {
    fn count(&self) -> usize {
        self.0.lock().map(|m| m.len()).unwrap_or(0)
    }

    /// The text of the latest mail.
    fn last_text(&self) -> String {
        self.0
            .lock()
            .ok()
            .and_then(|m| m.last().cloned())
            .and_then(|b| b["text"].as_str().map(str::to_string))
            .unwrap_or_default()
    }

    /// The token at the end of the first `/password/reset/` link of the latest mail.
    fn reset_token(&self) -> Option<String> {
        let text = self.last_text();
        let rest = text.split("/password/reset/").nth(1)?;
        Some(
            rest.chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                .collect(),
        )
    }
}

async fn mail_stub() -> (String, Mail) {
    use axum::{extract::State as AxState, routing::post, Json};
    async fn emails(AxState(mail): AxState<Mail>, Json(body): Json<Value>) -> StatusCode {
        if let Ok(mut all) = mail.0.lock() {
            all.push(body);
        }
        StatusCode::OK
    }
    let mail = Mail::default();
    let app = Router::new()
        .route("/emails", post(emails))
        .with_state(mail.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, mail)
}

struct Env {
    state: AppState,
    app: Router,
    admin: User,
    token: String,
    tag: String,
    users: Vec<Uuid>,
    orgs: Vec<Uuid>,
}

async fn env_with(state: AppState, role: UserRole) -> Option<Env> {
    test_database_url()?;
    let app = app_for(state.clone()).await;
    let (admin, token) = user_with_token(&state, role).await;
    Some(Env {
        state,
        app,
        users: vec![admin.id],
        admin,
        token,
        tag: Uuid::new_v4().simple().to_string(),
        orgs: Vec::new(),
    })
}

async fn plain_env() -> Option<Env> {
    test_database_url()?;
    env_with(test_state_with(|_| {}).await, UserRole::Admin).await
}

impl Env {
    fn email(&self, label: &str) -> String {
        format!("{label}-{}@example.invalid", self.tag)
    }

    /// A stored user with a tagged email.
    async fn user(&mut self, label: &str, tweak: impl FnOnce(&mut User)) -> User {
        let mut user = User::new(self.email(label), String::new());
        tweak(&mut user);
        self.state.storage.users().create(&user).await.unwrap();
        self.users.push(user.id);
        user
    }

    async fn get(&self, uri: &str) -> TestResponse {
        authed(&self.app, Method::GET, uri, &self.token, None).await
    }

    async fn send(&self, method: Method, uri: &str, body: Option<&Value>) -> TestResponse {
        authed(&self.app, method, uri, &self.token, body).await
    }

    /// Track a user created through the API so cleanup removes it.
    fn track(&mut self, res: &TestResponse) -> Uuid {
        let id: Uuid = res.json()["user"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("no user id in {}", res.text()))
            .parse()
            .unwrap();
        self.users.push(id);
        id
    }

    async fn cleanup(self) {
        for org in &self.orgs {
            let _ = self
                .state
                .storage
                .organizations()
                .delete_organization(*org)
                .await;
        }
        for id in &self.users {
            let _ = self.state.storage.users().delete(*id).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn create_by_email_invites_with_a_one_time_link_that_sets_a_password() {
    // DB-backed. Before this the console could not create a user at all.
    if test_database_url().is_none() {
        return;
    }
    let (base, mail) = mail_stub().await;
    let state = test_state_with(move |c| {
        c.email.api_key = "test-key".into();
        c.email.api_base = base;
        c.email.base_url = "https://auth.example.test".into();
    })
    .await;
    let mut env = env_with(state, UserRole::Admin).await.unwrap();
    let email = env.email("invitee");
    let shouty = email.to_uppercase();

    // Not an administrator: refused before anything is made.
    let plain = env.user("plain", |_| {}).await;
    let plain_token = env
        .state
        .jwt_service
        .create_access_token(plain.id, &plain.email, None)
        .unwrap();
    let res = authed(
        &env.app,
        Method::POST,
        "/admin/users",
        &plain_token,
        Some(&json!({"email": email})),
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    assert!(env
        .state
        .storage
        .users()
        .get_by_email(&email)
        .await
        .unwrap()
        .is_none());

    let res = env
        .send(
            Method::POST,
            "/admin/users",
            Some(&json!({"email": shouty, "name": "  Asha Rao ", "invite": true})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let id = env.track(&res);
    let body = res.json();
    assert_eq!(body["user"]["email"], json!(email));
    assert_eq!(body["user"]["name"], json!("Asha Rao"));
    assert_eq!(body["user"]["role"], json!("user"));
    assert_eq!(body["user"]["email_verified"], json!(false));
    assert_eq!(
        body["delivery"],
        json!({"channel": "email", "sent": true, "reason": null})
    );
    assert_eq!(body["user"]["invitation"]["pending"], json!(true));
    assert_eq!(body["user"]["invitation"]["send_count"], json!(1));
    assert_eq!(mail.count(), 1);
    let token = mail.reset_token().expect("the invitation carries a link");
    assert!(mail
        .last_text()
        .contains("https://auth.example.test/password/reset/"));

    // The sign-in credential exists beside the row.
    let cred = env
        .state
        .storage
        .credentials()
        .find_by_identifier(lullaby_common::CredentialType::Email, &email)
        .await
        .unwrap()
        .expect("email credential");
    assert_eq!(cred.user_id, id);
    assert!(!cred.is_verified);

    // The link works once and sets a password.
    let uri = format!("/password/reset/{token}");
    let pw = json!({"new_password": format!("Str0ng-pass-{}", env.tag)});
    let res = request_json(&env.app, Method::POST, &uri, &pw).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = request_json(&env.app, Method::POST, &uri, &pw).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "a spent link is refused");
    assert!(env
        .state
        .storage
        .users()
        .get(id)
        .await
        .unwrap()
        .unwrap()
        .has_password());
    // (The reset also mails a "password changed" notice.)
    assert_eq!(mail.count(), 2);

    // The same address again is a conflict, in any case.
    let res = env
        .send(
            Method::POST,
            "/admin/users",
            Some(&json!({"email": email.to_uppercase()})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());

    // A resend is refused once the person has signed in.
    let res = env
        .send(Method::POST, &format!("/admin/users/{id}/invite"), None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(mail.count(), 3);
    let mut signed_in = env.state.storage.users().get(id).await.unwrap().unwrap();
    signed_in.last_login = Some(chrono::Utc::now());
    env.state.storage.users().update(&signed_in).await.unwrap();
    let res = env
        .send(Method::POST, &format!("/admin/users/{id}/invite"), None)
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn create_by_phone_makes_a_phone_account_and_sends_nothing() {
    // DB-backed.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let phone = format!("+9198{:08}", Uuid::new_v4().as_u128() % 100_000_000);
    let res = env
        .send(
            Method::POST,
            "/admin/users",
            Some(&json!({"phone": phone, "invite": true, "name": "Phone Person"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let id = env.track(&res);
    let body = res.json();
    assert_eq!(body["user"]["phone"], json!(phone));
    assert_eq!(body["user"]["phone_only"], json!(true));
    assert_eq!(body["user"]["phone_verified"], json!(false));
    assert_eq!(body["delivery"]["channel"], json!("phone"));
    assert_eq!(body["delivery"]["sent"], json!(false));
    assert_eq!(body["user"]["invitation"]["channel"], json!("phone"));
    let cred = env
        .state
        .storage
        .credentials()
        .find_by_identifier(lullaby_common::CredentialType::Phone, &phone)
        .await
        .unwrap()
        .expect("phone credential");
    assert_eq!((cred.user_id, cred.is_verified), (id, false));

    // Same number again, a bad number, nothing at all, a weak password with an invite.
    for (body, status) in [
        (json!({"phone": phone}), StatusCode::CONFLICT),
        (json!({"phone": "98765"}), StatusCode::BAD_REQUEST),
        (json!({"name": "Nobody"}), StatusCode::BAD_REQUEST),
        (
            json!({"email": env.email("both"), "password": "x", "invite": true}),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({"email": env.email("weak"), "password": "short"}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let res = env.send(Method::POST, "/admin/users", Some(&body)).await;
        assert_eq!(res.status, status, "{body} -> {}", res.text());
    }
    // A password set by an administrator must be changed at first sign-in.
    let res = env
        .send(
            Method::POST,
            "/admin/users",
            Some(&json!({"email": env.email("withpw"), "password": format!("Str0ng-pass-{}", env.tag)})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let with_pw = env.track(&res);
    let stored = env
        .state
        .storage
        .users()
        .get(with_pw)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.has_password() && stored.must_reset_password);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn private_metadata_never_reaches_a_token_and_public_metadata_does() {
    // DB-backed. Fails if the claims builder ever reads the private column.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let user = env.user("meta", |_| {}).await;
    let uri = format!("/admin/users/{}/metadata", user.id);

    let res = env.get(&uri).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["public_metadata"], json!({}));
    assert_eq!(res.json()["private_metadata"], json!({}));

    let secret = format!("PRIVATE-MARKER-{}", env.tag);
    let res = env
        .send(
            Method::PUT,
            &uri,
            Some(&json!({
                "public_metadata": {"plan": "pro", "beta": true},
                "private_metadata": {"note": secret},
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["private_metadata"]["note"], json!(secret));

    // Tokens: public rides under lullaby.public_metadata; the private marker appears nowhere.
    let claims = crate::handlers::claims::build_lullaby_claims_for_session(
        &env.state,
        &crate::handlers::claims::ClaimsRequest::new(
            user.id,
            &crate::sso_binding::SessionBinding::none(),
        ),
    )
    .await
    .expect("metadata alone makes the lullaby block");
    let text = serde_json::to_string(&claims).unwrap();
    assert!(
        !text.contains(&secret),
        "private metadata reached the claims: {text}"
    );
    assert_eq!(
        serde_json::to_value(&claims).unwrap()["public_metadata"],
        json!({"plan": "pro", "beta": true})
    );
    // A real signed token round-trips it.
    let token = env
        .state
        .jwt_service
        .create_access_token_with_rbac(user.id, &user.email, None, None, None, Some(claims), None)
        .unwrap();
    let verified = env.state.jwt_service.verify_access_token(&token).unwrap();
    assert_eq!(
        verified.lullaby.unwrap().public_metadata,
        Some(json!({"plan": "pro", "beta": true}))
    );

    // Nothing the user can reach returns it either.
    let user_token = env
        .state
        .jwt_service
        .create_access_token(user.id, &user.email, None)
        .unwrap();
    for uri in ["/profile", "/userinfo"] {
        let res = authed(&env.app, Method::GET, uri, &user_token, None).await;
        assert!(
            !res.text().contains(&secret),
            "{uri} leaked private metadata"
        );
    }
    // A non-admin cannot read it through the admin route.
    let res = authed(&env.app, Method::GET, &uri, &user_token, None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    // A field left out keeps what is stored.
    let res = env
        .send(
            Method::PUT,
            &uri,
            Some(&json!({"public_metadata": {"plan": "free"}})),
        )
        .await;
    assert_eq!(res.json()["private_metadata"]["note"], json!(secret));
    assert_eq!(res.json()["public_metadata"], json!({"plan": "free"}));
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_is_validated_and_audited_without_values() {
    // DB-backed.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let user = env.user("limits", |_| {}).await;
    let uri = format!("/admin/users/{}/metadata", user.id);
    for (body, status) in [
        (json!({}), StatusCode::BAD_REQUEST),
        (json!({"public_metadata": [1, 2]}), StatusCode::BAD_REQUEST),
        (json!({"private_metadata": "text"}), StatusCode::BAD_REQUEST),
        (
            json!({"public_metadata": {"x": "y".repeat(1100)}}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            json!({"private_metadata": {"x": "y".repeat(4200)}}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let res = env.send(Method::PUT, &uri, Some(&body)).await;
        assert_eq!(
            res.status,
            status,
            "{} -> {}",
            body.to_string().len(),
            res.text()
        );
    }
    // 4 KiB is fine for private, and the audit row names sizes, not values.
    let note = format!("note-{}", env.tag);
    let res = env
        .send(
            Method::PUT,
            &uri,
            Some(&json!({"public_metadata": {"k": "v"}, "private_metadata": {"k": note, "pad": "p".repeat(3000)}})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let res = env
        .get(&format!(
            "/admin/audit/events?actor_id={}&key_prefix=User.Metadata",
            env.admin.id
        ))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let events = res.json()["events"].as_array().cloned().unwrap_or_default();
    let mine: Vec<&Value> = events
        .iter()
        .filter(|e| e["targets"].to_string().contains(&user.id.to_string()))
        .collect();
    assert_eq!(mine.len(), 1, "{events:?}");
    assert!(!mine[0].to_string().contains(&note));
    assert_eq!(mine[0]["metadata"]["public_bytes"], json!(9));
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn editing_the_profile_follows_the_verification_rules() {
    // DB-backed.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let phone = format!("+9197{:08}", Uuid::new_v4().as_u128() % 100_000_000);
    let user = env
        .user("edit", |u| {
            u.name = Some("Before".into());
            u.email_verified = true;
            u.phone = Some(phone.clone());
            u.phone_verified = true;
        })
        .await;
    let other = env.user("other", |_| {}).await;
    env.state
        .storage
        .user_admin()
        .add_contact_credential(user.id, lullaby_storage::Contact::Email, &user.email, true)
        .await
        .unwrap();
    let session = Session::new(
        user.id,
        format!("hash-{}", Uuid::new_v4()),
        chrono::Utc::now() + chrono::Duration::hours(1),
    );
    env.state.storage.sessions().create(&session).await.unwrap();
    let uri = format!("/admin/users/{}", user.id);

    // Name only: nothing else moves, the session stays.
    let res = env
        .send(Method::PATCH, &uri, Some(&json!({"name": " After "})))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["name"], json!("After"));
    assert_eq!(res.json()["email_verified"], json!(true));
    assert!(env
        .state
        .storage
        .sessions()
        .get(session.id)
        .await
        .unwrap()
        .is_some());
    let res = env
        .send(Method::PATCH, &uri, Some(&json!({"name": null})))
        .await;
    assert_eq!(res.json()["name"], Value::Null);

    // Taken by someone else.
    let res = env
        .send(
            Method::PATCH,
            &uri,
            Some(&json!({"email": other.email.to_uppercase()})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    let res = env
        .send(Method::PATCH, &uri, Some(&json!({"email": "not an email"})))
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    // A new email is unverified, the old credential is gone, the session is revoked.
    let new_email = env.email("moved");
    let res = env
        .send(
            Method::PATCH,
            &uri,
            Some(&json!({"email": new_email, "send_verification": false})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["email"], json!(new_email));
    assert_eq!(res.json()["email_verified"], json!(false));
    assert_eq!(
        res.json()["phone_verified"],
        json!(true),
        "the phone is untouched"
    );
    let creds = env.state.storage.credentials();
    assert!(creds
        .find_by_identifier(lullaby_common::CredentialType::Email, &user.email)
        .await
        .unwrap()
        .is_none());
    let fresh = creds
        .find_by_identifier(lullaby_common::CredentialType::Email, &new_email)
        .await
        .unwrap()
        .expect("new credential");
    assert!(!fresh.is_verified);
    assert!(env
        .state
        .storage
        .sessions()
        .get(session.id)
        .await
        .unwrap()
        .is_none());

    // A new phone is unverified too; removing it is fine while a real email remains.
    let new_phone = format!("+9196{:08}", Uuid::new_v4().as_u128() % 100_000_000);
    let res = env
        .send(Method::PATCH, &uri, Some(&json!({"phone": new_phone})))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(
        (
            res.json()["phone"].clone(),
            res.json()["phone_verified"].clone()
        ),
        (json!(new_phone), json!(false))
    );
    let res = env
        .send(Method::PATCH, &uri, Some(&json!({"phone": null})))
        .await;
    assert_eq!(res.json()["phone"], Value::Null);
    assert!(creds
        .find_by_identifier(lullaby_common::CredentialType::Phone, &new_phone)
        .await
        .unwrap()
        .is_none());

    // A phone-only account keeps its phone.
    let phone_only = env
        .send(
            Method::POST,
            "/admin/users",
            Some(&json!({"phone": format!("+9195{:08}", Uuid::new_v4().as_u128() % 100_000_000)})),
        )
        .await;
    let po = env.track(&phone_only);
    let res = env
        .send(
            Method::PATCH,
            &format!("/admin/users/{po}"),
            Some(&json!({"phone": null})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn verification_can_be_set_and_cleared_on_the_user_and_its_credential() {
    // DB-backed.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let phone = format!("+9194{:08}", Uuid::new_v4().as_u128() % 100_000_000);
    let user = env.user("verify", |u| u.phone = Some(phone.clone())).await;
    let store = env.state.storage.user_admin();
    store
        .add_contact_credential(user.id, lullaby_storage::Contact::Email, &user.email, false)
        .await
        .unwrap();
    store
        .add_contact_credential(user.id, lullaby_storage::Contact::Phone, &phone, false)
        .await
        .unwrap();
    let uri = format!("/admin/users/{}/verification", user.id);

    let res = env.send(Method::PUT, &uri, Some(&json!({}))).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    let res = env
        .send(
            Method::PUT,
            &uri,
            Some(&json!({"email_verified": true, "phone_verified": true})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["email_verified"], json!(true));
    assert_eq!(res.json()["phone_verified"], json!(true));
    let creds = env.state.storage.credentials();
    let email_cred = creds
        .find_by_identifier(lullaby_common::CredentialType::Email, &user.email)
        .await
        .unwrap()
        .unwrap();
    assert!(email_cred.is_verified && email_cred.verified_at.is_some());

    let res = env
        .send(Method::PUT, &uri, Some(&json!({"phone_verified": false})))
        .await;
    assert_eq!(res.json()["phone_verified"], json!(false));
    assert_eq!(res.json()["email_verified"], json!(true));
    let phone_cred = creds
        .find_by_identifier(lullaby_common::CredentialType::Phone, &phone)
        .await
        .unwrap()
        .unwrap();
    assert!(!phone_cred.is_verified);

    // A phone number the account does not have cannot be marked.
    let bare = env.user("bare", |_| {}).await;
    let res = env
        .send(
            Method::PUT,
            &format!("/admin/users/{}/verification", bare.id),
            Some(&json!({"phone_verified": true})),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());

    // Another account already holds this email verified: the second cannot claim it.
    let thief = env.user("thief", |_| {}).await;
    env.state
        .storage
        .user_admin()
        .add_contact_credential(
            thief.id,
            lullaby_storage::Contact::Email,
            &user.email,
            false,
        )
        .await
        .unwrap();
    let res = env
        .send(
            Method::PUT,
            &format!("/admin/users/{}/verification", thief.id),
            Some(&json!({"email_verified": true})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.text());
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn password_reset_is_emailed_once_and_refused_where_it_cannot_work() {
    // DB-backed.
    if test_database_url().is_none() {
        return;
    }
    let (base, mail) = mail_stub().await;
    let state = test_state_with(move |c| {
        c.email.api_key = "test-key".into();
        c.email.api_base = base;
        c.email.base_url = "https://auth.example.test".into();
    })
    .await;
    let mut env = env_with(state, UserRole::Admin).await.unwrap();
    let user = env.user("reset", |_| {}).await;
    let uri = format!("/admin/users/{}/password-reset", user.id);
    let res = env.send(Method::POST, &uri, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(mail.count(), 1);
    let first = mail.reset_token().unwrap();
    // A second request retires the first link.
    let res = env.send(Method::POST, &uri, None).await;
    assert_eq!(res.status, StatusCode::OK);
    let second = mail.reset_token().unwrap();
    assert_ne!(first, second);
    let pw = json!({"new_password": format!("Str0ng-pass-{}", env.tag)});
    let res = request_json(
        &env.app,
        Method::POST,
        &format!("/password/reset/{first}"),
        &pw,
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    let res = request_json(
        &env.app,
        Method::POST,
        &format!("/password/reset/{second}"),
        &pw,
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // Phone-only account, suspended account, own account.
    let po = env
        .send(
            Method::POST,
            "/admin/users",
            Some(&json!({"phone": format!("+9193{:08}", Uuid::new_v4().as_u128() % 100_000_000)})),
        )
        .await;
    let po = env.track(&po);
    let res = env
        .send(
            Method::POST,
            &format!("/admin/users/{po}/password-reset"),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    let res = env
        .send(
            Method::POST,
            &format!("/admin/users/{}/password-reset", env.admin.id),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    // Two reset links and the "password changed" notice; the refused calls sent nothing.
    assert_eq!(mail.count(), 3);
    env.cleanup().await;

    // Email not configured: a clear 503, nothing created.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let user = env.user("noreset", |_| {}).await;
    let res = env
        .send(
            Method::POST,
            &format!("/admin/users/{}/password-reset", user.id),
            None,
        )
        .await;
    assert_eq!(
        res.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        res.text()
    );
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn second_factors_are_listed_and_removed_by_an_admin() {
    // DB-backed.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let user = env
        .user("mfa", |u| {
            u.totp_enabled = true;
            u.totp_secret = Some("JBSWY3DPEHPK3PXP".into());
            u.backup_codes = vec!["code-a".into(), "code-b".into()];
        })
        .await;
    let other = env.user("mfa-other", |_| {}).await;
    let passkeys = env.state.storage.passkeys();
    let new_passkey = |name: &str| lullaby_storage::NewPasskey {
        id: Uuid::new_v4(),
        credential_id: Uuid::new_v4().as_bytes().to_vec(),
        name: name.into(),
        passkey: json!({}),
        aaguid: None,
        user_verified: true,
        backup_eligible: false,
        backup_state: false,
        transports: None,
        platform: Some("platform".into()),
        created_at: Some(chrono::Utc::now()),
        enrolment: Default::default(),
    };
    let mine = new_passkey("Laptop");
    let theirs = new_passkey("Phone");
    assert!(passkeys.insert(user.id, &mine).await.unwrap());
    assert!(passkeys.insert(other.id, &theirs).await.unwrap());

    let res = env.get(&format!("/admin/users/{}/mfa", user.id)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["totp_enabled"], json!(true));
    assert_eq!(body["backup_codes_remaining"], json!(2));
    assert_eq!(body["passkeys"].as_array().unwrap().len(), 1);
    assert_eq!(body["passkeys"][0]["name"], json!("Laptop"));
    // Nothing secret is in the answer.
    assert!(!res.text().contains("JBSWY3DPEHPK3PXP") && !res.text().contains("code-a"));

    // A passkey of another account is not removable through this user's URL.
    let res = env
        .send(
            Method::DELETE,
            &format!("/admin/users/{}/mfa/passkeys/{}", user.id, theirs.id),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    assert_eq!(passkeys.count_for_user(other.id).await.unwrap(), 1);
    let res = env
        .send(
            Method::DELETE,
            &format!("/admin/users/{}/mfa/passkeys/{}", user.id, mine.id),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(passkeys.count_for_user(user.id).await.unwrap(), 0);

    let res = env
        .send(
            Method::DELETE,
            &format!("/admin/users/{}/mfa/totp", user.id),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let after = env
        .state
        .storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap();
    assert!(!after.totp_enabled && after.totp_secret.is_none() && after.backup_codes.is_empty());
    let res = env
        .send(
            Method::DELETE,
            &format!("/admin/users/{}/mfa/totp", user.id),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.text());
    // Own factors are not removed from the console.
    let res = env
        .send(
            Method::DELETE,
            &format!("/admin/users/{}/mfa/totp", env.admin.id),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspension_needs_a_reason_shows_it_and_lock_state_can_be_cleared() {
    // DB-backed.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let user = env.user("ban", |_| {}).await;
    let session = Session::new(
        user.id,
        format!("hash-{}", Uuid::new_v4()),
        chrono::Utc::now() + chrono::Duration::hours(1),
    );
    env.state.storage.sessions().create(&session).await.unwrap();
    let status_uri = format!("/admin/users/{}/status", user.id);

    // No reason, blank reason, a reason that is too long: refused and nothing changes.
    for body in [
        json!({"status": "suspended"}),
        json!({"status": "suspended", "reason": "   "}),
        json!({"status": "suspended", "reason": "r".repeat(501)}),
    ] {
        let res = env.send(Method::PUT, &status_uri, Some(&body)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    }
    let stored = env
        .state
        .storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, UserStatus::Active);

    let res = env
        .send(
            Method::PUT,
            &status_uri,
            Some(&json!({"status": "suspended", "reason": " Repeated chargebacks "})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(env
        .state
        .storage
        .sessions()
        .get(session.id)
        .await
        .unwrap()
        .is_none());
    let res = env.get(&format!("/admin/users/{}", user.id)).await;
    let body = res.json();
    assert_eq!(body["status"], json!("suspended"));
    assert_eq!(body["suspension"]["reason"], json!("Repeated chargebacks"));
    assert_eq!(
        body["suspension"]["set_by"],
        json!(env.admin.id.to_string())
    );

    // Lock state: a lock in the future shows as locked until an admin clears it. The console
    // reads the lockout book, the one `/login` writes.
    for _ in 0..5 {
        env.state
            .storage
            .lockout()
            .record_failure(user.id, 5)
            .await
            .unwrap();
    }
    let body = env.get(&format!("/admin/users/{}", user.id)).await.json();
    assert_eq!(
        (
            body["locked"].clone(),
            body["failed_login_attempts"].clone()
        ),
        (json!(true), json!(5))
    );
    let res = env
        .send(
            Method::POST,
            &format!("/admin/users/{}/unlock", user.id),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = env.get(&format!("/admin/users/{}", user.id)).await.json();
    assert_eq!(
        (
            body["locked"].clone(),
            body["failed_login_attempts"].clone()
        ),
        (json!(false), json!(0))
    );

    // Reactivating removes the reason.
    let res = env
        .send(Method::PUT, &status_uri, Some(&json!({"status": "active"})))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = env.get(&format!("/admin/users/{}", user.id)).await.json();
    assert_eq!(body["suspension"], Value::Null);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_unlock_clears_the_lockout_book_and_console_locked_reads_it() {
    // DB-backed.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let user = env.user("locked", |_| {}).await;
    for _ in 0..5 {
        env.state
            .storage
            .lockout()
            .record_failure(user.id, 5)
            .await
            .unwrap();
    }

    // Detail and list both read the book; the legacy `users` columns are untouched.
    let body = env.get(&format!("/admin/users/{}", user.id)).await.json();
    assert_eq!(body["locked"], json!(true));
    assert_eq!(body["failed_login_attempts"], json!(5));
    assert!(body["locked_until"].is_string(), "{body}");
    let list = env
        .get(&format!("/admin/users?q=locked-{}&limit=10", env.tag))
        .await
        .json();
    let row = list["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["id"] == json!(user.id.to_string()))
        .unwrap_or_else(|| panic!("user not in {list}"));
    assert_eq!(row["locked"], json!(true));
    assert_eq!(row["failed_login_attempts"], json!(5));

    let res = env
        .send(
            Method::POST,
            &format!("/admin/users/{}/unlock", user.id),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(env
        .state
        .storage
        .lockout()
        .get(user.id)
        .await
        .unwrap()
        .is_none());
    let body = env.get(&format!("/admin/users/{}", user.id)).await.json();
    assert_eq!(body["locked"], json!(false));
    assert_eq!(body["failed_login_attempts"], json!(0));
    assert_eq!(body["locked_until"], Value::Null);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_cannot_use_these_routes_on_a_peer_or_on_themselves() {
    // DB-backed.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let peer = env.user("peer", |u| u.role = UserRole::Admin).await;
    let boss = env.user("boss", |u| u.role = UserRole::SuperAdmin).await;
    for uri in [peer.id, boss.id] {
        let res = env
            .send(
                Method::PATCH,
                &format!("/admin/users/{uri}"),
                Some(&json!({"email": env.email("takeover")})),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        let res = env
            .send(
                Method::POST,
                &format!("/admin/users/{uri}/password-reset"),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
        let res = env
            .send(
                Method::PUT,
                &format!("/admin/users/{uri}/metadata"),
                Some(&json!({"private_metadata": {"a": 1}})),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    }
    // Their own email is not editable here; their own name is.
    let own = format!("/admin/users/{}", env.admin.id);
    let res = env
        .send(
            Method::PATCH,
            &own,
            Some(&json!({"email": env.email("mine")})),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = env
        .send(Method::PATCH, &own, Some(&json!({"name": "Me"})))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let unchanged = env
        .state
        .storage
        .users()
        .get(peer.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(unchanged.email, peer.email);
    env.cleanup().await;

    // A super admin may.
    let Some(mut env) = env_with(test_state_with(|_| {}).await, UserRole::SuperAdmin).await else {
        return;
    };
    let peer = env.user("peer2", |u| u.role = UserRole::Admin).await;
    let res = env
        .send(
            Method::PATCH,
            &format!("/admin/users/{}", peer.id),
            Some(&json!({"name": "Renamed"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_user_page_feeds_are_scoped_to_that_user() {
    // DB-backed: sessions revoke, devices, identities, login history, memberships.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let a = env.user("feed-a", |_| {}).await;
    let b = env.user("feed-b", |_| {}).await;

    // Identities: credentials and linked accounts of A only.
    env.state
        .storage
        .user_admin()
        .add_contact_credential(a.id, lullaby_storage::Contact::Email, &a.email, true)
        .await
        .unwrap();
    for (user, sub) in [(&a, "a"), (&b, "b")] {
        let account = SocialAccount {
            id: Uuid::new_v4(),
            user_id: user.id,
            provider: SocialProvider::Google,
            provider_user_id: format!("sub-{sub}-{}", env.tag),
            email: Some(format!("{sub}-google-{}@example.invalid", env.tag)),
            name: None,
            avatar_url: None,
            raw_claims: json!({"secret": "RAW-CLAIMS-MARKER"}),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        env.state.storage.social().create(&account).await.unwrap();
    }
    let res = env.get(&format!("/admin/users/{}/identities", a.id)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let kinds: Vec<(String, String)> = res.json()["identities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["kind"].as_str().unwrap().to_string(),
                i["identifier"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    assert_eq!(kinds.len(), 2, "{kinds:?}");
    assert!(kinds.contains(&("email".to_string(), a.email.clone())));
    assert!(kinds.contains(&(
        "google".to_string(),
        format!("a-google-{}@example.invalid", env.tag)
    )));
    assert!(!res.text().contains("RAW-CLAIMS-MARKER") && !res.text().contains("b-google"));

    // Login history: A's attempts, newest first, paged.
    for i in 0..3 {
        let mut attempt = LoginAttempt::success(a.id, &a.email, "203.0.113.7", "TestAgent/1.0");
        attempt.timestamp = chrono::Utc::now() - chrono::Duration::minutes(i);
        env.state
            .storage
            .audit()
            .record_login(&attempt)
            .await
            .unwrap();
    }
    let other = LoginAttempt::success(b.id, &b.email, "198.51.100.9", "Other/1.0");
    env.state
        .storage
        .audit()
        .record_login(&other)
        .await
        .unwrap();
    let res = env
        .get(&format!("/admin/users/{}/login-history?limit=2", a.id))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["attempts"].as_array().unwrap().len(), 2);
    assert!(body["attempts"][0]["success"].as_bool().unwrap());
    let before = body["next_before"]
        .as_str()
        .expect("more pages")
        .to_string();
    let res = env
        .get(&format!(
            "/admin/users/{}/login-history?limit=2&before={}",
            a.id,
            before.replace('+', "%2B")
        ))
        .await;
    assert_eq!(res.json()["attempts"].as_array().unwrap().len(), 1);
    assert_eq!(res.json()["next_before"], Value::Null);
    assert!(!res.text().contains("198.51.100.9"));

    // Memberships: the orgs A is in, not B's.
    let org_a = Organization::new(
        format!("Feed A {}", env.tag),
        format!("feed-a-{}", env.tag),
        a.id,
    );
    let org_b = Organization::new(
        format!("Feed B {}", env.tag),
        format!("feed-b-{}", env.tag),
        b.id,
    );
    let orgs = env.state.storage.organizations();
    for (org, user) in [(&org_a, &a), (&org_b, &b)] {
        orgs.create_organization(org).await.unwrap();
        orgs.add_member(&OrganizationMember::new(org.id, user.id, MemberRole::Owner))
            .await
            .unwrap();
        env.orgs.push(org.id);
    }
    let res = env.get(&format!("/admin/users/{}/memberships", a.id)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let rows = res.json()["memberships"].as_array().cloned().unwrap();
    assert_eq!(rows.len(), 1, "{}", res.text());
    assert_eq!(rows[0]["organization_id"], json!(org_a.id.to_string()));
    assert_eq!(rows[0]["status"], json!("active"));

    // Devices: trusted devices of A only (the list is read from A's own key).
    let trusted = json!({
        "id": "dev-a", "user_id": a.id, "device_fingerprint": "fp", "device_name": "Pixel",
        "browser": "Chrome", "os": "Android", "ip_address": "203.0.113.7",
        "trusted_at": chrono::Utc::now(), "last_used": chrono::Utc::now(),
        "expires_at": chrono::Utc::now() + chrono::Duration::days(10)
    });
    let sessions = env.state.storage.sessions();
    sessions
        .store_temp("trusted_device:dev-a", &trusted.to_string(), 600)
        .await
        .unwrap();
    sessions
        .store_temp(
            &format!("user_devices:{}", a.id),
            &json!(["dev-a"]).to_string(),
            600,
        )
        .await
        .unwrap();
    let res = env.get(&format!("/admin/users/{}/devices", a.id)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["devices"].as_array().unwrap().len(), 1);
    assert_eq!(res.json()["devices"][0]["device_name"], json!("Pixel"));
    let res = env.get(&format!("/admin/users/{}/devices", b.id)).await;
    assert_eq!(res.json()["devices"].as_array().unwrap().len(), 0);

    // Unknown users are 404 on every feed.
    let ghost = Uuid::new_v4();
    for feed in [
        "identities",
        "login-history",
        "memberships",
        "devices",
        "mfa",
        "metadata",
    ] {
        let res = env.get(&format!("/admin/users/{ghost}/{feed}")).await;
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{feed}");
    }
    let _ = sessions.delete_temp("trusted_device:dev-a").await;
    let _ = sessions
        .delete_temp(&format!("user_devices:{}", a.id))
        .await;
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn sign_out_everywhere_ends_every_session_of_that_user_only() {
    // DB-backed.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let a = env.user("so-a", |_| {}).await;
    let b = env.user("so-b", |_| {}).await;
    let mut ids = Vec::new();
    for user in [&a, &a, &b] {
        let s = Session::new(
            user.id,
            format!("hash-{}", Uuid::new_v4()),
            chrono::Utc::now() + chrono::Duration::hours(1),
        );
        env.state.storage.sessions().create(&s).await.unwrap();
        ids.push(s.id);
    }
    let res = env
        .send(
            Method::POST,
            &format!("/admin/users/{}/sessions/revoke", a.id),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let sessions = env.state.storage.sessions();
    assert!(sessions.get(ids[0]).await.unwrap().is_none());
    assert!(sessions.get(ids[1]).await.unwrap().is_none());
    assert!(sessions.get(ids[2]).await.unwrap().is_some());
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_export_streams_csv_without_secrets_and_is_audited() {
    // DB-backed. Fails if the export ever selects a hash or metadata, or skips the audit row.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let hash_marker = format!("$argon2id$HASH-MARKER-{}", env.tag);
    let a = env
        .user("csv-a", |u| {
            u.name = Some("=HYPERLINK(\"http://evil\")".into());
            u.password_hash = hash_marker.clone();
            u.email_verified = true;
            u.phone = Some(format!(
                "+9192{:08}",
                Uuid::new_v4().as_u128() % 100_000_000
            ));
        })
        .await;
    let b = env
        .user("csv-b", |u| {
            u.name = Some("Comma, Person".into());
            u.status = UserStatus::Suspended;
            u.totp_enabled = true;
            u.totp_secret = Some("TOTP-SECRET-MARKER".into());
        })
        .await;
    let _c = env.user("csv-c", |_| {}).await;
    let private = format!("PRIVATE-EXPORT-MARKER-{}", env.tag);
    env.state
        .storage
        .user_admin()
        .set_metadata(
            a.id,
            Some(&json!({"p": "PUBLIC-EXPORT-MARKER"})),
            Some(&json!({"p": private})),
            env.admin.id,
        )
        .await
        .unwrap();

    let res = env.get(&format!("/admin/users/export?q={}", env.tag)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(
        res.content_type().starts_with("text/csv"),
        "{}",
        res.content_type()
    );
    let disposition = res
        .headers
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(
        disposition.starts_with("attachment; filename=\"lullaby-users-"),
        "{disposition}"
    );
    assert!(res
        .headers
        .get("cache-control")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("no-store"));
    let text = res.text();
    let lines: Vec<&str> = text.split("\r\n").filter(|l| !l.is_empty()).collect();
    assert_eq!(
        lines[0],
        "id,email,email_verified,phone,phone_verified,name,status,role,two_factor,created_at,last_sign_in"
    );
    assert_eq!(lines.len(), 4, "{text}");
    // Oldest first; the formula is guarded and the comma quoted.
    assert!(lines[1].starts_with(&a.id.to_string()));
    assert!(
        lines[1].contains("\"'=HYPERLINK(\"\"http://evil\"\")\""),
        "{}",
        lines[1]
    );
    assert!(lines[2].contains("\"Comma, Person\"") && lines[2].contains(",suspended,user,true,"));
    // Nothing secret, nothing from metadata, no password hash.
    for marker in [
        &hash_marker,
        &private,
        &"TOTP-SECRET-MARKER".to_string(),
        &"PUBLIC-EXPORT-MARKER".to_string(),
        &"password".to_string(),
    ] {
        assert!(!text.contains(marker.as_str()), "export leaked {marker}");
    }

    // Filters apply (status), a bad one is a 400 and exports nothing.
    let res = env
        .get(&format!(
            "/admin/users/export?q={}&status=suspended",
            env.tag
        ))
        .await;
    let text = res.text();
    assert_eq!(
        text.split("\r\n").filter(|l| !l.is_empty()).count(),
        2,
        "{text}"
    );
    assert!(text.contains(&b.id.to_string()));
    let res = env.get("/admin/users/export?status=bogus").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    // Not for non-admins.
    let plain = env.user("csv-plain", |_| {}).await;
    let plain_token = env
        .state
        .jwt_service
        .create_access_token(plain.id, &plain.email, None)
        .unwrap();
    let res = authed(
        &env.app,
        Method::GET,
        "/admin/users/export",
        &plain_token,
        None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    // Two audit rows (one per good export), with the acting admin and counts, never the search.
    let res = env
        .get(&format!(
            "/admin/audit/events?actor_id={}&key_prefix=Admin.Users.Exported",
            env.admin.id
        ))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let events = res.json()["events"].as_array().cloned().unwrap_or_default();
    assert_eq!(events.len(), 2, "{events:?}");
    let matched: Vec<i64> = events
        .iter()
        .map(|e| e["metadata"]["matched"].as_i64().unwrap())
        .collect();
    assert!(matched.contains(&3) && matched.contains(&1), "{matched:?}");
    assert!(!res.text().contains(&env.tag));
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_export_pages_through_more_users_than_one_page() {
    // DB-backed: keyset paging has no gaps or repeats across the 500-row page boundary.
    let Some(mut env) = plain_env().await else {
        return;
    };
    let store = env.state.storage.users();
    let mut expected = Vec::new();
    for i in 0..520 {
        let mut user = User::new(
            format!("bulk-{i:04}-{}@example.invalid", env.tag),
            String::new(),
        );
        // Same created_at for a run of rows: the id tiebreak must hold them.
        user.created_at = chrono::DateTime::from_timestamp(1_700_000_000 + (i / 10), 0).unwrap();
        store.create(&user).await.unwrap();
        env.users.push(user.id);
        expected.push(user.id.to_string());
    }
    let res = env.get(&format!("/admin/users/export?q={}", env.tag)).await;
    assert_eq!(res.status, StatusCode::OK);
    let text = res.text();
    let mut seen: Vec<String> = text
        .split("\r\n")
        .skip(1)
        .filter(|l| l.contains("bulk-"))
        .map(|l| l.split(',').next().unwrap().to_string())
        .collect();
    assert_eq!(seen.len(), 520, "no gaps");
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 520, "no repeats");
    expected.sort();
    assert_eq!(seen, expected);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_owner_changes_a_role_and_it_is_stored_without_touching_anything_else() {
    // DB-backed.
    let Some(mut env) = env_with(test_state_with(|_| {}).await, UserRole::SuperAdmin).await else {
        return;
    };
    let user = env
        .user("promote", |u| {
            u.name = Some("Promoted".into());
            u.password_hash = "hash-kept".into();
            // A console role goes only to an account with a verified address.
            u.email_verified = true;
        })
        .await;
    let uri = format!("/admin/users/{}/role", user.id);

    let res = env
        .send(Method::PUT, &uri, Some(&json!({"role": "admin"})))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let stored = env
        .state
        .storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.role, UserRole::Admin);
    assert_eq!(stored.name.as_deref(), Some("Promoted"));
    assert_eq!(stored.password_hash, "hash-kept");
    assert_eq!(stored.status, UserStatus::Active);

    let res = env
        .send(Method::PUT, &uri, Some(&json!({"role": "user"})))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let stored = env
        .state
        .storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.role, UserRole::User);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspension_and_a_reactivation_are_stored_and_keep_the_role_and_password() {
    // DB-backed. An Owner acts, so an Admin target is allowed.
    let Some(mut env) = env_with(test_state_with(|_| {}).await, UserRole::SuperAdmin).await else {
        return;
    };
    let user = env
        .user("cycle", |u| {
            u.role = UserRole::Admin;
            u.password_hash = "hash-kept".into();
            u.failed_login_attempts = 3;
        })
        .await;
    let uri = format!("/admin/users/{}/status", user.id);

    let res = env
        .send(
            Method::PUT,
            &uri,
            Some(&json!({"status": "suspended", "reason": "Under review"})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let stored = env
        .state
        .storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, UserStatus::Suspended);
    assert_eq!(
        stored.failed_login_attempts, 0,
        "a suspension clears the lock counters"
    );
    assert_eq!(stored.role, UserRole::Admin);
    assert_eq!(stored.password_hash, "hash-kept");

    let res = env
        .send(Method::PUT, &uri, Some(&json!({"status": "active"})))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let stored = env
        .state
        .storage
        .users()
        .get(user.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, UserStatus::Active);
    assert_eq!(stored.role, UserRole::Admin);
    assert_eq!(stored.password_hash, "hash-kept");
    env.cleanup().await;
}
