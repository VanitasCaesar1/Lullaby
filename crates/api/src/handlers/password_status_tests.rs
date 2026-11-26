//! A correct password never gives tokens to an account that is not active, on either password
//! route (`POST /login` by e-mail, `POST /login/phone`). Found 6 Nov 2026: `login_phone_password`
//! had no status check at all, and `/login` refused only erased and merged accounts, so a
//! suspended account (or, by phone, an erased or merged one) still got a fresh access token,
//! which a service that checks tokens against the JWKS alone accepts until it expires.

use axum::http::{Method, StatusCode};
use serde_json::json;
use treato_auth_core::PasswordService;
use treato_common::{User, UserStatus};
use uuid::Uuid;

use crate::test_support::{app_for, request_json, test_database_url, test_state_with};
use crate::AppState;

const PASSWORD: &str = "Correct-Horse-Battery-4711!";

async fn make_user(state: &AppState, status: UserStatus) -> User {
    let hash = PasswordService::hash_async(PASSWORD.to_string())
        .await
        .unwrap();
    let mut user = User::new(format!("status-{}@example.invalid", Uuid::new_v4()), hash);
    user.email_verified = true;
    user.phone = Some(format!(
        "+9197{:08}",
        Uuid::new_v4().as_u128() % 100_000_000
    ));
    user.phone_verified = true;
    state.storage.users().create(&user).await.unwrap();
    if status != UserStatus::Active {
        state
            .storage
            .users()
            .set_status(user.id, status)
            .await
            .unwrap();
    }
    user
}

/// Both routes, one account per status: no access token unless the account is active.
#[tokio::test(flavor = "multi_thread")]
async fn a_correct_password_gives_no_tokens_to_an_account_that_is_not_active() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|c| c.security.progressive_lockout = true).await;
    let app = app_for(state.clone()).await;

    for status in [
        UserStatus::Suspended,
        UserStatus::Deleted,
        UserStatus::Merged,
    ] {
        for route in ["/login", "/login/phone"] {
            let user = make_user(&state, status).await;
            let body = if route == "/login" {
                json!({ "email": user.email, "password": PASSWORD })
            } else {
                json!({ "phone": user.phone, "password": PASSWORD })
            };
            let res = request_json(&app, Method::POST, route, &body).await;
            let json = res.json();
            assert!(
                json.get("access_token").is_none() && json.get("mfa_token").is_none(),
                "{status:?} on {route} got tokens or a second-factor step: {}",
                res.text()
            );
            let expected = if status == UserStatus::Suspended {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::UNAUTHORIZED
            };
            assert_eq!(
                res.status,
                expected,
                "{status:?} on {route}: {}",
                res.text()
            );
            if status == UserStatus::Suspended {
                assert_eq!(
                    json["error"],
                    "account_suspended",
                    "{route}: {}",
                    res.text()
                );
            }
            state.storage.users().delete(user.id).await.unwrap();
        }
    }

    // Control: the same setup, active, signs in on both routes.
    for route in ["/login", "/login/phone"] {
        let user = make_user(&state, UserStatus::Active).await;
        let body = if route == "/login" {
            json!({ "email": user.email, "password": PASSWORD })
        } else {
            json!({ "phone": user.phone, "password": PASSWORD })
        };
        let res = request_json(&app, Method::POST, route, &body).await;
        assert_eq!(
            res.status,
            StatusCode::OK,
            "active on {route}: {}",
            res.text()
        );
        assert!(
            res.json().get("access_token").is_some(),
            "{route}: {}",
            res.text()
        );
        state.storage.users().delete(user.id).await.unwrap();
    }
}
