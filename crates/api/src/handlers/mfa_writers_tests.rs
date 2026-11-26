//! DB-backed: the second-factor columns have their own writers. Each test returns at once
//! without `TREATO_TEST_DATABASE_URL`.

use axum::http::{Method, StatusCode};
use serde_json::json;
use treato_auth_core::hash_backup_code;
use treato_common::{UserRole, UserStatus};

use crate::middleware::suspension_tests::{call, make_user, session_token};
use crate::test_support::{app_for, test_database_url, test_state};

/// Eight requests present the same backup code at once: exactly one is accepted and the code is
/// gone afterwards, for each code in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_concurrent_uses_of_one_backup_code_succeed_once() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let codes: [&'static str; 3] = ["AAAA-1111", "BBBB-2222", "CCCC-3333"];
    state
        .storage
        .users()
        .set_mfa(
            user.id,
            Some("JBSWY3DPEHPK3PXP"),
            true,
            &codes.map(hash_backup_code),
        )
        .await
        .unwrap();
    let (token, _) = session_token(&state, &user).await;

    // Each code is presented by eight requests at once, one code after the other.
    for (round, &code) in codes.iter().enumerate() {
        let mut attempts = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let (app, token) = (app.clone(), token.clone());
            attempts.spawn(async move {
                call(
                    &app,
                    Method::POST,
                    "/2fa/backup/verify",
                    &token,
                    Some(json!({ "code": code })),
                )
                .await
            });
        }
        let mut statuses = Vec::new();
        while let Some(done) = attempts.join_next().await {
            statuses.push(done.unwrap().status);
        }
        let accepted = statuses.iter().filter(|s| **s == StatusCode::OK).count();
        assert_eq!(accepted, 1, "round {round}: {statuses:?}");
        // A loser that reads the account after the last code is spent finds none left and gets
        // 400 "No backup codes available"; that can only happen in the last round.
        let last = round == codes.len() - 1;
        assert!(
            statuses.iter().all(|s| *s == StatusCode::OK
                || *s == StatusCode::UNAUTHORIZED
                || (last && *s == StatusCode::BAD_REQUEST)),
            "round {round}: {statuses:?}"
        );
        let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
        assert_eq!(stored.backup_codes.len(), codes.len() - round - 1);
        assert!(
            !stored.backup_codes.contains(&hash_backup_code(code)),
            "round {round}: the code is still stored"
        );
    }
    state.storage.users().delete(user.id).await.unwrap();
}

/// Regenerating backup codes stores the new set and drops the old one; an account with no second
/// factor cannot get codes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regenerated_backup_codes_replace_the_old_ones_and_need_a_factor() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let user = make_user(&state, UserStatus::Active, UserRole::User).await;
    let (token, _) = session_token(&state, &user).await;

    let refused = call(&app, Method::POST, "/2fa/backup/regenerate", &token, None).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{}",
        refused.text()
    );
    let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
    assert!(stored.backup_codes.is_empty());

    let old = hash_backup_code("OLD0-0000");
    state
        .storage
        .users()
        .set_mfa(
            user.id,
            Some(
                treato_auth_core::TotpService::generate_secret()
                    .unwrap()
                    .as_str(),
            ),
            true,
            std::slice::from_ref(&old),
        )
        .await
        .unwrap();
    // A bearer alone is not enough (`factor_change_tests`); an unused backup code is.
    let res = call(&app, Method::POST, "/2fa/backup/regenerate", &token, None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.text());
    let res = call(
        &app,
        Method::POST,
        "/2fa/backup/regenerate",
        &token,
        Some(json!({ "code": "OLD0-0000" })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let issued: Vec<String> = res.json()["codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    assert_eq!(issued.len(), 10);
    let stored = state.storage.users().get(user.id).await.unwrap().unwrap();
    assert_eq!(
        stored.backup_codes,
        issued
            .iter()
            .map(|c| hash_backup_code(c))
            .collect::<Vec<_>>()
    );
    assert!(!stored.backup_codes.contains(&old));
    state.storage.users().delete(user.id).await.unwrap();
}
