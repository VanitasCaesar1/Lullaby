//! A person's profile for a machine client (`docs/src/advanced/machine-clients.md`).
//!
//! `GET /internal/users/:user_id` (scope `users:read`): `{id, status, email, email_verified,
//! phone, phone_verified, name, avatar_url, created_at, updated_at, global_roles}`. `email` is
//! null when the account has none. `404 user_not_found` for an unknown id, `400 invalid_request`
//! for one that is not a UUID. Never a credential, a factor or a session. A read: not audited.
//! Logs carry the client id and the user id only. Behind `service_middleware` and the strict
//! rate limit.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::error::ApiError;
use crate::middleware::ServiceClient;
use crate::AppState;

/// GET /internal/users/:user_id
pub async fn get_user(
    State(state): State<AppState>,
    Extension(client): Extension<ServiceClient>,
    Path(user_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let user_id = match Uuid::parse_str(&user_id) {
        Ok(id) if !id.is_nil() => id,
        _ => {
            return Err(ApiError::coded(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "user_id must be a UUID",
            ))
        }
    };
    let user =
        state.storage.users().get(user_id).await?.ok_or_else(|| {
            ApiError::coded(StatusCode::NOT_FOUND, "user_not_found", "No such user")
        })?;
    let global_roles = state
        .storage
        .authz_outbox()
        .global_role_names(user.id)
        .await?;
    tracing::info!(client_id = %client.0, user_id = %user.id, "Profile read by a machine client");
    Ok(Json(json!({
        "id": user.id,
        "status": user.status,
        "email": (!user.email.is_empty()).then_some(&user.email),
        "email_verified": user.email_verified,
        "phone": user.phone,
        "phone_verified": user.phone_verified,
        "name": user.name,
        "avatar_url": user.avatar_url,
        "created_at": user.created_at,
        "updated_at": user.updated_at,
        "global_roles": global_roles,
    })))
}

#[cfg(test)]
mod tests {
    //! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`.

    use axum::http::StatusCode;
    use lullaby_common::UserRole;
    use serde_json::json;
    use uuid::Uuid;

    use crate::handlers::sign_in_experience::tests::user_with_token;
    use crate::middleware::{SCOPE_DIRECTORY_READ, SCOPE_USERS_READ};
    use crate::test_http::{get_auth, machine_client_with, post_form, TEST_MACHINE_SECRET};
    use crate::test_support::{app_for, test_database_url, test_state};

    #[tokio::test(flavor = "multi_thread")]
    async fn a_machine_client_with_the_read_scope_reads_a_profile_and_no_other_bearer_does() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let reader_id = format!("test-machine-{}", Uuid::new_v4().simple());
        let other_id = format!("test-machine-{}", Uuid::new_v4().simple());
        for (id, scope) in [
            (&reader_id, SCOPE_USERS_READ),
            (&other_id, SCOPE_DIRECTORY_READ),
        ] {
            let client = machine_client_with(id, &[scope]);
            state.storage.clients().upsert(&client).await.unwrap();
            state.jwt_service.add_expected_audience(id);
        }
        let token = |id: String| {
            let app = app.clone();
            async move {
                let res = post_form(
                    &app,
                    "/token",
                    &format!(
                        "grant_type=client_credentials&client_id={id}&client_secret={TEST_MACHINE_SECRET}"
                    ),
                )
                .await;
                assert_eq!(res.status, StatusCode::OK, "{}", res.text());
                res.json()["access_token"].as_str().unwrap().to_string()
            }
        };
        let reader = token(reader_id.clone()).await;
        let other = token(other_id.clone()).await;
        let (user, user_token) = user_with_token(&state, UserRole::User).await;
        let uri = format!("/internal/users/{}", user.id);

        let res = get_auth(&app, &uri, &reader).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert_eq!(body["id"], json!(user.id));
        assert_eq!(body["status"], "active");
        assert_eq!(body["email"], json!(user.email));
        assert_eq!(body["global_roles"], json!([]));
        for secret in [
            "password_hash",
            "totp_secret",
            "backup_codes",
            "webauthn_credentials",
        ] {
            assert!(body.get(secret).is_none(), "{secret} must not be read");
        }

        let res = get_auth(
            &app,
            &format!("/internal/users/{}", Uuid::new_v4()),
            &reader,
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
        let res = get_auth(&app, "/internal/users/not-a-uuid", &reader).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);

        // Another scope, a person's token and no token are all refused.
        for bearer in [other.as_str(), user_token.as_str(), "garbage"] {
            let res = get_auth(&app, &uri, bearer).await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.text());
        }

        for id in [&reader_id, &other_id] {
            let _ = state.storage.clients().delete(id).await;
        }
        let _ = state.storage.users().delete(user.id).await;
    }
}
