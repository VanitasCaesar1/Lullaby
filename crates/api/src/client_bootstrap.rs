//! Boot: register the OAuth clients declared in configuration (`[[clients]]`,
//! `lullaby_common::bootstrap_client`) and build the JWT audience allow-list from every stored
//! client.
//!
//! No client is built in. With no `[[clients]]` the database is left as it is and the hosted
//! sign-in and console pages still work: they sign in with no client at all
//! (`lullaby_common::session::is_hosted_sign_in_client`).

use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::bootstrap_client::{resolve_all, BootstrapClient};
use lullaby_core::JwtService;
use lullaby_storage::{DeclaredOutcome, Storage};

/// Validate every entry (secrets read from `env`; `development` as in
/// [`lullaby_common::redirect_uri::validate`]), then create or update each client. Nothing is
/// written when any entry is invalid. Returns what happened to each client, in order.
pub(crate) async fn bootstrap_clients(
    storage: &Storage,
    entries: &[BootstrapClient],
    env: &dyn Fn(&str) -> Option<String>,
    development: bool,
) -> anyhow::Result<Vec<(String, DeclaredOutcome)>> {
    let clients = resolve_all(entries, env, &JwtService::hash_refresh_token, development)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut outcomes = Vec::with_capacity(clients.len());
    for client in &clients {
        let outcome = storage.clients().apply_declared(client).await?;
        tracing::info!(
            client_id = %client.id,
            ?outcome,
            confidential = client.secret_hash.is_some(),
            "Configured OAuth client"
        );
        let audit_key = match outcome {
            DeclaredOutcome::Inserted => Some(key::APPLICATION_CREATED),
            DeclaredOutcome::Updated => Some(key::APPLICATION_UPDATED),
            DeclaredOutcome::Unchanged => None,
        };
        if let Some(audit_key) = audit_key {
            let event = AuditEvent::new(audit_key)
                .actor(AuditActor::system("config"))
                .target(AuditTarget::new("application", &client.id))
                .metadata(serde_json::json!({ "source": "config" }));
            // The client is already stored; a failed audit write is logged, never fatal.
            if let Err(e) = storage.audit().record_event(&event).await {
                tracing::error!(error = %e, client_id = %client.id, "Failed to audit a configured client");
            }
        }
        outcomes.push((client.id.clone(), outcome));
    }
    Ok(outcomes)
}

/// Accept, as an access-token audience, every client stored now (the configured ones and those
/// created through the console or dynamic registration), on top of the baseline audiences. A
/// client created later is added by the route that creates it.
pub(crate) async fn load_audiences(storage: &Storage, jwt: &JwtService) -> anyhow::Result<usize> {
    let ids: Vec<String> = storage
        .clients()
        .list()
        .await?
        .into_iter()
        .map(|c| c.id)
        .collect();
    let count = ids.len();
    jwt.set_expected_audiences(ids);
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{test_database_url, test_state};
    use lullaby_common::ClientType;
    use uuid::Uuid;

    const SECRET: &str = "0123456789abcdef0123456789abcdef-test";

    /// The entries as `[[clients]]` in `config.toml` declares them (the same field names).
    fn entries(tag: &str, secret_env: &str) -> Vec<BootstrapClient> {
        serde_json::from_value(serde_json::json!([
            {
                "id": format!("boot-web-{tag}"),
                "name": "Boot web",
                "type": "confidential",
                "secret_env": secret_env,
                "redirect_uris": ["https://web.example.invalid/api/auth/callback"],
                "allowed_origins": ["https://web.example.invalid"],
                "scopes": ["openid", "profile", "offline_access"],
                "first_party": true,
                "rotate_refresh_tokens": false
            },
            {
                "id": format!("boot-native-{tag}"),
                "name": "Boot native",
                "type": "public",
                "native": true,
                "redirect_uris": ["com.example.boot://oauth2redirect"],
                "scopes": ["openid", "offline_access"]
            }
        ]))
        .unwrap()
    }

    fn env(var: &'static str) -> impl Fn(&str) -> Option<String> {
        move |k| (k == var).then(|| SECRET.to_string())
    }

    /// Boot with the same configuration twice: the first creates both clients (the secret from
    /// its env var, hashed), the second changes nothing. Their ids become accepted audiences.
    #[tokio::test(flavor = "multi_thread")]
    async fn configured_clients_are_created_once_and_become_audiences() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let tag = Uuid::new_v4().simple().to_string();
        let declared = entries(&tag, "BOOT_WEB_SECRET");
        let web_id = format!("boot-web-{tag}");
        let native_id = format!("boot-native-{tag}");

        let first = bootstrap_clients(&state.storage, &declared, &env("BOOT_WEB_SECRET"), true)
            .await
            .unwrap();
        assert_eq!(
            first,
            vec![
                (web_id.clone(), DeclaredOutcome::Inserted),
                (native_id.clone(), DeclaredOutcome::Inserted)
            ]
        );
        let second = bootstrap_clients(&state.storage, &declared, &env("BOOT_WEB_SECRET"), true)
            .await
            .unwrap();
        assert!(second
            .iter()
            .all(|(_, outcome)| *outcome == DeclaredOutcome::Unchanged));

        let web = state.storage.clients().get(&web_id).await.unwrap().unwrap();
        assert_eq!(web.client_type, ClientType::Confidential);
        assert_eq!(
            web.secret_hash.as_deref(),
            Some(JwtService::hash_refresh_token(SECRET).as_str())
        );
        assert!(web.first_party && !web.rotate_refresh_tokens && web.require_pkce);
        let native = state
            .storage
            .clients()
            .get(&native_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(native.client_type, ClientType::Public);
        assert!(native.native && native.secret_hash.is_none());

        // A token for the configured client verifies once the audiences are loaded.
        let mint = |aud: &str| {
            state
                .jwt_service
                .create_access_token_with_rbac(
                    Uuid::new_v4(),
                    "boot@example.invalid",
                    None,
                    None,
                    None,
                    None,
                    Some(aud),
                )
                .unwrap()
        };
        assert!(state
            .jwt_service
            .verify_access_token(&mint(&web_id))
            .is_err());
        assert!(
            load_audiences(&state.storage, &state.jwt_service)
                .await
                .unwrap()
                >= 2
        );
        assert!(state
            .jwt_service
            .verify_access_token(&mint(&web_id))
            .is_ok());
        assert!(state
            .jwt_service
            .verify_access_token(&mint(&native_id))
            .is_ok());
        assert!(state
            .jwt_service
            .verify_access_token(&mint("never-registered"))
            .is_err());

        // A rotated secret is the one change the next boot makes.
        let rotated = |k: &str| (k == "BOOT_WEB_SECRET").then(|| format!("{SECRET}-rotated"));
        let third = bootstrap_clients(&state.storage, &declared, &rotated, true)
            .await
            .unwrap();
        assert_eq!(third[0], (web_id.clone(), DeclaredOutcome::Updated));
        assert_eq!(third[1], (native_id.clone(), DeclaredOutcome::Unchanged));

        for id in [&web_id, &native_id] {
            state.storage.clients().delete(id).await.unwrap();
        }
    }

    /// One invalid entry (here: its secret's env var is unset) refuses the whole boot before
    /// anything is written, the valid entries included.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_invalid_entry_refuses_boot_and_writes_nothing() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let tag = Uuid::new_v4().simple().to_string();
        let mut declared = entries(&tag, "BOOT_WEB_SECRET_UNSET");
        declared.swap(0, 1);

        let err = bootstrap_clients(&state.storage, &declared, &|_| None, true)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("BOOT_WEB_SECRET_UNSET is not set"), "{err}");
        assert!(!err.contains(SECRET));
        for id in [format!("boot-web-{tag}"), format!("boot-native-{tag}")] {
            assert!(state.storage.clients().get(&id).await.unwrap().is_none());
        }
    }

    /// No configured clients: boot writes nothing and the audiences are the stored clients'.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_configured_clients_is_a_valid_boot() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        assert!(bootstrap_clients(&state.storage, &[], &|_| None, true)
            .await
            .unwrap()
            .is_empty());
        load_audiences(&state.storage, &state.jwt_service)
            .await
            .unwrap();
        // Issuer-audience tokens (the hosted pages' own sessions) still verify.
        let token = state
            .jwt_service
            .create_access_token(Uuid::new_v4(), "boot@example.invalid", None)
            .unwrap();
        assert!(state.jwt_service.verify_access_token(&token).is_ok());
    }
}
