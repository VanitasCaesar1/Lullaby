//! Upgrade path from the deployed schema.
//!
//! Dev and prod already applied migrations up to `022_*` (the last version on
//! `origin/main` when the platform work was still local). sqlx refuses to boot
//! when an applied version's checksum differs, so every migration number that
//! the deployed databases have seen must keep its file byte for byte, and the
//! new work must only ever add higher versions.
//!
//! This test builds an empty `lullaby_test_*` database, applies exactly the
//! deployed set (versions `<= DEPLOYED_MAX_VERSION`), then runs the full
//! migrator twice: once to upgrade, once to prove it is a no-op afterwards.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a `lullaby_test_*`
//! database; it creates and drops a sibling database on the same server.

mod support;

use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, Executor, PgConnection, PgPool};
use std::borrow::Cow;

/// Highest migration version applied by the deployed builds (dev and prod).
/// It was 22 until 5 Nov 2026; the 5 Nov deploy (`b65a698`) applied
/// 107 on DEV and production, so every later migration is now tested as an
/// upgrade from that schema. Bump this only after a deploy has applied a higher
/// version in both environments.
const DEPLOYED_MAX_VERSION: i64 = 107;

/// Versions at or below `DEPLOYED_MAX_VERSION` that were never on `main`: they were taken by
/// branches that did not merge, and `main` skipped them. Every other version through the
/// maximum has exactly one migration.
const NEVER_ON_MAIN: &[i64] = &[52, 54, 55, 56, 90, 91];

fn deployed_count() -> i64 {
    DEPLOYED_MAX_VERSION - NEVER_ON_MAIN.len() as i64
}

static FULL: Migrator = sqlx::migrate!("../../migrations");

fn with_database(url: &str, name: &str) -> String {
    let (base, query) = match url.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (url, None),
    };
    let prefix = base.rsplit_once('/').map(|(p, _)| p).unwrap_or(base);
    match query {
        Some(q) => format!("{prefix}/{name}?{q}"),
        None => format!("{prefix}/{name}"),
    }
}

async fn fresh_database(url: &str, name: &str) -> PgPool {
    let mut admin = PgConnection::connect(url).await.unwrap();
    admin
        .execute(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)").as_str())
        .await
        .unwrap();
    admin
        .execute(format!("CREATE DATABASE {name}").as_str())
        .await
        .unwrap();
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&with_database(url, name))
        .await
        .unwrap()
}

async fn drop_database(url: &str, name: &str) {
    let mut admin = PgConnection::connect(url).await.unwrap();
    let _ = admin
        .execute(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)").as_str())
        .await;
}

#[tokio::test]
async fn deployed_schema_upgrades_cleanly_to_head() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_path";
    let pool = fresh_database(&url, name).await;

    // The deployed set is a prefix of the full list; its files must be untouched.
    let deployed: Vec<_> = FULL
        .iter()
        .filter(|m| m.version <= DEPLOYED_MAX_VERSION)
        .cloned()
        .collect();
    assert_eq!(
        deployed.len() as i64,
        deployed_count(),
        "expected one migration per version through {DEPLOYED_MAX_VERSION}, except {NEVER_ON_MAIN:?}"
    );
    let deployed_migrator = Migrator {
        migrations: Cow::Owned(deployed),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    };
    deployed_migrator
        .run(&pool)
        .await
        .expect("deployed set applies");

    // Upgrade: the local tree must only add versions above the deployed ones.
    FULL.run(&pool)
        .await
        .expect("upgrade from the deployed schema must not hit a checksum or ordering error");

    let applied: Vec<(i64,)> =
        sqlx::query_as("SELECT version FROM _sqlx_migrations ORDER BY version")
            .fetch_all(&pool)
            .await
            .unwrap();
    let expected: Vec<i64> = FULL.iter().map(|m| m.version).collect();
    assert_eq!(
        applied.into_iter().map(|(v,)| v).collect::<Vec<_>>(),
        expected
    );

    // Running again is a no-op.
    FULL.run(&pool).await.expect("second run is idempotent");

    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 044 (session lifetimes, D5) gives each session that exists when it runs its
/// current expiry as its absolute deadline, so the change signs nobody out.
#[tokio::test]
async fn a_session_from_before_044_keeps_its_expiry() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_sessions";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 44).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 044 apply");

    let user_id = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,email,status) VALUES($1,$2,'active')")
        .bind(user_id)
        .bind(format!("upgrade-{user_id}@example.invalid"))
        .execute(&pool)
        .await
        .unwrap();
    let session_id = uuid::Uuid::new_v4();
    let expires_at: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "INSERT INTO sessions (id, user_id, refresh_token_hash, created_at, last_used, expires_at) \
         VALUES ($1, $2, 'upgrade-hash', NOW() - INTERVAL '7 days', NOW() - INTERVAL '3 hours', \
                 NOW() + INTERVAL '83 days') RETURNING expires_at",
    )
    .bind(session_id)
    .bind(user_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    FULL.run(&pool).await.expect("044 applies");

    let absolute: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT absolute_expires_at FROM sessions WHERE id = $1")
            .bind(session_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(absolute, Some(expires_at));

    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 045 hashes stored password-reset tokens in place, so a link emailed before the
/// deploy still finds its row.
#[tokio::test]
async fn a_reset_link_from_before_045_still_works() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_resets";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 45).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 045 apply");

    let user_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO password_resets (token, user_id, email, expires_at) \
         VALUES ('emailed-token', $1, 'reset@example.invalid', NOW() + INTERVAL '1 hour')",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();

    FULL.run(&pool).await.expect("045 applies");

    let found: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM password_resets \
         WHERE token_hash = encode(sha256(convert_to($1, 'UTF8')), 'hex')",
    )
    .bind("emailed-token")
    .fetch_optional(&pool)
    .await
    .unwrap();
    assert_eq!(found, Some(user_id));

    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 065 copies the SSO identity of each membership into `sso_links` through the
/// organization's connection as it is now (design §A.4), except for privileged accounts, rows
/// of an issuer the connection no longer trusts, and connections whose key parts hold `|`.
#[tokio::test]
async fn sso_identities_become_links_except_privileged_and_old_issuer_ones() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_sso_links";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 65).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 065 apply");

    let new_user = |role: &'static str| {
        let pool = pool.clone();
        async move {
            let id = uuid::Uuid::new_v4();
            sqlx::query("INSERT INTO users(id,email,status,role) VALUES($1,$2,'active',$3)")
                .bind(id)
                .bind(format!("link-{id}@example.invalid"))
                .bind(role)
                .execute(&pool)
                .await
                .unwrap();
            id
        }
    };
    let new_org = |owner: uuid::Uuid, config: serde_json::Value| {
        let pool = pool.clone();
        async move {
            let id = uuid::Uuid::new_v4();
            sqlx::query(
                "INSERT INTO organizations(id,name,slug,sso_config,owner_id) VALUES($1,$2,$3,$4,$5)",
            )
            .bind(id)
            .bind(format!("Org {id}"))
            .bind(format!("org-{id}"))
            .bind((!config.is_null()).then_some(config))
            .bind(owner)
            .execute(&pool)
            .await
            .unwrap();
            id
        }
    };
    let seat =
        |org: uuid::Uuid, user: uuid::Uuid, role: &'static str, identity: Option<(&str, &str)>| {
            let pool = pool.clone();
            let identity = identity.map(|(provider, external)| {
            serde_json::json!({
                "provider_type": provider, "external_id": external, "email": "x@example.invalid",
                "name": null, "groups": [], "raw_attributes": {}
            })
        });
            async move {
                sqlx::query(
                    "INSERT INTO organization_members(organization_id,user_id,role,sso_identity) \
                 VALUES($1,$2,$3,$4)",
                )
                .bind(org)
                .bind(user)
                .bind(role)
                .bind(identity)
                .execute(&pool)
                .await
                .unwrap();
            }
        };

    // Nobody here owns an organization: the owner of each is a stranger with no seat.
    let stranger = uuid::Uuid::new_v4();
    let saml_attr = new_org(
        stranger,
        serde_json::json!({
            "type": "saml", "idp_entity_id": "https://idp-a.example.test",
            "name_id_format": "persistent", "attribute_mapping": {"email": "email", "id": "employeeId"}
        }),
    )
    .await;
    let saml_nameid = new_org(
        stranger,
        serde_json::json!({
            "type": "saml", "idp_entity_id": "https://idp-b.example.test",
            "name_id_format": "email_address", "attribute_mapping": {"email": "email"}
        }),
    )
    .await;
    let oidc = new_org(
        stranger,
        serde_json::json!({
            "type": "oidc", "issuer": "https://issuer-new.example.test", "client_id": "client-1"
        }),
    )
    .await;
    let piped = new_org(
        stranger,
        serde_json::json!({
            "type": "saml", "idp_entity_id": "https://idp|odd.example.test", "name_id_format": "persistent",
            "attribute_mapping": {"email": "email"}
        }),
    )
    .await;

    // Plain accounts: each is copied.
    let (saml_user, nameid_user, oidc_user, spaced_user) = (
        new_user("user").await,
        new_user("user").await,
        new_user("user").await,
        new_user("user").await,
    );
    seat(saml_attr, saml_user, "member", Some(("saml", " emp-1 "))).await;
    seat(
        saml_nameid,
        nameid_user,
        "member",
        Some(("saml", "nameid-3")),
    )
    .await;
    seat(
        oidc,
        oidc_user,
        "member",
        Some(("oidc", "https://issuer-new.example.test sub-4")),
    )
    .await;
    seat(
        oidc,
        spaced_user,
        "member",
        Some(("oidc", "https://issuer-new.example.test sub 9 ")),
    )
    .await;
    // An identity of the issuer the connection used to trust, one made through the other
    // protocol, a connection whose key would be ambiguous, and a member with no identity.
    let (old_issuer, other_protocol, piped_user, no_identity) = (
        new_user("user").await,
        new_user("user").await,
        new_user("user").await,
        new_user("user").await,
    );
    seat(
        oidc,
        old_issuer,
        "member",
        Some(("oidc", "https://issuer-old.example.test sub-5")),
    )
    .await;
    seat(oidc, other_protocol, "member", Some(("saml", "emp-9"))).await;
    seat(piped, piped_user, "member", Some(("saml", "emp-10"))).await;
    seat(oidc, no_identity, "member", None).await;

    // Privileged accounts: each proves itself at its next sign-in instead.
    let admin_seat = new_user("user").await;
    let console_admin = new_user("admin").await;
    let global_role = new_user("user").await;
    let org_owner = new_user("user").await;
    let admin_elsewhere = new_user("user").await;
    seat(
        oidc,
        admin_seat,
        "admin",
        Some(("oidc", "https://issuer-new.example.test sub-6")),
    )
    .await;
    seat(
        oidc,
        console_admin,
        "member",
        Some(("oidc", "https://issuer-new.example.test sub-7")),
    )
    .await;
    seat(
        oidc,
        global_role,
        "member",
        Some(("oidc", "https://issuer-new.example.test sub-8")),
    )
    .await;
    seat(
        oidc,
        org_owner,
        "member",
        Some(("oidc", "https://issuer-new.example.test sub-11")),
    )
    .await;
    seat(
        oidc,
        admin_elsewhere,
        "member",
        Some(("oidc", "https://issuer-new.example.test sub-12")),
    )
    .await;
    let role_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO roles(id,name,display_name,org_type) VALUES($1,$2,'Upgrade test','organization')",
    )
    .bind(role_id)
    .bind(format!("upgrade-{role_id}"))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO user_global_roles(user_id,role_id) VALUES($1,$2)")
        .bind(global_role)
        .bind(role_id)
        .execute(&pool)
        .await
        .unwrap();
    new_org(org_owner, serde_json::Value::Null).await;
    let other_org = new_org(stranger, serde_json::Value::Null).await;
    seat(other_org, admin_elsewhere, "owner", None).await;

    FULL.run(&pool).await.expect("065 applies");

    let mut rows: Vec<(
        uuid::Uuid,
        uuid::Uuid,
        String,
        String,
        Option<String>,
        String,
    )> = sqlx::query_as(
        "SELECT organization_id, user_id, idp_key, subject, name_id_format, linked_via \
               FROM sso_links",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    rows.sort_by(|a, b| (&a.2, &a.3).cmp(&(&b.2, &b.3)));
    let expected: Vec<(uuid::Uuid, uuid::Uuid, &str, &str, Option<&str>)> = vec![
        (
            saml_attr,
            saml_user,
            "saml|https://idp-a.example.test|attr:employeeId",
            "emp-1",
            None,
        ),
        (
            saml_nameid,
            nameid_user,
            "saml|https://idp-b.example.test|nameid",
            "nameid-3",
            Some("emailAddress"),
        ),
        (
            oidc,
            oidc_user,
            "oidc|https://issuer-new.example.test|client-1",
            "sub-4",
            None,
        ),
        (
            oidc,
            spaced_user,
            "oidc|https://issuer-new.example.test|client-1",
            "sub 9 ",
            None,
        ),
    ];
    let mut expected: Vec<_> = expected
        .into_iter()
        .map(|(o, u, k, s, f)| {
            (
                o,
                u,
                k.to_string(),
                s.to_string(),
                f.map(str::to_string),
                "migrated".to_string(),
            )
        })
        .collect();
    expected.sort_by(|a, b| (&a.2, &a.3).cmp(&(&b.2, &b.3)));
    assert_eq!(
        rows, expected,
        "copied: the plain accounts of the live connections, and none of the privileged, old-issuer, other-protocol or ambiguous-key rows"
    );

    // The columns exist and nobody is managed yet.
    let managed: i64 =
        sqlx::query_scalar("SELECT count(*) FROM users WHERE managed_by_org_id IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(managed, 0);

    // The copy runs once: a second pass of the migrator changes nothing.
    FULL.run(&pool).await.expect("second run is idempotent");
    let again: i64 = sqlx::query_scalar("SELECT count(*) FROM sso_links")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(again as usize, expected.len());

    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 066 revokes the sessions the old SSO path made (design §A.1): every live session
/// with `client_id = 'treato-sso'`, and every live session of a user with a membership whose
/// `last_sso_login` is set. Another user's session is left alone, and it runs once.
#[tokio::test]
async fn the_old_sso_sessions_are_revoked_and_nobody_elses() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_sso_handoffs";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 66).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 066 apply");

    let new_user = || {
        let pool = pool.clone();
        async move {
            let id = uuid::Uuid::new_v4();
            sqlx::query("INSERT INTO users(id,email,status) VALUES($1,$2,'active')")
                .bind(id)
                .bind(format!("handoff-{id}@example.invalid"))
                .execute(&pool)
                .await
                .unwrap();
            id
        }
    };
    let new_session = |user: uuid::Uuid, client: Option<&'static str>| {
        let pool = pool.clone();
        async move {
            let id = uuid::Uuid::new_v4();
            sqlx::query(
                "INSERT INTO sessions (id, user_id, refresh_token_hash, expires_at, client_id) \
                 VALUES ($1, $2, $3, NOW() + INTERVAL '1 hour', $4)",
            )
            .bind(id)
            .bind(user)
            .bind(format!("hash-{id}"))
            .bind(client)
            .execute(&pool)
            .await
            .unwrap();
            id
        }
    };
    let revoked = |session: uuid::Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>("SELECT is_revoked FROM sessions WHERE id = $1")
                .bind(session)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };

    let org = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO organizations(id,name,slug,owner_id) VALUES($1,'Org 066',$2,$3)")
        .bind(org)
        .bind(format!("org-{org}"))
        .bind(uuid::Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();

    // The hosted SSO session of a person with no seat on record, and an app session of a
    // person who has signed in through an IdP.
    let (sso_client, sso_member, other) = (new_user().await, new_user().await, new_user().await);
    let hosted = new_session(sso_client, Some("treato-sso")).await;
    let app_of_sso_member = new_session(sso_member, Some("example-website")).await;
    let hosted_of_sso_member = new_session(sso_member, None).await;
    sqlx::query(
        "INSERT INTO organization_members(organization_id,user_id,role,last_sso_login) \
         VALUES($1,$2,'member',NOW())",
    )
    .bind(org)
    .bind(sso_member)
    .execute(&pool)
    .await
    .unwrap();
    // Another user: one with a seat that never signed in through an IdP, and one with none.
    let seat_only = new_user().await;
    sqlx::query(
        "INSERT INTO organization_members(organization_id,user_id,role) VALUES($1,$2,'member')",
    )
    .bind(org)
    .bind(seat_only)
    .execute(&pool)
    .await
    .unwrap();
    let (of_seat_only, of_other, other_app) = (
        new_session(seat_only, Some("example-website")).await,
        new_session(other, None).await,
        new_session(other, Some("example-mobile")).await,
    );

    FULL.run(&pool).await.expect("066 applies");

    for (session, what) in [
        (
            hosted,
            "a `treato-sso` session (the client id migration 066 matches)",
        ),
        (
            app_of_sso_member,
            "an app session of a user with last_sso_login",
        ),
        (
            hosted_of_sso_member,
            "a hosted session of a user with last_sso_login",
        ),
    ] {
        assert!(revoked(session).await, "{what} is revoked");
    }
    for (session, what) in [
        (of_seat_only, "a seat with no SSO sign-in"),
        (of_other, "another user's hosted session"),
        (other_app, "another user's app session"),
    ] {
        assert!(!revoked(session).await, "{what} is untouched");
    }

    // The revocation is a deploy step: it runs once. A session made after it stays live.
    let after = new_session(sso_member, None).await;
    FULL.run(&pool).await.expect("second run is idempotent");
    assert!(!revoked(after).await, "a later session is not revoked");

    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 067 (factor provenance, design §A.9): every phone credential that exists when it
/// runs is `legacy` and later ones default to NULL, an organization that already has an SSO
/// configuration starts its enterprise at `created_at` (before the migration), one without has no
/// start, and the factors' provenance columns are empty. A passkey, a TOTP app and a session made
/// before it keep working.
#[tokio::test]
async fn migration_067_marks_existing_phones_legacy_and_backfills_the_enterprise_start() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_factor_provenance";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 67).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 067 apply");

    let user = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO users(id,email,status) VALUES($1,$2,'active')")
        .bind(user)
        .bind(format!("prov-{user}@example.invalid"))
        .execute(&pool)
        .await
        .unwrap();
    let credential = |kind: &'static str, identifier: String| {
        let pool = pool.clone();
        async move {
            let id = uuid::Uuid::new_v4();
            sqlx::query(
                "INSERT INTO user_credentials (id, user_id, credential_type, identifier, \
                     identifier_normalized, is_verified, verified_at, is_primary) \
                 VALUES ($1, $2, $3, $4, $4, TRUE, NOW(), TRUE)",
            )
            .bind(id)
            .bind(user)
            .bind(kind)
            .bind(identifier)
            .execute(&pool)
            .await
            .unwrap();
            id
        }
    };
    let old_phone = credential("phone", format!("+9197{:08}", user.as_u128() % 100_000_000)).await;
    let old_email = credential("email", format!("prov-{user}@example.invalid")).await;

    // An organization with an SSO configuration, one with the JSON null, and one without.
    let org = |slug: &'static str, sso: Option<&'static str>| {
        let pool = pool.clone();
        async move {
            let id = uuid::Uuid::new_v4();
            sqlx::query(
                "INSERT INTO organizations(id,name,slug,owner_id,sso_config,created_at) \
                 VALUES($1,$2,$3,$4,$5::jsonb, NOW() - INTERVAL '30 days')",
            )
            .bind(id)
            .bind(slug)
            .bind(format!("{slug}-{id}"))
            .bind(uuid::Uuid::new_v4())
            .bind(sso)
            .execute(&pool)
            .await
            .unwrap();
            id
        }
    };
    let with_sso = org("with-sso", Some(r#"{"type":"oidc"}"#)).await;
    let json_null = org("json-null", Some("null")).await;
    let without = org("without", None).await;

    FULL.run(&pool).await.expect("067 applies");

    let proof = |id: uuid::Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT attached_proof FROM user_credentials WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(proof(old_phone).await.as_deref(), Some("legacy"));
    assert_eq!(proof(old_email).await, None, "an email has no proof");
    // A phone added after the migration defaults to NULL: it never anchors.
    let new_phone = credential("phone", format!("+9196{:08}", user.as_u128() % 100_000_000)).await;
    assert_eq!(proof(new_phone).await, None);

    let started = |id: uuid::Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<chrono::DateTime<chrono::Utc>>>(
                "SELECT enterprise_started_at FROM organizations WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let created: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT created_at FROM organizations WHERE id = $1")
            .bind(with_sso)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        started(with_sso).await,
        Some(created),
        "backfilled to created_at"
    );
    assert_eq!(started(json_null).await, None);
    assert_eq!(started(without).await, None);

    let installed: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT installed_on FROM _sqlx_migrations WHERE version = 67")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        created < installed,
        "a backfilled start is before the migration, so a legacy factor is after it"
    );

    // Running again changes nothing.
    FULL.run(&pool).await.expect("second run is idempotent");
    assert_eq!(started(with_sso).await, Some(created));

    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 071 (SSO drafts, design Phase B, B1): an organization that already has an SSO
/// connection is live at version 0 and approved now with no approver; one with none, or with the
/// JSON null, has no approval; every organization starts its version sequence at 0 and has no
/// draft.
#[tokio::test]
async fn migration_071_marks_existing_connections_approved_at_version_zero() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_sso_drafts";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 71).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 071 apply");

    let org = |slug: &'static str, sso: Option<&'static str>| {
        let pool = pool.clone();
        async move {
            let id = uuid::Uuid::new_v4();
            sqlx::query(
                "INSERT INTO organizations(id,name,slug,owner_id,sso_config) \
                 VALUES($1,$2,$3,$4,$5::jsonb)",
            )
            .bind(id)
            .bind(slug)
            .bind(format!("{slug}-{id}"))
            .bind(uuid::Uuid::new_v4())
            .bind(sso)
            .execute(&pool)
            .await
            .unwrap();
            id
        }
    };
    let with_sso = org("with-sso", Some(r#"{"type":"oidc"}"#)).await;
    let with_null = org("with-null", Some("null")).await;
    let without = org("without", None).await;

    FULL.run(&pool).await.expect("071 applies");

    for (id, approved, what) in [
        (with_sso, true, "an organization with a connection"),
        (with_null, false, "one with the JSON null"),
        (without, false, "one with none"),
    ] {
        let (version, seq, at, by): (
            i64,
            i64,
            Option<chrono::DateTime<chrono::Utc>>,
            Option<uuid::Uuid>,
        ) = sqlx::query_as(
            "SELECT sso_config_version, sso_version_seq, sso_approved_at, sso_approved_by \
                 FROM organizations WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((version, seq), (0, 0), "{what}: versions start at 0");
        assert_eq!(at.is_some(), approved, "{what}: approved_at");
        assert!(by.is_none(), "{what}: no approver");
    }
    let drafts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sso_config_drafts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(drafts, 0);

    pool.close().await;
    drop_database(&url, name).await;
}

/// Guard against renumbering an already-deployed migration by accident.
#[test]
fn deployed_versions_are_contiguous_and_named_as_deployed() {
    let names: Vec<(i64, &str)> = FULL
        .iter()
        .filter(|m| m.version <= DEPLOYED_MAX_VERSION)
        .map(|m| (m.version, m.description.as_ref()))
        .collect();
    assert_eq!(names.len() as i64, deployed_count());
    let expected: Vec<i64> = (1..=DEPLOYED_MAX_VERSION)
        .filter(|v| !NEVER_ON_MAIN.contains(v))
        .collect();
    let versions: Vec<i64> = names.iter().map(|(v, _)| *v).collect();
    assert_eq!(
        versions, expected,
        "a deployed version was added, removed or renumbered"
    );
    let named = |v: i64| names.iter().find(|(n, _)| *n == v).map(|(_, d)| *d);
    assert_eq!(named(21), Some("staff lab board read"));
    assert_eq!(named(22), Some("account deletion family scope"));
    assert_eq!(named(104), Some("hash one time codes"));
    assert_eq!(named(107), Some("custom role holder key deferred"));
}

/// Migration 077 adds `login_attempts.device_key`: a row written before it reads back with no
/// key, and the migration is additive (the old column set is untouched).
#[tokio::test]
async fn a_login_attempt_from_before_077_has_no_device_key() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_device_key";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 77).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 077 apply");

    let id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO login_attempts (id, email, success, ip_address, user_agent, timestamp) \
         VALUES ($1, 'old@example.invalid', TRUE, '203.0.113.1', 'ua', NOW())",
    )
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();

    FULL.run(&pool).await.expect("077 applies");

    let key: Option<String> =
        sqlx::query_scalar("SELECT device_key FROM login_attempts WHERE id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(key, None);

    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 084 (setup links) is additive: an organization from before it keeps working, has no
/// link, and the tables take a link and a session with the one-active-link rule in force.
#[tokio::test]
async fn migration_084_adds_setup_links_beside_existing_organizations() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_ssod_084";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 84).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 084 apply");

    let org = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, owner_id) \
         VALUES ($1, 'Before 084', $2, $3)",
    )
    .bind(org)
    .bind(format!("before-084-{}", org.simple()))
    .bind(uuid::Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();

    FULL.run(&pool).await.expect("084 applies");

    let links: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM setup_links WHERE organization_id = $1")
            .bind(org)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(links, 0, "an existing organization has no link");
    let insert = |hash: String| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO setup_links (organization_id, token_hash, intents, issued_by, \
                 issued_by_power, expires_at) \
                 VALUES ($1, $2, ARRAY['sso'], $3, 'owner', NOW() + INTERVAL '7 days')",
            )
            .bind(org)
            .bind(hash)
            .bind(uuid::Uuid::new_v4())
            .execute(&pool)
            .await
        }
    };
    insert("a".into()).await.expect("the first active link");
    assert!(
        insert("b".into()).await.is_err(),
        "a second active link is refused"
    );

    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 085 adds `domain_verifications.added_via_link`: rows from before it read back with no
/// link, so no setup link can delete them.
#[tokio::test]
async fn a_domain_row_from_before_085_has_no_link() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_ssod_085";
    let pool = fresh_database(&url, name).await;
    let before: Vec<_> = FULL.iter().filter(|m| m.version < 85).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 085 apply");

    let org = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO organizations(id,name,slug,owner_id) VALUES($1,'Org 085',$2,$3)")
        .bind(org)
        .bind(format!("org-085-{}", org.simple()))
        .bind(uuid::Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
    let row = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO domain_verifications (id, organization_id, domain, verification_method, \
         verification_token, verified) VALUES ($1, $2, 'old.example.invalid', 'dns_txt', 't', FALSE)",
    )
    .bind(row)
    .bind(org)
    .execute(&pool)
    .await
    .unwrap();

    FULL.run(&pool).await.expect("085 applies");
    let link: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT added_via_link FROM domain_verifications WHERE id = $1")
            .bind(row)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(link, None);
    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 086 adds the link provenance columns: a draft, a login state and a test result from
/// before it read back with no link.
#[tokio::test]
async fn drafts_states_and_results_from_before_086_name_no_link() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_ssod_086";
    let pool = fresh_database(&url, name).await;
    let before: Vec<_> = FULL.iter().filter(|m| m.version < 86).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 086 apply");

    let org = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO organizations(id,name,slug,owner_id) VALUES($1,'Org 086',$2,$3)")
        .bind(org)
        .bind(format!("org-086-{}", org.simple()))
        .bind(uuid::Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
    let result = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO sso_test_results (id, organization_id, target, version, status, result) \
         VALUES ($1, $2, 'draft', 1, 'verified', '{}'::jsonb)",
    )
    .bind(result)
    .bind(org)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sso_login_states (id, organization_id, created_at, expires_at, test_target, test_version) \
         VALUES ('old-state', $1, NOW(), NOW() + INTERVAL '10 minutes', 'draft', 1)",
    )
    .bind(org)
    .execute(&pool)
    .await
    .unwrap();

    FULL.run(&pool).await.expect("086 applies");
    let link: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT setup_link_id FROM sso_test_results WHERE id = $1")
            .bind(result)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(link, None);
    let link: Option<uuid::Uuid> = sqlx::query_scalar(
        "SELECT test_setup_link_id FROM sso_login_states WHERE id = 'old-state'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(link, None);
    let drafts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sso_config_drafts WHERE via_setup_link IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(drafts, 0);
    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 087 seeds the `setup_links` retention class at 30 days, and never overwrites a row an
/// operator already set (the class cannot have one before 087, but the insert says so).
#[tokio::test]
async fn migration_087_seeds_the_setup_links_retention_class() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_ssod_087";
    let pool = fresh_database(&url, name).await;
    let before: Vec<_> = FULL.iter().filter(|m| m.version < 87).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 087 apply");
    let none: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM retention_policies WHERE data_class = 'setup_links'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(none, 0);
    FULL.run(&pool).await.expect("087 applies");
    let days: i32 = sqlx::query_scalar(
        "SELECT retain_days FROM retention_policies WHERE data_class = 'setup_links'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(days, 30);
    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 097 adds `scim_tokens.via_setup_link`: a token from before it names no link, so a
/// setup link can revoke none of them, and the owners' tokens keep working.
#[tokio::test]
async fn tokens_from_before_097_name_no_setup_link() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_ssod_097";
    let pool = fresh_database(&url, name).await;
    let before: Vec<_> = FULL.iter().filter(|m| m.version < 97).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 097 apply");
    let org = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO organizations(id,name,slug,owner_id) VALUES($1,'Org 097',$2,$3)")
        .bind(org)
        .bind(format!("org-097-{}", org.simple()))
        .bind(uuid::Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
    let directory = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO scim_directories (id, organization_id) VALUES ($1, $2)")
        .bind(directory)
        .bind(org)
        .execute(&pool)
        .await
        .unwrap();
    let token = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO scim_tokens (id, directory_id, token_hash) VALUES ($1, $2, 'old-hash')",
    )
    .bind(token)
    .bind(directory)
    .execute(&pool)
    .await
    .unwrap();
    FULL.run(&pool).await.expect("097 applies");
    let link: Option<uuid::Uuid> =
        sqlx::query_scalar("SELECT via_setup_link FROM scim_tokens WHERE id = $1")
            .bind(token)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(link, None);
    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 088 (SAML SP keys) is additive: an organization from before it has no key, the
/// epoch row exists, and the table takes one key per status per organization.
#[tokio::test]
async fn migration_088_adds_sp_keys_beside_existing_organizations() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_ssoc_088";
    let pool = fresh_database(&url, name).await;
    let before: Vec<_> = FULL.iter().filter(|m| m.version < 88).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 088 apply");
    let org = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, owner_id) VALUES ($1, 'Org 088', $2, $3)",
    )
    .bind(org)
    .bind(format!("org-088-{}", org.simple()))
    .bind(uuid::Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    FULL.run(&pool).await.expect("088 applies");
    let keys: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM saml_sp_keys WHERE organization_id = $1")
            .bind(org)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(keys, 0, "an existing organization has no SP key");
    let epoch: i64 = sqlx::query_scalar("SELECT epoch FROM saml_sp_key_epoch WHERE id")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(epoch, 0);
    let insert = |status: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO saml_sp_keys (organization_id, status, certificate_pem, cert_sha256, \
                 not_after) VALUES ($1, $2, 'c', 's', NOW())",
            )
            .bind(org)
            .bind(status)
            .execute(&pool)
            .await
        }
    };
    insert("active").await.expect("the first active key");
    assert!(
        insert("active").await.is_err(),
        "a second active key is refused"
    );
    insert("next").await.expect("a next key");
    insert("retired").await.expect("a retired key");
    assert!(
        insert("retired").await.is_err(),
        "a second retired key is refused"
    );
    insert("revoked")
        .await
        .expect("revoked rows are not limited");
    insert("revoked")
        .await
        .expect("revoked rows are not limited");
    assert!(
        insert("pending").await.is_err(),
        "an unknown status is refused"
    );
    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 089 (IdP sessions for single logout) is additive and has no foreign key to `sessions`:
/// a row survives the deletion of every session, and goes with its user or organization.
#[tokio::test]
async fn migration_089_adds_idp_sessions_with_no_link_to_sessions() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_ssoc_089";
    let pool = fresh_database(&url, name).await;
    let before: Vec<_> = FULL.iter().filter(|m| m.version < 89).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 089 apply");
    let (org, user) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, owner_id) VALUES ($1, 'Org 089', $2, $3)",
    )
    .bind(org)
    .bind(format!("org-089-{}", org.simple()))
    .bind(user)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO users (id, email, status, role) VALUES ($1, $2, 'active', 'user')")
        .bind(user)
        .bind(format!("u-{}@example.invalid", user.simple()))
        .execute(&pool)
        .await
        .unwrap();
    FULL.run(&pool).await.expect("089 applies");
    let insert = |hash: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO sso_idp_sessions (organization_id, user_id, name_id_hash, expires_at) \
                 VALUES ($1, $2, $3, NOW() + interval '91 days')",
            )
            .bind(org)
            .bind(user)
            .bind(hash)
            .execute(&pool)
            .await
        }
    };
    insert("a").await.expect("a row");
    assert!(
        insert("a").await.is_err(),
        "one row per organization, user and hash"
    );
    insert("b")
        .await
        .expect("another identity of the same person");
    // No foreign key to sessions: the table names no `sessions` column and survives their deletion.
    let fks: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.table_constraints c \
         JOIN information_schema.constraint_column_usage u USING (constraint_name) \
         WHERE c.table_name = 'sso_idp_sessions' AND c.constraint_type = 'FOREIGN KEY' \
           AND u.table_name = 'sessions'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(fks, 0);
    sqlx::query("DELETE FROM sessions")
        .execute(&pool)
        .await
        .unwrap();
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sso_idp_sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 2);
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(org)
        .execute(&pool)
        .await
        .unwrap();
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sso_idp_sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0, "the organization takes its rows");
    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 095 (custom roles) is additive: an organization and a member from before it keep
/// their template roles, have no custom role, and the tables take a role, a holder and refuse a
/// holder of another organization's role.
#[tokio::test]
async fn migration_095_adds_custom_roles_beside_existing_members() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_croles_095";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 95).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 095 apply");

    let (org, other, user) = (
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
    );
    for id in [org, other] {
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, owner_id) VALUES ($1, 'Before 095', $2, $3)",
        )
        .bind(id)
        .bind(format!("before-095-{}", id.simple()))
        .bind(uuid::Uuid::new_v4())
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO organization_members (id, organization_id, user_id, role) \
         VALUES ($1, $2, $3, 'admin')",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(org)
    .bind(user)
    .execute(&pool)
    .await
    .unwrap();
    let template_roles: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM organization_member_roles WHERE organization_id = $1",
    )
    .bind(org)
    .fetch_one(&pool)
    .await
    .unwrap();

    FULL.run(&pool).await.expect("095 applies");

    let after: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM organization_member_roles WHERE organization_id = $1",
    )
    .bind(org)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(after, template_roles, "template roles are untouched");
    for table in [
        "organization_custom_roles",
        "organization_custom_role_scopes",
        "organization_member_custom_roles",
    ] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table}"))
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(n, 0, "{table} starts empty");
    }
    let role_of = |organization: uuid::Uuid, slug: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, uuid::Uuid>(
                "INSERT INTO organization_custom_roles (organization_id, slug, display_name) \
                 VALUES ($1, $2, 'A role') RETURNING id",
            )
            .bind(organization)
            .bind(slug)
            .fetch_one(&pool)
            .await
        }
    };
    let mine = role_of(org, "mine").await.expect("a role");
    assert!(
        role_of(org, "mine").await.is_err(),
        "slug is unique per org"
    );
    assert!(
        role_of(org, "Not-A-Slug").await.is_err(),
        "the slug check refuses it"
    );
    let theirs = role_of(other, "theirs").await.unwrap();
    let hold = |role: uuid::Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO organization_member_custom_roles \
                 (organization_id, user_id, custom_role_id) VALUES ($1, $2, $3)",
            )
            .bind(org)
            .bind(user)
            .bind(role)
            .execute(&pool)
            .await
        }
    };
    hold(mine).await.expect("a holder of the org's own role");
    assert!(
        hold(theirs).await.is_err(),
        "another organization's role is refused by the composite key"
    );
    // The holder row queued a seat recompute through the shared trigger function.
    let queued: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM authz_outbox WHERE kind = 'membership' AND organization_id = $1",
    )
    .bind(org)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(queued >= 1);

    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 096 adds `organization_invitations.custom_role_ids`: an invitation from before it
/// reads back with none and can still be accepted, and the column takes ids.
#[tokio::test]
async fn migration_096_adds_custom_roles_to_existing_invitations() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_croles_096";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 96).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 096 apply");

    let org = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, owner_id) VALUES ($1, 'Before 096', $2, $3)",
    )
    .bind(org)
    .bind(format!("before-096-{}", org.simple()))
    .bind(uuid::Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();
    let invitation = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO organization_invitations (id, organization_id, inviter_id, invitee_identifier, \
         invitee_kind, role_ids, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'old@example.invalid', 'email', '{}', 'hash-096', NOW() + INTERVAL '1 day')",
    )
    .bind(invitation)
    .bind(org)
    .bind(uuid::Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();

    FULL.run(&pool).await.expect("096 applies");

    let ids: Vec<uuid::Uuid> =
        sqlx::query_scalar("SELECT custom_role_ids FROM organization_invitations WHERE id = $1")
            .bind(invitation)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        ids.is_empty(),
        "an invitation from before 096 has no custom roles"
    );
    let role = uuid::Uuid::new_v4();
    sqlx::query("UPDATE organization_invitations SET custom_role_ids = $2 WHERE id = $1")
        .bind(invitation)
        .bind(vec![role])
        .execute(&pool)
        .await
        .expect("the column takes ids");

    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 104 hashes the stored one-time codes in place, so a code or link issued before the
/// deploy still works through the stores (which now hash what a client sends), and it nulls the
/// jsonb exchange response (the sealed column replaces it).
#[tokio::test]
async fn codes_issued_before_104_still_work_after_it() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_codes_104";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 104).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 104 apply");

    let user_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO authorization_codes (code, client_id, user_id, redirect_uri, expires_at) \
         VALUES ('raw-auth-code', 'app', $1, 'x://cb', NOW() + INTERVAL '2 minutes')",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO authorization_codes (code, client_id, user_id, redirect_uri, expires_at, used, \
         exchange_idempotency_key, exchange_request_hash, exchange_response, exchange_recovery_expires_at) \
         VALUES ('raw-exchanged-code', 'app', $1, 'x://cb', NOW() + INTERVAL '2 minutes', TRUE, \
         'attempt', 'request', '{\"access_token\": \"live-token\"}', NOW() + INTERVAL '2 minutes')",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO email_verifications (token, user_id, email, expires_at) \
         VALUES ('raw-verify-token', $1, 'verify@example.invalid', NOW() + INTERVAL '1 hour')",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO device_codes (device_code, user_code, client_id, expires_at) \
         VALUES ('raw-device-code', 'ABCD-EFGH', 'app', NOW() + INTERVAL '10 minutes')",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO oauth_clients (id, name) VALUES ('app', 'App')")
        .execute(&pool)
        .await
        .unwrap();
    for (id, code) in [("chal-done", Some("raw-otp-code")), ("chal-open", None)] {
        sqlx::query(
            "INSERT INTO health_otp_challenges (id, client_id, channel, destination, \
             destination_hint, purpose, redirect_uri, code_challenge, code_challenge_method, \
             oauth_state, installation_hash, create_idempotency_key, authorization_code, \
             expires_at, resend_at) \
             VALUES ($1, 'app', 'sms', '+910000000000', '+91 ••••00', 'sign_in', 'x://cb', 'c', \
             'S256', 's', 'h', $1, $2, NOW() + INTERVAL '1 hour', NOW())",
        )
        .bind(id)
        .bind(code)
        .execute(&pool)
        .await
        .unwrap();
    }

    // Through 112: 113 drops the Health tables and exchange columns this test reads.
    let through_112: Vec<_> = FULL.iter().filter(|m| m.version < 113).cloned().collect();
    Migrator {
        migrations: Cow::Owned(through_112),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("104 applies");

    // Each store finds the old row by the raw value a client holds.
    let codes = lullaby_storage::CodeStore::new(pool.clone());
    let issued = codes.consume("raw-auth-code").await.unwrap();
    assert_eq!(issued.map(|c| c.user_id), Some(user_id));
    assert!(codes.consume("raw-auth-code").await.unwrap().is_none());
    let verification = lullaby_storage::VerificationStore::new(pool.clone());
    let verified = verification
        .use_email_verification("raw-verify-token")
        .await
        .unwrap();
    assert_eq!(verified.map(|v| v.user_id), Some(user_id));
    let devices = lullaby_storage::DeviceCodeStore::new(pool.clone());
    let device = devices.get_by_device_code("raw-device-code").await.unwrap();
    assert_eq!(device.map(|d| d.user_code), Some("ABCD-EFGH".to_string()));
    let hashed = |value: &'static str| lullaby_common::sha256_hex(value);
    let stored: Option<String> = sqlx::query_scalar(
        "SELECT authorization_code FROM health_otp_challenges WHERE id = 'chal-done'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, Some(hashed("raw-otp-code")));
    let open: Option<String> = sqlx::query_scalar(
        "SELECT authorization_code FROM health_otp_challenges WHERE id = 'chal-open'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(open, None, "a challenge with no code stays without one");

    // No raw value is left in any of the four columns, and the jsonb response is gone.
    let raw_left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM authorization_codes WHERE code LIKE 'raw-%') \
              + (SELECT count(*) FROM email_verifications WHERE token LIKE 'raw-%') \
              + (SELECT count(*) FROM device_codes WHERE device_code LIKE 'raw-%') \
              + (SELECT count(*) FROM health_otp_challenges WHERE authorization_code LIKE 'raw-%')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(raw_left, 0);
    let responses: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM authorization_codes WHERE exchange_response IS NOT NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(responses, 0, "the jsonb response is nulled");

    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 113 drops the Health app tables and the code-exchange columns only Health used.
/// A code issued before it still redeems, step-up proofs stay, and the two retention classes of
/// the dropped tables go.
#[tokio::test]
async fn migration_113_drops_the_health_tables_and_keeps_codes_and_step_up_proofs() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_health_113";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 113).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 113 apply");

    let user_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO authorization_codes (code, client_id, user_id, redirect_uri, expires_at) \
         VALUES ($1, 'app', $2, 'x://cb', NOW() + INTERVAL '2 minutes')",
    )
    .bind(lullaby_common::sha256_hex("code-before-113"))
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();
    let tables = |pool: PgPool| async move {
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT table_name::text FROM information_schema.tables \
             WHERE table_schema = 'public' \
               AND (table_name LIKE 'health\\_%' OR table_name = 'step_up_proofs') \
             ORDER BY table_name",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        names
    };
    assert_eq!(
        tables(pool.clone()).await,
        [
            "health_idempotency",
            "health_otp_challenges",
            "health_refresh_tokens",
            "health_security_transactions",
            "health_session_metadata",
            "step_up_proofs",
        ]
    );

    FULL.run(&pool).await.expect("113 applies");

    assert_eq!(tables(pool.clone()).await, ["step_up_proofs"]);
    let dropped_columns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns \
         WHERE table_name = 'authorization_codes' \
           AND (column_name LIKE 'exchange\\_%' \
                OR column_name IN ('security_transaction_id', 'authentication_method', \
                                   'assurance_level'))",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(dropped_columns, 0);
    let classes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM retention_policies \
         WHERE data_class IN ('otp_challenges', 'idempotency_keys')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(classes, 0);
    let codes = lullaby_storage::CodeStore::new(pool.clone());
    let issued = codes.consume("code-before-113").await.unwrap();
    assert_eq!(issued.map(|c| c.user_id), Some(user_id));

    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 106 refuses to build its unique `prev_hash` index over a forked audit chain, naming
/// the problem instead of failing in the index build; once the fork is resolved it applies, and
/// from then on the log is append-only.
#[tokio::test]
async fn a_forked_audit_chain_stops_migration_106_until_it_is_resolved() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_audit_106";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 106).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 106 apply");

    // Two rows claim the same predecessor; a third row is unrelated.
    let (fork_a, fork_b, other) = (
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
    );
    for (id, prev, hash) in [
        (fork_a, vec![1u8; 32], vec![2u8; 32]),
        (fork_b, vec![1u8; 32], vec![3u8; 32]),
        (other, vec![4u8; 32], vec![5u8; 32]),
    ] {
        sqlx::query(
            "INSERT INTO audit_logs (id, user_id, action, prev_hash, hash) \
             VALUES ($1, $2, 'login', $3, $4)",
        )
        .bind(id)
        .bind(uuid::Uuid::new_v4())
        .bind(prev)
        .bind(hash)
        .execute(&pool)
        .await
        .unwrap();
    }

    let refused = FULL.run(&pool).await.expect_err("a forked chain stops 106");
    assert!(
        refused.to_string().contains("forked chain"),
        "the message names the fork: {refused}"
    );
    let applied: i64 =
        sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE version >= 106")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(applied, 0, "106 did not apply");

    // A person resolves the fork (here: removes one claimant); then 106 applies. The first run
    // keeps its connections busy for minutes against a remote server, which can reset idle ones,
    // so this part works on fresh connections.
    pool.close().await;
    let pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&with_database(&url, name))
        .await
        .unwrap();
    sqlx::query("DELETE FROM audit_logs WHERE id = $1")
        .bind(fork_b)
        .execute(&pool)
        .await
        .unwrap();
    FULL.run(&pool)
        .await
        .expect("106 applies once the fork is gone");

    let refused = sqlx::query("UPDATE audit_logs SET details = 'x' WHERE id = $1")
        .bind(other)
        .execute(&pool)
        .await;
    assert!(refused.is_err(), "the chained row is now append-only");
    let dup = sqlx::query(
        "INSERT INTO audit_logs (id, user_id, action, prev_hash, hash) \
         VALUES ($1, $2, 'login', $3, $4)",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(uuid::Uuid::new_v4())
    .bind(vec![1u8; 32])
    .bind(vec![6u8; 32])
    .execute(&pool)
    .await;
    assert!(
        dup.is_err(),
        "a second claimant of a predecessor is refused"
    );

    pool.close().await;
    drop_database(&url, name).await;
}

/// Migration 118 removes the industry vocabulary: an old clinic becomes an `organization`, its
/// owner and admin seats move to the one neutral template, every other old template role is
/// taken away (the seat stays), auto-join and invitations follow, and app-named consent
/// channels become `mobile`.
#[tokio::test]
async fn migration_118_moves_seats_to_the_neutral_template_and_drops_the_domain_rows() {
    let Some(url) = support::test_url() else {
        return;
    };
    let name = "lullaby_test_upgrade_neutral_118";
    let pool = fresh_database(&url, name).await;

    let before: Vec<_> = FULL.iter().filter(|m| m.version < 118).cloned().collect();
    Migrator {
        migrations: Cow::Owned(before),
        ignore_missing: FULL.ignore_missing,
        locking: FULL.locking,
        no_tx: FULL.no_tx,
    }
    .run(&pool)
    .await
    .expect("migrations before 118 apply");

    let user = |pool: PgPool| async move {
        let id = uuid::Uuid::new_v4();
        sqlx::query("INSERT INTO users(id,email,status,role) VALUES($1,$2,'active','user')")
            .bind(id)
            .bind(format!("n118-{id}@example.invalid"))
            .execute(&pool)
            .await
            .unwrap();
        id
    };
    let (owner, admin, other) = (
        user(pool.clone()).await,
        user(pool.clone()).await,
        user(pool.clone()).await,
    );
    let org = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO organizations(id,name,slug,owner_id,kind) VALUES($1,'Old','old-118',$2,'clinic')",
    )
    .bind(org)
    .bind(owner)
    .execute(&pool)
    .await
    .unwrap();
    let old_role = |name: &'static str| {
        let pool = pool.clone();
        async move {
            let id: uuid::Uuid =
                sqlx::query_scalar("SELECT id FROM roles WHERE name = $1 AND org_type = 'clinic'")
                    .bind(name)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            id
        }
    };
    for (who, role, names) in [
        (owner, "owner", vec!["owner"]),
        (admin, "admin", vec!["admin", "doctor"]),
        (other, "member", vec!["doctor", "staff"]),
    ] {
        sqlx::query(
            "INSERT INTO organization_members(organization_id,user_id,role,roles) \
             VALUES($1,$2,$3,$4)",
        )
        .bind(org)
        .bind(who)
        .bind(role)
        .bind(serde_json::json!(names))
        .execute(&pool)
        .await
        .unwrap();
        for n in names {
            sqlx::query(
                "INSERT INTO organization_member_roles(organization_id,user_id,role_id) \
                 VALUES($1,$2,$3)",
            )
            .bind(org)
            .bind(who)
            .bind(old_role(n).await)
            .execute(&pool)
            .await
            .unwrap();
        }
    }
    for n in ["admin", "viewer"] {
        sqlx::query("INSERT INTO organization_jit_roles(organization_id,role_id) VALUES($1,$2)")
            .bind(org)
            .bind(old_role(n).await)
            .execute(&pool)
            .await
            .unwrap();
    }
    let invitation = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO organization_invitations \
         (id, organization_id, inviter_id, invitee_identifier, invitee_kind, role_ids, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'x@example.invalid', 'email', $4, $5, NOW() + INTERVAL '1 day')",
    )
    .bind(invitation)
    .bind(org)
    .bind(owner)
    .bind(vec![old_role("admin").await, old_role("nurse").await])
    .bind("a".repeat(64))
    .execute(&pool)
    .await
    .unwrap();
    let doctor_global: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM roles WHERE name = 'doctor' AND org_type IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    sqlx::query("INSERT INTO user_global_roles(user_id,role_id) VALUES($1,$2)")
        .bind(other)
        .bind(doctor_global)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO consents (id, user_id, purpose, granted_at, channel) \
         VALUES ($1, $2, 'account', NOW(), 'health_app')",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(other)
    .execute(&pool)
    .await
    .unwrap();

    FULL.run(&pool).await.expect("118 applies");

    let kind: String = sqlx::query_scalar("SELECT kind FROM organizations WHERE id = $1")
        .bind(org)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(kind, "organization");
    let seats: Vec<(uuid::Uuid, String, serde_json::Value, Vec<String>)> = sqlx::query_as(
        "SELECT om.user_id, om.role, om.roles, \
                COALESCE(array_agg(r.org_type || ':' || r.name ORDER BY r.name) \
                         FILTER (WHERE r.id IS NOT NULL), '{}') \
           FROM organization_members om \
           LEFT JOIN organization_member_roles mr \
             ON mr.organization_id = om.organization_id AND mr.user_id = om.user_id \
           LEFT JOIN roles r ON r.id = mr.role_id \
          WHERE om.organization_id = $1 GROUP BY om.user_id, om.role, om.roles",
    )
    .bind(org)
    .fetch_all(&pool)
    .await
    .unwrap();
    let seat = |who: uuid::Uuid| seats.iter().find(|s| s.0 == who).unwrap().clone();
    assert_eq!(
        seat(owner),
        (
            owner,
            "owner".to_string(),
            serde_json::json!(["owner"]),
            vec!["organization:owner".to_string()]
        )
    );
    assert_eq!(
        seat(admin),
        (
            admin,
            "admin".to_string(),
            serde_json::json!(["admin"]),
            vec!["organization:admin".to_string()]
        )
    );
    assert_eq!(
        seat(other),
        (other, "member".to_string(), serde_json::json!([]), vec![])
    );
    let jit: Vec<String> = sqlx::query_scalar(
        "SELECT r.org_type || ':' || r.name FROM organization_jit_roles j \
           JOIN roles r ON r.id = j.role_id WHERE j.organization_id = $1",
    )
    .bind(org)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(jit, ["organization:admin"]);
    let invited: Vec<String> = sqlx::query_scalar(
        "SELECT r.org_type || ':' || r.name FROM organization_invitations i \
           CROSS JOIN LATERAL unnest(i.role_ids) AS x(id) JOIN roles r ON r.id = x.id \
          WHERE i.id = $1",
    )
    .bind(invitation)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(invited, ["organization:admin"]);

    let leftovers: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM roles WHERE org_type IS NOT NULL AND org_type <> 'organization') \
              + (SELECT count(*) FROM roles WHERE org_type IS NULL \
                  AND name IN ('doctor', 'creator', 'advertiser', 'support', 'compliance_officer')) \
              + (SELECT count(*) FROM permissions) \
              + (SELECT count(*) FROM organization_scopes WHERE name LIKE 'org:patients:%' \
                  OR name LIKE 'org:appointments:%' OR name LIKE 'org:prescriptions:%') \
              + (SELECT count(*) FROM user_global_roles WHERE user_id = $1) \
              + (SELECT count(*) FROM consent_notices WHERE purpose = 'health_data')",
    )
    .bind(other)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(leftovers, 0);
    let channels: Vec<String> =
        sqlx::query_scalar("SELECT channel FROM consents WHERE user_id = $1")
            .bind(other)
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(channels, ["mobile"]);
    assert!(
        sqlx::query("UPDATE organizations SET kind = 'clinic' WHERE id = $1")
            .bind(org)
            .execute(&pool)
            .await
            .is_err()
    );

    pool.close().await;
    drop_database(&url, name).await;
}
