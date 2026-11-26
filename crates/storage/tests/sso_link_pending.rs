//! DB-backed tests for the first-link proof's storage (enterprise SSO design §A.11, migration
//! 068; commit A13): the pending link, the link a proof stores, the proof's method on a step-up
//! proof, widening a bound session and the privileged-account check.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use std::sync::Arc;

use chrono::{Duration, Utc};
use lullaby_common::{MemberRole, Organization, OrganizationMember, Session, User};
use lullaby_storage::{
    Initiated, LinkedVia, NewStepUpProof, SsoLink, SsoLinkPending, Storage, MAX_PENDING_ATTEMPTS,
};
use tokio::sync::Barrier;
use uuid::Uuid;

async fn storage() -> Option<Storage> {
    let url = support::test_url()?;
    Some(
        Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
            .await
            .unwrap(),
    )
}

async fn user(storage: &Storage) -> User {
    let user = User::new(
        format!("pending-{}@example.invalid", Uuid::new_v4().simple()),
        String::new(),
    );
    storage.users().create(&user).await.unwrap();
    user
}

async fn org(storage: &Storage, owner: Uuid) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(format!("Pending {tag}"), format!("pending-{tag}"), owner);
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    org
}

fn pending(org: &Organization, user: &User, expires_in: Duration) -> SsoLinkPending {
    SsoLinkPending {
        id_hash: format!("p-{}", Uuid::new_v4().simple()),
        browser_hash: "ab".repeat(32),
        organization_id: org.id,
        user_id: user.id,
        idp_key: "oidc|https://idp.example.test|client".into(),
        subject: "sub-1".into(),
        name_id_format: None,
        amr: vec!["sso".into(), "idp_mfa".into()],
        initiated: Initiated::Sp,
        flow_id: Some("flow_ABCdef-0123456789".into()),
        identity: serde_json::json!({"name": "Asha", "groups": ["a"], "external_id": "x sub-1"}),
        otp_request_id: None,
        created_at: Utc::now(),
        attempts: 0,
        expires_at: Utc::now() + expires_in,
    }
}

fn comparable(mut p: SsoLinkPending) -> SsoLinkPending {
    // Postgres keeps microseconds.
    let micros = |t: chrono::DateTime<Utc>| {
        chrono::DateTime::from_timestamp_micros(t.timestamp_micros()).unwrap()
    };
    p.created_at = micros(p.created_at);
    p.expires_at = micros(p.expires_at);
    p
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_link_round_trips_counts_failures_and_is_taken_once() {
    let Some(storage) = storage().await else {
        return;
    };
    let user = user(&storage).await;
    let org = org(&storage, user.id).await;
    let made = pending(&org, &user, Duration::seconds(600));
    let store = storage.sso_link_pending();
    store.insert(&made).await.unwrap();

    assert_eq!(
        store.get(&made.id_hash).await.unwrap().map(comparable),
        Some(comparable(made.clone()))
    );
    assert!(store.get("p-unknown").await.unwrap().is_none());

    // Failures are counted by the row, atomically.
    for expected in 1..=MAX_PENDING_ATTEMPTS {
        assert_eq!(
            store.record_failure(&made.id_hash).await.unwrap(),
            Some(expected)
        );
    }
    assert_eq!(store.record_failure("p-unknown").await.unwrap(), None);
    let request_id = Uuid::new_v4();
    assert!(store
        .set_otp_request(&made.id_hash, request_id)
        .await
        .unwrap());
    let read = store.get(&made.id_hash).await.unwrap().unwrap();
    assert_eq!(
        (read.attempts, read.otp_request_id),
        (MAX_PENDING_ATTEMPTS, Some(request_id))
    );

    // Taken once, with what it held.
    let mut tx = storage.begin().await.unwrap();
    let taken = store.consume_in(&mut tx, &made.id_hash).await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(taken.map(|p| p.subject), Some("sub-1".to_string()));
    let mut tx = storage.begin().await.unwrap();
    assert!(store
        .consume_in(&mut tx, &made.id_hash)
        .await
        .unwrap()
        .is_none());
    tx.commit().await.unwrap();

    // Deleting the organization (or the account) takes its pending links with it.
    let second = pending(&org, &user, Duration::seconds(600));
    store.insert(&second).await.unwrap();
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
    assert!(store.get(&second.id_hash).await.unwrap().is_none());
    storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_pending_link_is_not_handed_out_and_is_cleaned_on_the_next_insert() {
    let Some(storage) = storage().await else {
        return;
    };
    let user = user(&storage).await;
    let org = org(&storage, user.id).await;
    let store = storage.sso_link_pending();
    let expired = pending(&org, &user, Duration::seconds(-5));
    store.insert(&expired).await.unwrap();
    assert!(store.get(&expired.id_hash).await.unwrap().is_none());
    assert_eq!(store.record_failure(&expired.id_hash).await.unwrap(), None);
    let mut tx = storage.begin().await.unwrap();
    assert!(store
        .consume_in(&mut tx, &expired.id_hash)
        .await
        .unwrap()
        .is_none());
    tx.commit().await.unwrap();
    // The next insert removes it.
    store
        .insert(&pending(&org, &user, Duration::seconds(600)))
        .await
        .unwrap();
    let rows: (i64,) = sqlx_count(
        &storage,
        "SELECT COUNT(*) FROM sso_link_pending WHERE id_hash = $1",
        &expired.id_hash,
    )
    .await;
    assert_eq!(rows.0, 0);
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
    storage.users().delete(user.id).await.unwrap();
}

async fn sqlx_count(storage: &Storage, sql: &str, bind: &str) -> (i64,) {
    let pool = sqlx::PgPool::connect(&support::test_url().unwrap())
        .await
        .unwrap();
    let _ = storage;
    sqlx::query_as(sql)
        .bind(bind)
        .fetch_one(&pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn two_proofs_of_one_pending_link_have_one_winner() {
    let Some(storage) = storage().await else {
        return;
    };
    let user = user(&storage).await;
    let org = org(&storage, user.id).await;
    let made = pending(&org, &user, Duration::seconds(600));
    storage.sso_link_pending().insert(&made).await.unwrap();

    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for _ in 0..2 {
        let (storage, barrier, hash) =
            (storage.clone(), Arc::clone(&barrier), made.id_hash.clone());
        tasks.push(tokio::spawn(async move {
            let mut tx = storage.begin().await.unwrap();
            barrier.wait().await;
            let got = storage
                .sso_link_pending()
                .consume_in(&mut tx, &hash)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            got.is_some()
        }));
    }
    let mut winners = 0;
    for task in tasks {
        if task.await.unwrap() {
            winners += 1;
        }
    }
    assert_eq!(winners, 1);
    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
    storage.users().delete(user.id).await.unwrap();
}

fn sso_link(org: &Organization, user: &User, subject: &str, via: LinkedVia) -> SsoLink {
    SsoLink {
        organization_id: org.id,
        idp_key: "oidc|https://idp.example.test|client".into(),
        subject: subject.into(),
        name_id_format: None,
        user_id: user.id,
        linked_at: Utc::now(),
        linked_via: via,
    }
}

async fn link_after_proof(storage: &Storage, link: &SsoLink) -> bool {
    let mut tx = storage.begin().await.unwrap();
    let linked = storage
        .sso_links()
        .link_after_proof_in(&mut tx, link)
        .await
        .unwrap();
    if linked {
        tx.commit().await.unwrap();
    } else {
        tx.rollback().await.unwrap();
    }
    linked
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_moves_an_account_to_the_new_subject_and_never_takes_another_accounts() {
    let Some(storage) = storage().await else {
        return;
    };
    let (asha, ravi) = (user(&storage).await, user(&storage).await);
    let org = org(&storage, asha.id).await;
    let links = storage.sso_links();
    let key = "oidc|https://idp.example.test|client";

    // A first link.
    assert!(link_after_proof(&storage, &sso_link(&org, &asha, "s1", LinkedVia::Proof)).await);
    // Proving the same subject again keeps the link as it was.
    assert!(link_after_proof(&storage, &sso_link(&org, &asha, "s1", LinkedVia::EmailCode)).await);
    assert_eq!(
        links
            .get(org.id, key, "s1")
            .await
            .unwrap()
            .unwrap()
            .linked_via,
        LinkedVia::Proof
    );
    // An account has one subject per IdP key: a new subject proved for it replaces the old.
    assert!(link_after_proof(&storage, &sso_link(&org, &asha, "s2", LinkedVia::EmailCode)).await);
    assert!(links.get(org.id, key, "s1").await.unwrap().is_none());
    assert_eq!(
        links.get(org.id, key, "s2").await.unwrap().unwrap().user_id,
        asha.id
    );
    // A subject linked to someone else is not taken: nothing changes (the caller rolls back).
    assert!(!link_after_proof(&storage, &sso_link(&org, &ravi, "s2", LinkedVia::Proof)).await);
    assert_eq!(
        links.get(org.id, key, "s2").await.unwrap().unwrap().user_id,
        asha.id
    );
    assert!(links.get(org.id, key, "s1").await.unwrap().is_none());

    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
    storage.users().delete(asha.id).await.unwrap();
    storage.users().delete(ravi.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_step_up_proof_records_its_method_and_is_spent_once_on_a_transaction() {
    let Some(storage) = storage().await else {
        return;
    };
    let user = user(&storage).await;
    let session = Session::new(
        user.id,
        format!("hash-{}", Uuid::new_v4()),
        Utc::now() + Duration::hours(1),
    );
    storage.sessions().create(&session).await.unwrap();
    let proofs = storage.step_up_proofs();
    let proof = |hash: &str, method: Option<&str>| {
        let hash = hash.to_string();
        let method = method.map(str::to_string);
        let proofs = storage.step_up_proofs();
        let (user_id, session_id) = (user.id, session.id);
        async move {
            proofs
                .insert_step_up_proof_with(&NewStepUpProof {
                    token_hash: &hash,
                    user_id,
                    session_id,
                    purpose: "sso_session_widen",
                    expires_at: Utc::now() + Duration::seconds(300),
                    method: method.as_deref(),
                    sso_org_id: None,
                    anchor_org_id: None,
                })
                .await
                .unwrap();
        }
    };
    proof("h-passkey", Some("passkey")).await;
    proof("h-old", None).await;

    let spend = |hash: &'static str, purpose: &'static str| {
        let (storage, user_id, session_id) = (storage.clone(), user.id, session.id);
        async move {
            let mut tx = storage.begin().await.unwrap();
            let got = storage
                .step_up_proofs()
                .consume_step_up_proof_in(&mut tx, hash, user_id, session_id, purpose)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            got
        }
    };
    assert_eq!(
        spend("h-passkey", "emergency_access").await,
        None,
        "wrong purpose"
    );
    let spent = spend("h-passkey", "sso_session_widen")
        .await
        .expect("spent");
    assert_eq!(spent.method.as_deref(), Some("passkey"));
    assert_eq!(spend("h-passkey", "sso_session_widen").await, None, "once");
    assert_eq!(
        spend("h-old", "sso_session_widen").await.unwrap().method,
        None
    );
    // The method-less writer still works and leaves the method empty.
    proofs
        .insert_step_up_proof(
            "h-legacy",
            user.id,
            session.id,
            "emergency_access",
            Utc::now() + Duration::seconds(300),
        )
        .await
        .unwrap();
    assert_eq!(
        spend("h-legacy", "emergency_access").await.unwrap().method,
        None
    );
    // A bound session's proof says which organization it is for (migration 069); one spent on
    // its own connection says so too, and is spent once.
    let org_id = Uuid::new_v4();
    proofs
        .insert_step_up_proof_with(&NewStepUpProof {
            token_hash: "h-bound",
            user_id: user.id,
            session_id: session.id,
            purpose: "emergency_access",
            expires_at: Utc::now() + Duration::seconds(300),
            method: Some("idp_reauth"),
            sso_org_id: Some(org_id),
            anchor_org_id: None,
        })
        .await
        .unwrap();
    let spent = proofs
        .consume_step_up_proof_spent("h-bound", user.id, session.id, "emergency_access")
        .await
        .unwrap()
        .expect("spent");
    assert_eq!(
        (spent.method.as_deref(), spent.sso_org_id),
        (Some("idp_reauth"), Some(org_id))
    );
    assert!(proofs
        .consume_step_up_proof_spent("h-bound", user.id, session.id, "emergency_access")
        .await
        .unwrap()
        .is_none());
    storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn widening_clears_the_binding_and_adds_the_method_once() {
    let Some(storage) = storage().await else {
        return;
    };
    let user = user(&storage).await;
    let org = org(&storage, user.id).await;
    let mut bound = Session::new(
        user.id,
        format!("hash-{}", Uuid::new_v4()),
        Utc::now() + Duration::hours(1),
    )
    .with_assurance(lullaby_common::SessionAssurance::verified(
        Some(&["sso".to_string()]),
        Utc::now(),
    ));
    bound.sso_org_id = Some(org.id);
    let plain = Session::new(
        user.id,
        format!("hash-{}", Uuid::new_v4()),
        Utc::now() + Duration::hours(1),
    );
    storage.sessions().create(&bound).await.unwrap();
    storage.sessions().create(&plain).await.unwrap();

    let widen = |id: Uuid, method: &'static str| {
        let storage = storage.clone();
        async move {
            let mut tx = storage.begin().await.unwrap();
            let done = storage
                .sessions()
                .clear_sso_binding_in(&mut tx, id, method)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            done
        }
    };
    // A session that is not bound has nothing to widen.
    assert!(!widen(plain.id, "passkey").await);
    assert!(widen(bound.id, "passkey").await);
    let after = storage.sessions().get(bound.id).await.unwrap().unwrap();
    assert_eq!(after.sso_org_id, None);
    assert_eq!(after.assurance.amr, ["sso", "passkey"]);
    // Not twice.
    assert!(!widen(bound.id, "passkey").await);
    assert_eq!(
        storage
            .sessions()
            .get(bound.id)
            .await
            .unwrap()
            .unwrap()
            .assurance
            .amr,
        ["sso", "passkey"]
    );
    // A revoked session is not widened.
    let mut revoked = Session::new(
        user.id,
        format!("hash-{}", Uuid::new_v4()),
        Utc::now() + Duration::hours(1),
    );
    revoked.sso_org_id = Some(org.id);
    storage.sessions().create(&revoked).await.unwrap();
    storage.sessions().revoke_session(revoked.id).await.unwrap();
    assert!(!widen(revoked.id, "totp").await);

    storage
        .organizations()
        .delete_organization(org.id)
        .await
        .unwrap();
    storage.users().delete(user.id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_privileged_account_is_an_owner_an_admin_a_global_role_or_a_console_role() {
    let Some(storage) = storage().await else {
        return;
    };
    let orgs = storage.organizations();
    let (plain, owner_id, seat_owner, seat_admin, console) = (
        user(&storage).await,
        user(&storage).await,
        user(&storage).await,
        user(&storage).await,
        user(&storage).await,
    );
    let org = org(&storage, owner_id.id).await;
    assert!(!orgs.is_privileged_account(plain.id).await.unwrap());
    // A plain member seat does not make one.
    orgs.add_member(&OrganizationMember::new(
        org.id,
        plain.id,
        MemberRole::Member,
    ))
    .await
    .unwrap();
    assert!(!orgs.is_privileged_account(plain.id).await.unwrap());

    assert!(
        orgs.is_privileged_account(owner_id.id).await.unwrap(),
        "owner_id"
    );
    for (account, role) in [
        (&seat_owner, MemberRole::Owner),
        (&seat_admin, MemberRole::Admin),
    ] {
        orgs.add_member(&OrganizationMember::new(org.id, account.id, role))
            .await
            .unwrap();
        assert!(
            orgs.is_privileged_account(account.id).await.unwrap(),
            "{role:?}"
        );
    }
    let mut staff = console.clone();
    staff.role = lullaby_common::UserRole::Admin;
    storage
        .users()
        .set_role(staff.id, staff.role)
        .await
        .unwrap();
    assert!(
        orgs.is_privileged_account(console.id).await.unwrap(),
        "console role"
    );

    orgs.delete_organization(org.id).await.unwrap();
    for account in [plain, owner_id, seat_owner, seat_admin, console] {
        storage.users().delete(account.id).await.unwrap();
    }
}

/// The stated side effect of a console role (console team roles design A.7): a `read_only` or
/// `support` holder is privileged for SSO JIT and linking, and staff in the domain-capture
/// listing, exactly like an Admin.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_only_or_support_holder_is_privileged_and_staff() {
    let Some(storage) = storage().await else {
        return;
    };
    let orgs = storage.organizations();
    let plain = user(&storage).await;
    let mut accounts = vec![(plain.clone(), false)];
    for role in [
        lullaby_common::UserRole::ReadOnly,
        lullaby_common::UserRole::Support,
    ] {
        let account = user(&storage).await;
        storage.users().set_role(account.id, role).await.unwrap();
        assert!(
            orgs.is_privileged_account(account.id).await.unwrap(),
            "{role:?}"
        );
        accounts.push((account, true));
    }
    assert!(!orgs.is_privileged_account(plain.id).await.unwrap());
    let listed = orgs
        .accounts_on_domains(&["example.invalid".to_string()])
        .await
        .unwrap();
    for (account, console) in &accounts {
        let row = listed
            .iter()
            .find(|(id, _, _)| *id == account.id)
            .expect("the account is listed");
        assert_eq!((row.1, row.2), (*console, *console), "{}", account.id);
    }
    for (account, _) in accounts {
        storage.users().delete(account.id).await.unwrap();
    }
}
