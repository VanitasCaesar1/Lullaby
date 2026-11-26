//! DB-backed tests for the SSO connection drafts (enterprise SSO design, Phase B, commit B1,
//! migration 071): versions never repeat, a write checks the version it read, `enterprise_started_at`
//! is set by the first write, publishing is all-or-nothing, removal keeps the versions, and the
//! narrow profile writer neither undoes an approval nor changes a locked slug.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.

mod support;

use std::sync::Arc;

use chrono::Utc;
use lullaby_common::{OidcClaimMapping, OidcConfig, Organization, OrganizationSettings, SsoConfig};
use lullaby_storage::organizations::ProfileUpdate;
use lullaby_storage::{DiscardOutcome, DraftStatus, SaveOutcome, Storage, SubmitOutcome};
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

fn oidc(client_id: &str) -> SsoConfig {
    SsoConfig::Oidc(OidcConfig {
        issuer: "https://idp.example.invalid".into(),
        client_id: client_id.into(),
        client_secret: "a-client-secret".into(),
        authorization_endpoint: None,
        token_endpoint: None,
        userinfo_endpoint: None,
        jwks_uri: None,
        scopes: vec!["openid".into()],
        claim_mapping: OidcClaimMapping::default(),
        idp_enforces_mfa: false,
    })
}

fn client_id(config: &SsoConfig) -> &str {
    match config {
        SsoConfig::Oidc(c) => &c.client_id,
        other => panic!("{other:?}"),
    }
}

/// An organization with no SSO at all.
async fn org(storage: &Storage) -> Organization {
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(
        format!("Drafts {tag}"),
        format!("drafts-{tag}"),
        Uuid::new_v4(),
    );
    storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    org
}

async fn drop_org(storage: &Storage, org: &Organization) {
    let _ = storage.organizations().delete_organization(org.id).await;
}

fn saved(outcome: SaveOutcome) -> i64 {
    match outcome {
        SaveOutcome::Saved(v) => v,
        other => panic!("expected a saved draft, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_checks_the_version_it_read_and_versions_never_repeat() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let drafts = storage.sso_drafts();
    let actor = Some(Uuid::new_v4());

    assert!(drafts.get(org.id).await.unwrap().is_none());
    // The first write reads no draft.
    let v1 = saved(
        drafts
            .save(org.id, None, &oidc("one"), actor)
            .await
            .unwrap(),
    );
    // A second writer that also read none lost: nothing changed.
    assert_eq!(
        drafts
            .save(org.id, None, &oidc("late"), actor)
            .await
            .unwrap(),
        SaveOutcome::Stale
    );
    assert_eq!(
        client_id(&drafts.get(org.id).await.unwrap().unwrap().config),
        "one"
    );
    // A write that read a version other than the stored one lost too.
    assert_eq!(
        drafts
            .save(org.id, Some(v1 + 5), &oidc("x"), actor)
            .await
            .unwrap(),
        SaveOutcome::Stale
    );
    // A write of the current version wins and gets a new one; the base stays what it was.
    let v2 = saved(
        drafts
            .save(org.id, Some(v1), &oidc("two"), actor)
            .await
            .unwrap(),
    );
    assert!(v2 > v1);
    let draft = drafts.get(org.id).await.unwrap().unwrap();
    assert_eq!((draft.version, draft.base_version), (v2, 0));
    assert_eq!(client_id(&draft.config), "two");

    // A refused write does not use up a version: the next is one more than the last written.
    assert_eq!(
        storage
            .organizations()
            .sso_versions(org.id)
            .await
            .unwrap()
            .unwrap()
            .version_seq,
        v2
    );

    // Discard and start again: the number goes on, it does not come back.
    assert_eq!(
        drafts.discard(org.id, v1).await.unwrap(),
        DiscardOutcome::Stale
    );
    assert_eq!(
        drafts.discard(org.id, v2).await.unwrap(),
        DiscardOutcome::Deleted
    );
    assert_eq!(
        drafts.discard(org.id, v2).await.unwrap(),
        DiscardOutcome::NoDraft
    );
    let v3 = saved(
        drafts
            .save(org.id, None, &oidc("three"), actor)
            .await
            .unwrap(),
    );
    assert!(v3 > v2, "{v3} must come after {v2}");

    assert_eq!(
        drafts
            .save(Uuid::new_v4(), None, &oidc("x"), actor)
            .await
            .unwrap(),
        SaveOutcome::NoOrganization
    );
    drop_org(&storage, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn of_two_writers_that_read_the_same_draft_one_wins() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let v1 = saved(
        storage
            .sso_drafts()
            .save(org.id, None, &oidc("base"), Some(Uuid::new_v4()))
            .await
            .unwrap(),
    );
    let barrier = Arc::new(Barrier::new(2));
    let mut tasks = Vec::new();
    for name in ["a", "b"] {
        let (storage, barrier, org_id) = (storage.clone(), Arc::clone(&barrier), org.id);
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            storage
                .sso_drafts()
                .save(org_id, Some(v1), &oidc(name), Some(Uuid::new_v4()))
                .await
                .unwrap()
        }));
    }
    let mut outcomes: Vec<SaveOutcome> = Vec::new();
    for task in tasks {
        outcomes.push(task.await.unwrap());
    }
    let wins = outcomes
        .iter()
        .filter(|o| matches!(o, SaveOutcome::Saved(_)))
        .count();
    assert_eq!(wins, 1, "{outcomes:?}");
    assert!(outcomes.contains(&SaveOutcome::Stale), "{outcomes:?}");
    drop_org(&storage, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_draft_write_starts_the_enterprise_clock_once() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    assert!(storage
        .organizations()
        .enterprise_started_at(org.id)
        .await
        .unwrap()
        .is_none());
    let v = saved(
        storage
            .sso_drafts()
            .save(org.id, None, &oidc("one"), Some(Uuid::new_v4()))
            .await
            .unwrap(),
    );
    let started = storage
        .organizations()
        .enterprise_started_at(org.id)
        .await
        .unwrap()
        .expect("set by the first write");
    saved(
        storage
            .sso_drafts()
            .save(org.id, Some(v), &oidc("two"), Some(Uuid::new_v4()))
            .await
            .unwrap(),
    );
    assert_eq!(
        storage
            .organizations()
            .enterprise_started_at(org.id)
            .await
            .unwrap(),
        Some(started),
        "the second write leaves it"
    );
    // A refused write (stale) does not start anything on a fresh organization either.
    let other = self::org(&storage).await;
    assert_eq!(
        storage
            .sso_drafts()
            .save(other.id, Some(7), &oidc("x"), Some(Uuid::new_v4()))
            .await
            .unwrap(),
        SaveOutcome::Stale
    );
    assert!(storage
        .organizations()
        .enterprise_started_at(other.id)
        .await
        .unwrap()
        .is_none());
    drop_org(&storage, &org).await;
    drop_org(&storage, &other).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn publishing_is_all_or_nothing_and_a_draft_never_goes_live_by_itself() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let approver = Uuid::new_v4();
    let v1 = saved(
        storage
            .sso_drafts()
            .save(org.id, None, &oidc("first"), Some(approver))
            .await
            .unwrap(),
    );

    // The draft is not live: the organization has no connection.
    let read = storage
        .organizations()
        .get_organization(org.id)
        .await
        .unwrap()
        .unwrap();
    assert!(read.sso_config.is_none());

    // A draft that is no longer the stored one does not publish, and nothing is half done.
    let stale = storage.sso_drafts().get(org.id).await.unwrap().unwrap();
    let v2 = saved(
        storage
            .sso_drafts()
            .save(org.id, Some(v1), &oidc("second"), Some(approver))
            .await
            .unwrap(),
    );
    let mut tx = storage.begin().await.unwrap();
    assert!(!storage
        .organizations()
        .publish_draft_in(&mut tx, &stale, approver)
        .await
        .unwrap());
    drop(tx);
    let read = storage
        .organizations()
        .get_organization(org.id)
        .await
        .unwrap()
        .unwrap();
    assert!(read.sso_config.is_none());
    assert!(storage.sso_drafts().get(org.id).await.unwrap().is_some());

    // The current one does: live, versioned, approved, and the draft is gone.
    let current = storage.sso_drafts().get(org.id).await.unwrap().unwrap();
    let mut tx = storage.begin().await.unwrap();
    assert!(storage
        .organizations()
        .publish_draft_in(&mut tx, &current, approver)
        .await
        .unwrap());
    tx.commit().await.unwrap();
    let read = storage
        .organizations()
        .get_organization(org.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client_id(read.sso_config.as_ref().unwrap()), "second");
    assert!(storage.sso_drafts().get(org.id).await.unwrap().is_none());
    let versions = storage
        .organizations()
        .sso_versions(org.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(versions.config_version, v2);
    assert_eq!(versions.approved_by, Some(approver));
    assert!(versions.approved_at.is_some());

    // The next draft is based on the live version, and a base that moved cannot publish.
    let v3 = saved(
        storage
            .sso_drafts()
            .save(org.id, None, &oidc("third"), Some(approver))
            .await
            .unwrap(),
    );
    let next = storage.sso_drafts().get(org.id).await.unwrap().unwrap();
    assert_eq!((next.version, next.base_version), (v3, v2));
    sqlx::query(
        "UPDATE organizations SET sso_config_version = sso_config_version + 1 WHERE id = $1",
    )
    .bind(org.id)
    .execute(
        &sqlx::PgPool::connect(&support::test_url().unwrap())
            .await
            .unwrap(),
    )
    .await
    .unwrap();
    let mut tx = storage.begin().await.unwrap();
    assert!(!storage
        .organizations()
        .publish_draft_in(&mut tx, &next, approver)
        .await
        .unwrap());
    drop(tx);
    drop_org(&storage, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn removal_ends_the_connection_and_the_draft_but_keeps_the_versions() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let who = Uuid::new_v4();
    let v1 = saved(
        storage
            .sso_drafts()
            .save(org.id, None, &oidc("live"), Some(who))
            .await
            .unwrap(),
    );
    let draft = storage.sso_drafts().get(org.id).await.unwrap().unwrap();
    let mut tx = storage.begin().await.unwrap();
    assert!(storage
        .organizations()
        .publish_draft_in(&mut tx, &draft, who)
        .await
        .unwrap());
    tx.commit().await.unwrap();
    let v2 = saved(
        storage
            .sso_drafts()
            .save(org.id, None, &oidc("pending"), Some(who))
            .await
            .unwrap(),
    );

    let mut tx = storage.begin().await.unwrap();
    storage
        .organizations()
        .remove_live_in(&mut tx, org.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let read = storage
        .organizations()
        .get_organization(org.id)
        .await
        .unwrap()
        .unwrap();
    assert!(read.sso_config.is_none());
    assert!(storage.sso_drafts().get(org.id).await.unwrap().is_none());
    let versions = storage
        .organizations()
        .sso_versions(org.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((versions.config_version, versions.version_seq), (v1, v2));
    // A new connection after removal gets a version no earlier one had.
    let v3 = saved(
        storage
            .sso_drafts()
            .save(org.id, None, &oidc("again"), Some(who))
            .await
            .unwrap(),
    );
    assert!(v3 > v2);
    drop_org(&storage, &org).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_profile_writer_leaves_the_connection_alone_and_locks_the_slug() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let store = storage.organizations();
    let settings = OrganizationSettings {
        enforce_sso: false,
        ..OrganizationSettings::default()
    };

    // A rename that read the organization before an approval does not undo the approval.
    let stale_read = store.get_organization(org.id).await.unwrap().unwrap();
    let who = Uuid::new_v4();
    saved(
        storage
            .sso_drafts()
            .save(org.id, None, &oidc("approved"), Some(who))
            .await
            .unwrap(),
    );
    let draft = storage.sso_drafts().get(org.id).await.unwrap().unwrap();
    let mut tx = storage.begin().await.unwrap();
    assert!(store.publish_draft_in(&mut tx, &draft, who).await.unwrap());
    tx.commit().await.unwrap();
    let renamed = format!("{} renamed", stale_read.name);
    assert_eq!(
        store
            .update_profile_and_settings(org.id, &renamed, &stale_read.slug, &settings, Utc::now())
            .await
            .unwrap(),
        ProfileUpdate::Updated
    );
    let read = store.get_organization(org.id).await.unwrap().unwrap();
    assert_eq!(read.name, renamed);
    assert_eq!(client_id(read.sso_config.as_ref().unwrap()), "approved");

    // With a live connection, or with only a draft, a new slug is refused and a same one is not.
    assert_eq!(
        store
            .update_profile_and_settings(org.id, &renamed, "another-slug-x", &settings, Utc::now())
            .await
            .unwrap(),
        ProfileUpdate::SlugLocked
    );
    assert_eq!(
        store.get_organization(org.id).await.unwrap().unwrap().slug,
        read.slug
    );
    let bare = self::org(&storage).await;
    saved(
        storage
            .sso_drafts()
            .save(bare.id, None, &oidc("draft-only"), Some(who))
            .await
            .unwrap(),
    );
    assert_eq!(
        store
            .update_profile_and_settings(
                bare.id,
                &bare.name,
                "another-slug-y",
                &settings,
                Utc::now()
            )
            .await
            .unwrap(),
        ProfileUpdate::SlugLocked
    );
    // Without either it changes.
    let free = self::org(&storage).await;
    let new_slug = format!("{}-b", free.slug);
    assert_eq!(
        store
            .update_profile_and_settings(free.id, &free.name, &new_slug, &settings, Utc::now())
            .await
            .unwrap(),
        ProfileUpdate::Updated
    );
    assert_eq!(
        store
            .update_profile_and_settings(Uuid::new_v4(), "x", "nobody-here", &settings, Utc::now())
            .await
            .unwrap(),
        ProfileUpdate::NotFound
    );
    for o in [&org, &bare, &free] {
        drop_org(&storage, o).await;
    }
}

/// Migration 073: a submit freezes the version and keeps its first submitter; any later write is a
/// new version back in `editing`; a stale version and a missing draft are told apart.
#[tokio::test(flavor = "multi_thread")]
async fn a_submit_freezes_the_version_and_a_later_write_returns_the_draft_to_editing() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let drafts = storage.sso_drafts();
    let (first, second) = (Some(Uuid::new_v4()), Some(Uuid::new_v4()));
    assert_eq!(
        drafts.submit(org.id, 1, first).await.unwrap(),
        SubmitOutcome::NoDraft
    );
    let v1 = saved(drafts.save(org.id, None, &oidc("a"), first).await.unwrap());
    let fresh = drafts.get(org.id).await.unwrap().unwrap();
    assert_eq!(fresh.status, DraftStatus::Editing);
    assert!(fresh.submitted_by.is_none() && fresh.submitted_at.is_none());

    assert_eq!(
        drafts.submit(org.id, v1 + 1, first).await.unwrap(),
        SubmitOutcome::Stale
    );
    assert_eq!(
        drafts.submit(org.id, v1, first).await.unwrap(),
        SubmitOutcome::Submitted
    );
    // Asking again keeps the first asker and time.
    let at = drafts.get(org.id).await.unwrap().unwrap().submitted_at;
    assert_eq!(
        drafts.submit(org.id, v1, second).await.unwrap(),
        SubmitOutcome::Submitted
    );
    let got = drafts.get(org.id).await.unwrap().unwrap();
    assert_eq!(
        (got.version, got.status, got.submitted_by, got.submitted_at),
        (v1, DraftStatus::Submitted, first, at)
    );

    let v2 = saved(
        drafts
            .save(org.id, Some(v1), &oidc("b"), second)
            .await
            .unwrap(),
    );
    assert!(v2 > v1);
    let got = drafts.get(org.id).await.unwrap().unwrap();
    assert_eq!(got.status, DraftStatus::Editing);
    assert!(got.submitted_by.is_none() && got.submitted_at.is_none());
    drop_org(&storage, &org).await;
}

/// Phase D, D2: a setup-link actor has no user id, so a draft it writes or submits leaves every
/// user column `NULL`, and a link id never lands in one.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_actors_draft_save_and_submit_write_null_user_columns() {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let drafts = storage.sso_drafts();
    let v1 = saved(
        drafts
            .save(org.id, None, &oidc("link"), None)
            .await
            .unwrap(),
    );
    let draft = drafts.get(org.id).await.unwrap().unwrap();
    assert_eq!((draft.created_by, draft.updated_by), (None, None));

    assert_eq!(
        drafts.submit(org.id, v1, None).await.unwrap(),
        SubmitOutcome::Submitted
    );
    let draft = drafts.get(org.id).await.unwrap().unwrap();
    assert_eq!(draft.status, DraftStatus::Submitted);
    assert_eq!(draft.submitted_by, None);
    assert!(draft.submitted_at.is_some());

    // An owner's later edit sets the user columns it should, and a link's edit after it clears
    // `updated_by` (the owner is not the last writer any more) and leaves `created_by`.
    let owner = Uuid::new_v4();
    let v2 = saved(
        drafts
            .save(org.id, Some(v1), &oidc("owner"), Some(owner))
            .await
            .unwrap(),
    );
    let draft = drafts.get(org.id).await.unwrap().unwrap();
    assert_eq!((draft.created_by, draft.updated_by), (None, Some(owner)));
    saved(
        drafts
            .save(org.id, Some(v2), &oidc("link-again"), None)
            .await
            .unwrap(),
    );
    let draft = drafts.get(org.id).await.unwrap().unwrap();
    assert_eq!((draft.created_by, draft.updated_by), (None, None));
    drop_org(&storage, &org).await;
}

/// Phase D, D7 (migration 086): a link's save and submit name the link in `via_setup_link`, an
/// owner's save clears it, and a link may discard only a draft that is still `editing`.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_names_itself_on_a_draft_and_an_owners_save_clears_it_and_discard_editing_spares_a_submitted_one(
) {
    let Some(storage) = storage().await else {
        return;
    };
    let org = org(&storage).await;
    let drafts = storage.sso_drafts();
    let link = Uuid::new_v4();
    let owner = Uuid::new_v4();

    let v1 = saved(
        drafts
            .save_via(org.id, None, &oidc("link"), None, Some(link))
            .await
            .unwrap(),
    );
    let d = drafts.get(org.id).await.unwrap().unwrap();
    assert_eq!(d.via_setup_link, Some(link));
    assert_eq!((d.created_by, d.updated_by), (None, None));

    // A link's submit keeps the user column NULL and the link named.
    assert_eq!(
        drafts
            .submit_via(org.id, v1, None, Some(link))
            .await
            .unwrap(),
        SubmitOutcome::Submitted
    );
    let d = drafts.get(org.id).await.unwrap().unwrap();
    assert_eq!(
        (d.status, d.submitted_by, d.via_setup_link),
        (DraftStatus::Submitted, None, Some(link))
    );

    // A submitted draft is not discarded by `discard_editing`; the answer says why.
    assert_eq!(
        drafts.discard_editing(org.id, v1).await.unwrap(),
        DiscardOutcome::NotEditing
    );
    assert!(drafts.get(org.id).await.unwrap().is_some());
    // A stale version and a missing draft are told apart from it.
    assert_eq!(
        drafts.discard_editing(org.id, v1 + 9).await.unwrap(),
        DiscardOutcome::Stale
    );

    // An owner's save clears the provenance (and sets the user columns it should).
    let v2 = saved(
        drafts
            .save(org.id, Some(v1), &oidc("owner"), Some(owner))
            .await
            .unwrap(),
    );
    let d = drafts.get(org.id).await.unwrap().unwrap();
    assert_eq!(
        (d.via_setup_link, d.updated_by, d.status),
        (None, Some(owner), DraftStatus::Editing)
    );

    // An editing draft is discarded.
    assert_eq!(
        drafts.discard_editing(org.id, v2).await.unwrap(),
        DiscardOutcome::Deleted
    );
    assert_eq!(
        drafts.discard_editing(org.id, v2).await.unwrap(),
        DiscardOutcome::NoDraft
    );
    drop_org(&storage, &org).await;
}
