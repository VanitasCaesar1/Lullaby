//! DB-backed tests for the end of SSO links (enterprise SSO design §A.17, commit A19): every way an
//! e-mail address on a verified domain of organization O can leave an account (detach, merge,
//! console contact change) deletes the account's links in O and ends its sessions bound to O,
//! except for an account O manages; the account's own list of links.
//!
//! Skipped (each test returns at once) unless `LULLABY_TEST_DATABASE_URL` points at a database
//! whose name starts with `lullaby_test_`; with `LULLABY_REQUIRE_DB=1` a missing database fails.
//! Every row uses a fresh `@example.invalid` address or domain and is deleted at the end.

mod support;

use chrono::{Duration, Utc};
use lullaby_common::{
    Credential, CredentialType, DomainVerification, Organization, Session, User, VerificationMethod,
};
use lullaby_storage::{Contact, LinkedVia, SsoLink, Storage};
use uuid::Uuid;

struct Fx {
    storage: Storage,
    pool: sqlx::PgPool,
    tag: String,
    users: Vec<Uuid>,
    orgs: Vec<Uuid>,
}

async fn fx() -> Option<Fx> {
    let url = support::test_url()?;
    let storage = Storage::connect(&url, &lullaby_common::config::DatabaseConfig::default())
        .await
        .unwrap();
    let pool = sqlx::PgPool::connect(&url).await.unwrap();
    Some(Fx {
        storage,
        pool,
        tag: Uuid::new_v4().simple().to_string(),
        users: Vec::new(),
        orgs: Vec::new(),
    })
}

impl Fx {
    fn domain(&self, name: &str) -> String {
        format!("{name}-{}.example.invalid", self.tag)
    }

    async fn org(&mut self, name: &str, verified_domain: bool) -> Organization {
        let owner = Uuid::new_v4();
        let org = Organization::new(
            format!("{name} {}", self.tag),
            format!("{name}-{}", self.tag),
            owner,
        );
        self.storage
            .organizations()
            .create_organization(&org)
            .await
            .unwrap();
        if verified_domain {
            self.storage
                .organizations()
                .create_domain_verification(&DomainVerification {
                    id: Uuid::new_v4(),
                    organization_id: org.id,
                    domain: self.domain(name),
                    verification_method: VerificationMethod::DnsText,
                    verification_token: "t".into(),
                    verified: true,
                    verified_at: Some(Utc::now()),
                    created_at: Utc::now(),
                })
                .await
                .unwrap();
        }
        self.orgs.push(org.id);
        org
    }

    /// A user whose legacy address is `local@<org domain>`, with the e-mail credential too.
    async fn user_on(&mut self, local: &str, domain: &str) -> (User, Credential) {
        let address = format!("{local}-{}@{domain}", self.tag);
        let mut user = User::new(address.clone(), String::new());
        user.email_verified = true;
        self.storage.users().create(&user).await.unwrap();
        let now = Utc::now();
        let credential = Credential {
            id: Uuid::new_v4(),
            user_id: user.id,
            credential_type: CredentialType::Email,
            identifier: address.clone(),
            identifier_normalized: address.to_lowercase(),
            is_verified: true,
            verified_at: Some(now),
            is_primary: true,
            metadata: serde_json::json!({}),
            created_at: now,
            updated_at: now,
            detached_at: None,
        };
        self.storage
            .credentials()
            .create(&credential)
            .await
            .unwrap();
        self.users.push(user.id);
        (user, credential)
    }

    async fn link(&self, org: &Organization, user: &User) {
        let mut tx = self.storage.begin().await.unwrap();
        self.storage
            .sso_links()
            .insert_in(
                &mut tx,
                &SsoLink {
                    organization_id: org.id,
                    idp_key: "oidc|https://idp.example.test|client".into(),
                    subject: format!("sub-{}", user.id.simple()),
                    name_id_format: None,
                    user_id: user.id,
                    linked_at: Utc::now(),
                    linked_via: LinkedVia::Proof,
                },
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    async fn linked_orgs(&self, user: &User) -> Vec<Uuid> {
        let mut orgs: Vec<Uuid> = self
            .storage
            .sso_links()
            .list_for_user(user.id, None)
            .await
            .unwrap()
            .into_iter()
            .map(|l| l.organization_id)
            .collect();
        orgs.sort();
        orgs
    }

    /// A live session of `user` bound to `org`.
    async fn bound_session(&self, user: &User, org: Option<&Organization>) -> Session {
        let mut session = Session::new(
            user.id,
            format!("hash-{}", Uuid::new_v4()),
            Utc::now() + Duration::hours(1),
        );
        session.sso_org_id = org.map(|o| o.id);
        self.storage.sessions().create(&session).await.unwrap();
        session
    }

    async fn is_revoked(&self, session: &Session) -> bool {
        self.storage
            .sessions()
            .get(session.id)
            .await
            .unwrap()
            .unwrap()
            .is_revoked
    }

    async fn manage(&self, user: &User, org: &Organization) {
        sqlx::query("UPDATE users SET managed_by_org_id = $2 WHERE id = $1")
            .bind(user.id)
            .bind(org.id)
            .execute(&self.pool)
            .await
            .unwrap();
    }

    async fn cleanup(&self) {
        for user in &self.users {
            let _ = self.storage.users().delete(*user).await;
        }
        for org in &self.orgs {
            let _ = self.storage.organizations().delete_organization(*org).await;
        }
    }
}

fn sorted(mut ids: Vec<Uuid>) -> Vec<Uuid> {
    ids.sort();
    ids
}

#[tokio::test(flavor = "multi_thread")]
async fn detaching_an_org_domain_email_deletes_the_links_and_ends_the_bound_sessions() {
    let Some(mut fx) = fx().await else { return };
    let city = fx.org("city", true).await;
    let lake = fx.org("lake", true).await;
    let (user, credential) = fx.user_on("asha", &fx.domain("city")).await;
    fx.link(&city, &user).await;
    fx.link(&lake, &user).await;
    let in_city = fx.bound_session(&user, Some(&city)).await;
    let in_lake = fx.bound_session(&user, Some(&lake)).await;
    let own = fx.bound_session(&user, None).await;

    let unlinked = fx
        .storage
        .credentials()
        .detach(credential.id)
        .await
        .unwrap();
    assert_eq!(unlinked, vec![city.id]);
    // Only the organization that verified the address's domain: the other link stays.
    assert_eq!(fx.linked_orgs(&user).await, vec![lake.id]);
    assert!(fx.is_revoked(&in_city).await);
    assert!(!fx.is_revoked(&in_lake).await);
    assert!(!fx.is_revoked(&own).await);

    // Detached once: a second detach finds nothing and changes nothing.
    assert!(fx
        .storage
        .credentials()
        .detach(credential.id)
        .await
        .unwrap()
        .is_empty());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn detaching_an_address_outside_the_verified_domains_or_a_phone_deletes_nothing() {
    let Some(mut fx) = fx().await else { return };
    let city = fx.org("city", true).await;
    let (user, org_email) = fx.user_on("asha", &fx.domain("city")).await;
    fx.link(&city, &user).await;
    // A personal address and an unverified domain of another organization.
    let unverified = fx.org("draft", false).await;
    let _ = unverified;
    let now = Utc::now();
    let mut extras = Vec::new();
    for (kind, value) in [
        (
            CredentialType::Email,
            format!("personal-{}@example.invalid", fx.tag),
        ),
        (CredentialType::Email, format!("x@{}", fx.domain("draft"))),
        (
            CredentialType::Phone,
            format!(
                "+91{}",
                &fx.tag[..10].replace(|c: char| !c.is_ascii_digit(), "7")
            ),
        ),
    ] {
        let credential = Credential {
            id: Uuid::new_v4(),
            user_id: user.id,
            credential_type: kind,
            identifier: value.clone(),
            identifier_normalized: value.to_lowercase(),
            is_verified: true,
            verified_at: Some(now),
            is_primary: false,
            metadata: serde_json::json!({}),
            created_at: now,
            updated_at: now,
            detached_at: None,
        };
        fx.storage.credentials().create(&credential).await.unwrap();
        extras.push(credential);
    }
    for credential in &extras {
        assert!(fx
            .storage
            .credentials()
            .detach(credential.id)
            .await
            .unwrap()
            .is_empty());
    }
    assert_eq!(fx.linked_orgs(&user).await, vec![city.id]);
    // The org-domain address itself still ends it.
    assert_eq!(
        fx.storage.credentials().detach(org_email.id).await.unwrap(),
        vec![city.id]
    );
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_managed_account_keeps_its_links_when_its_address_goes() {
    let Some(mut fx) = fx().await else { return };
    let city = fx.org("city", true).await;
    let lake = fx.org("lake", true).await;
    let (user, credential) = fx.user_on("meera", &fx.domain("city")).await;
    fx.manage(&user, &city).await;
    fx.link(&city, &user).await;
    fx.link(&lake, &user).await;
    let session = fx.bound_session(&user, Some(&city)).await;

    assert!(fx
        .storage
        .credentials()
        .detach(credential.id)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        sorted(fx.linked_orgs(&user).await),
        sorted(vec![city.id, lake.id])
    );
    assert!(!fx.is_revoked(&session).await);

    // Managed by city only: an address on lake's domain still ends lake's link.
    let (other, lake_email) = fx.user_on("ravi", &fx.domain("lake")).await;
    fx.manage(&other, &city).await;
    fx.link(&lake, &other).await;
    assert_eq!(
        fx.storage
            .credentials()
            .detach(lake_email.id)
            .await
            .unwrap(),
        vec![lake.id]
    );
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn merging_an_account_away_deletes_the_donors_links_except_when_managed() {
    let Some(mut fx) = fx().await else { return };
    let city = fx.org("city", true).await;
    let (donor, _) = fx.user_on("donor", &fx.domain("city")).await;
    let (survivor, _) = fx
        .user_on("survivor", &format!("survivor-{}.example.invalid", fx.tag))
        .await;
    fx.link(&city, &donor).await;
    fx.link(&city, &survivor).await;
    let session = fx.bound_session(&donor, Some(&city)).await;

    let moved = fx
        .storage
        .credentials()
        .move_to_user(donor.id, survivor.id)
        .await
        .unwrap();
    assert_eq!(moved.moved, 1);
    assert_eq!(moved.unlinked_organizations, vec![city.id]);
    assert!(fx.linked_orgs(&donor).await.is_empty());
    assert!(fx.is_revoked(&session).await);
    // The survivor's own link is not the donor's to end.
    assert_eq!(fx.linked_orgs(&survivor).await, vec![city.id]);

    // A managed donor keeps its link.
    let (managed, _) = fx.user_on("managed", &fx.domain("city")).await;
    fx.manage(&managed, &city).await;
    fx.link(&city, &managed).await;
    let moved = fx
        .storage
        .credentials()
        .move_to_user(managed.id, survivor.id)
        .await
        .unwrap();
    assert_eq!(moved.moved, 1);
    assert!(moved.unlinked_organizations.is_empty());
    assert_eq!(fx.linked_orgs(&managed).await, vec![city.id]);
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_console_changing_an_email_deletes_the_links_on_the_old_address() {
    let Some(mut fx) = fx().await else { return };
    let city = fx.org("city", true).await;
    let (user, _) = fx.user_on("asha", &fx.domain("city")).await;
    fx.link(&city, &user).await;
    let session = fx.bound_session(&user, Some(&city)).await;
    let admin = fx.storage.user_admin();

    // A phone change leaves the e-mail, and so the link, alone.
    let number = format!(
        "+9198{}",
        &fx.tag[..8].replace(|c: char| !c.is_ascii_digit(), "5")
    );
    assert_eq!(
        admin
            .change_contact_unlinking(user.id, Contact::Phone, Some(&number))
            .await
            .unwrap(),
        Some(Vec::new())
    );
    assert_eq!(fx.linked_orgs(&user).await, vec![city.id]);

    let new_address = format!("personal-{}@example.invalid", fx.tag);
    assert_eq!(
        admin
            .change_contact_unlinking(user.id, Contact::Email, Some(&new_address))
            .await
            .unwrap(),
        Some(vec![city.id])
    );
    assert!(fx.linked_orgs(&user).await.is_empty());
    assert!(fx.is_revoked(&session).await);
    // The same call for a user that does not exist is `None`.
    assert_eq!(
        admin
            .change_contact_unlinking(
                Uuid::new_v4(),
                Contact::Email,
                Some("nobody@example.invalid")
            )
            .await
            .unwrap(),
        None
    );

    // A managed account keeps its link through the same change.
    let (managed, _) = fx.user_on("managed", &fx.domain("city")).await;
    fx.manage(&managed, &city).await;
    fx.link(&city, &managed).await;
    let new_address = format!("managed-{}@example.invalid", fx.tag);
    assert_eq!(
        admin
            .change_contact_unlinking(managed.id, Contact::Email, Some(&new_address))
            .await
            .unwrap(),
        Some(Vec::new())
    );
    assert_eq!(fx.linked_orgs(&managed).await, vec![city.id]);
    // The plain `change_contact` is the same change that only says whether the user existed.
    assert!(admin
        .change_contact(
            managed.id,
            Contact::Email,
            Some(&format!("again-{}@example.invalid", fx.tag))
        )
        .await
        .unwrap());
    fx.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_of_links_names_the_organization_and_can_be_limited_to_one() {
    let Some(mut fx) = fx().await else { return };
    let city = fx.org("city", false).await;
    let lake = fx.org("lake", false).await;
    let (user, _) = fx.user_on("asha", &fx.domain("city")).await;
    let (other, _) = fx.user_on("ravi", &fx.domain("city")).await;
    fx.link(&city, &user).await;
    fx.link(&lake, &user).await;
    fx.link(&city, &other).await;

    let all = fx
        .storage
        .sso_links()
        .list_for_user(user.id, None)
        .await
        .unwrap();
    assert_eq!(
        sorted(all.iter().map(|l| l.organization_id).collect()),
        sorted(vec![city.id, lake.id])
    );
    let named = all.iter().find(|l| l.organization_id == city.id).unwrap();
    assert_eq!(named.organization_name, city.name);
    assert_eq!(named.linked_via, LinkedVia::Proof);
    let only = fx
        .storage
        .sso_links()
        .list_for_user(user.id, Some(lake.id))
        .await
        .unwrap();
    assert_eq!(only.len(), 1);
    assert_eq!(only[0].organization_id, lake.id);

    // The holder's removal: this account's link only, and the bound sessions of that org.
    let session = fx.bound_session(&user, Some(&city)).await;
    let mut tx = fx.storage.begin().await.unwrap();
    assert_eq!(
        fx.storage
            .sso_links()
            .delete_for_user_org_in(&mut tx, user.id, city.id)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        fx.storage
            .sso_links()
            .delete_for_user_org_in(&mut tx, user.id, city.id)
            .await
            .unwrap(),
        0
    );
    tx.commit().await.unwrap();
    assert_eq!(fx.linked_orgs(&user).await, vec![lake.id]);
    assert_eq!(fx.linked_orgs(&other).await, vec![city.id]);
    assert!(fx.is_revoked(&session).await);
    fx.cleanup().await;
}
