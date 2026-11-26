//! E3b: `POST`, `PUT` and `DELETE /Users`, in process on a database and a real Redis (see
//! `middleware_tests`): uniqueness, the email matching rules, what an authoritative directory
//! creates and what an observing one only records, and what SCIM never touches.

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use lullaby_common::{User, UserStatus};
use serde_json::{json, Value};
use uuid::Uuid;

use super::middleware_tests::{assert_scim_error, fx, get, ip, Fx};
use crate::test_support::{send, TestResponse};

pub(super) async fn pool() -> sqlx::PgPool {
    sqlx::PgPool::connect(&crate::test_support::test_database_url().unwrap())
        .await
        .unwrap()
}

impl Fx {
    /// The organization's domain (a verified domain is unique across organizations).
    pub(super) fn domain(&self) -> String {
        format!("h{}.example.invalid", self.org.id.simple())
    }

    pub(super) fn email(&self, local: &str) -> String {
        format!("{local}-{}@{}", Uuid::new_v4().simple(), self.domain())
    }

    /// The organization's one approved domain, as an owner's approval leaves it.
    pub(super) async fn approve_domain(&self) {
        sqlx::query(
            "INSERT INTO domain_verifications \
                 (organization_id, domain, verification_method, verification_token, verified, \
                  verified_at, approved_at) \
             VALUES ($1, $2, 'dns', 'tok', TRUE, NOW(), NOW())",
        )
        .bind(self.org.id)
        .bind(self.domain())
        .execute(&pool().await)
        .await
        .unwrap();
    }

    pub(super) async fn set_state(&self, state: &str) {
        sqlx::query("UPDATE scim_directories SET state = $2 WHERE id = $1")
            .bind(self.dir.id)
            .bind(state)
            .execute(&pool().await)
            .await
            .unwrap();
    }

    pub(super) async fn write(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> TestResponse {
        let mut b = Request::builder()
            .method(method)
            .uri(format!("/scim/v2/{}{path}", self.dir.id))
            .header("x-real-ip", ip())
            .header(header::AUTHORIZATION, format!("Bearer {}", self.token));
        let body = match body {
            Some(v) => {
                b = b.header(header::CONTENT_TYPE, "application/scim+json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        send(&self.app, b.body(body).unwrap()).await
    }

    pub(super) async fn post_user(&self, doc: Value) -> TestResponse {
        self.write(Method::POST, "/Users", Some(doc)).await
    }

    pub(super) async fn queue_rows(&self) -> i64 {
        self.state
            .storage
            .scim()
            .pending_count(self.dir.id)
            .await
            .unwrap()
    }

    pub(super) async fn row(&self, id: &str) -> lullaby_storage::scim::ScimUser {
        self.state
            .storage
            .scim()
            .user(self.dir.id, Uuid::parse_str(id).unwrap())
            .await
            .unwrap()
            .unwrap()
    }

    pub(super) async fn account(&self, address: &str, verified: bool) -> User {
        let mut user = User::new(address.to_string(), String::new());
        user.email_verified = verified;
        user.status = UserStatus::Active;
        self.state.storage.users().create(&user).await.unwrap();
        user
    }
}

fn doc(user_name: &str, work: Option<&str>) -> Value {
    let mut d = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": user_name,
        "name": {"givenName": "Asha", "familyName": "Rao"},
        "active": true,
    });
    if let Some(w) = work {
        d["emails"] = json!([{"type": "work", "value": w, "primary": true}]);
    }
    d
}

#[tokio::test(flavor = "multi_thread")]
async fn a_duplicate_user_name_or_external_id_is_409_uniqueness() {
    let Some(f) = fx().await else { return };
    let mut first = doc("dup@x.in", None);
    first["externalId"] = json!("ext-1");
    let res = f.post_user(first).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert!(res.headers.get(header::LOCATION).is_some());
    assert!(res.content_type().starts_with("application/scim+json"));

    // userName is unique case-insensitively.
    let res = f.post_user(doc("DUP@X.IN", None)).await;
    assert_scim_error(&res, StatusCode::CONFLICT);
    assert_eq!(res.json()["scimType"], "uniqueness");
    let mut other = doc("other@x.in", None);
    other["externalId"] = json!("ext-1");
    let res = f.post_user(other).await;
    assert_scim_error(&res, StatusCode::CONFLICT);
    assert_eq!(res.json()["scimType"], "uniqueness");
    // A malformed body is a 400, not a 500.
    let res = f.post_user(json!({"userName": ""})).await;
    assert_scim_error(&res, StatusCode::BAD_REQUEST);
    assert_eq!(res.json()["scimType"], "invalidValue");
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_outside_the_approved_domains_is_unlinked_for_good() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    f.set_state("authoritative").await;
    // The directory is authoritative; the address is still outside the approved domain.
    let address = format!(
        "outsider-{}@elsewhere.example.invalid",
        Uuid::new_v4().simple()
    );
    let res = f.post_user(doc("outsider", Some(&address))).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let id = res.json()["id"].as_str().unwrap().to_string();
    let row = f.row(&id).await;
    assert_eq!((row.link_state.as_str(), row.user_id), ("unlinked", None));
    // No account was made for that address, and a PUT with another outside address keeps it so.
    assert!(f
        .state
        .storage
        .credentials()
        .find_accounts_by_email(&address)
        .await
        .unwrap()
        .is_empty());
    let other = format!(
        "moved-{}@elsewhere.example.invalid",
        Uuid::new_v4().simple()
    );
    let res = f
        .write(
            Method::PUT,
            &format!("/Users/{id}"),
            Some(doc("outsider", Some(&other))),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(f.row(&id).await.link_state, "unlinked");
    // And a user with no address at all is the same.
    let res = f.post_user(doc("no-address", None)).await;
    assert_eq!(
        f.row(res.json()["id"].as_str().unwrap()).await.link_state,
        "unlinked"
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_verified_match_is_pending_link_and_an_unverified_or_ambiguous_one_is_conflict() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    f.set_state("authoritative").await;
    let verified = f.account(&f.email("known"), true).await;
    let unverified = f.account(&f.email("unproven"), false).await;

    let res = f.post_user(doc("known", Some(&verified.email))).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let row = f.row(res.json()["id"].as_str().unwrap()).await;
    // Nothing is linked: the person proves the account at their first sign-in.
    assert_eq!(
        (row.link_state.as_str(), row.user_id),
        ("pending_link", None)
    );
    let account = f
        .state
        .storage
        .users()
        .get(verified.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(account.email, verified.email, "the account is untouched");
    assert_eq!(
        f.state
            .storage
            .users()
            .managed_by_org(verified.id)
            .await
            .unwrap(),
        None
    );

    let res = f.post_user(doc("unproven", Some(&unverified.email))).await;
    assert_eq!(
        f.row(res.json()["id"].as_str().unwrap()).await.link_state,
        "conflict"
    );

    // Two accounts hold one address (one verified, one not): ambiguous, so a conflict.
    let shared = f.email("shared");
    f.account(&shared, true).await;
    let twin = User::new(
        format!("twin-{}@example.invalid", Uuid::new_v4().simple()),
        String::new(),
    );
    f.state.storage.users().create(&twin).await.unwrap();
    sqlx::query("INSERT INTO user_credentials (id, user_id, credential_type, identifier, identifier_normalized, is_verified, is_primary) VALUES ($1, $2, 'email', $3, $3, FALSE, FALSE)")
        .bind(Uuid::new_v4()).bind(twin.id).bind(&shared).execute(&pool().await).await.unwrap();
    let res = f.post_user(doc("shared", Some(&shared))).await;
    assert_eq!(
        f.row(res.json()["id"].as_str().unwrap()).await.link_state,
        "conflict"
    );
    // A conflict creates nothing and holds nothing.
    assert_eq!(
        f.queue_rows().await,
        3,
        "authoritative: each POST queued the worker once"
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_match_creates_a_managed_account_when_authoritative_and_only_records_when_observing() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;

    // Observing: stored `pending_create`, no account, no queue row.
    let address = f.email("observed");
    let res = f.post_user(doc("observed", Some(&address))).await;
    assert_eq!(res.status, StatusCode::CREATED);
    let row = f.row(res.json()["id"].as_str().unwrap()).await;
    assert_eq!(
        (row.link_state.as_str(), row.user_id),
        ("pending_create", None)
    );
    assert!(f
        .state
        .storage
        .credentials()
        .find_accounts_by_email(&address)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(f.queue_rows().await, 0);

    // Authoritative: a managed account with an unverified email credential, and one queue row.
    f.set_state("authoritative").await;
    let address = f.email("created");
    let res = f.post_user(doc("created", Some(&address))).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let row = f.row(res.json()["id"].as_str().unwrap()).await;
    assert_eq!(row.link_state, "created");
    let account_id = row.user_id.expect("an account was created");
    assert_eq!(
        f.state
            .storage
            .users()
            .managed_by_org(account_id)
            .await
            .unwrap(),
        Some(f.org.id)
    );
    let cred = f
        .state
        .storage
        .credentials()
        .find_accounts_by_email(&address)
        .await
        .unwrap();
    assert_eq!(cred.len(), 1);
    assert!(
        !cred[0].verified,
        "the IdP's claim does not verify the address"
    );
    assert!(cred[0].via_credential, "found through an email credential");
    assert_eq!(f.queue_rows().await, 1);
    // No seat yet: the worker makes seats (E7b).
    assert!(f
        .state
        .storage
        .organizations()
        .get_member(f.org.id, account_id)
        .await
        .unwrap()
        .is_none());
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_number_never_links() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    f.set_state("authoritative").await;
    let phone = format!("+9198{}", &Uuid::new_v4().as_u128().to_string()[..8]);
    let mut owner = User::new(
        format!("phone-{}@example.invalid", Uuid::new_v4().simple()),
        String::new(),
    );
    owner.phone = Some(phone.clone());
    owner.phone_verified = true;
    f.state.storage.users().create(&owner).await.unwrap();
    let mut d = doc("phoned", None);
    d["phoneNumbers"] = json!([{"type": "work", "value": phone}]);
    let res = f.post_user(d).await;
    assert_eq!(res.status, StatusCode::CREATED);
    let row = f.row(res.json()["id"].as_str().unwrap()).await;
    assert_eq!((row.link_state.as_str(), row.user_id), ("unlinked", None));
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn scim_never_edits_a_held_accounts_credentials_or_moves_it_to_another_account() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    f.set_state("authoritative").await;
    let address = f.email("holder");
    let res = f.post_user(doc("holder", Some(&address))).await;
    let id = res.json()["id"].as_str().unwrap().to_string();
    let held = f.row(&id).await.user_id.unwrap();
    let rival = f.account(&f.email("rival"), true).await;
    let before = sqlx::query_as::<_, (String, bool)>(
        "SELECT identifier_normalized, is_verified FROM user_credentials WHERE user_id = $1",
    )
    .bind(held)
    .fetch_all(&pool().await)
    .await
    .unwrap();

    // The IdP changes the person's address to a verified account's, and renames them.
    let mut changed = doc("holder-renamed", Some(&rival.email));
    changed["displayName"] = json!("New Name");
    let res = f
        .write(Method::PUT, &format!("/Users/{id}"), Some(changed))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let row = f.row(&id).await;
    assert_eq!(
        row.user_id,
        Some(held),
        "a PUT cannot move the directory user to another account"
    );
    assert_eq!(row.link_state, "created");
    assert_eq!(row.work_email.as_deref(), Some(rival.email.as_str()));
    let after = sqlx::query_as::<_, (String, bool)>(
        "SELECT identifier_normalized, is_verified FROM user_credentials WHERE user_id = $1",
    )
    .bind(held)
    .fetch_all(&pool().await)
    .await
    .unwrap();
    assert_eq!(
        before, after,
        "the account's credentials are not SCIM's to edit"
    );
    let account = f.state.storage.users().get(held).await.unwrap().unwrap();
    assert_eq!(account.email, address);
    assert_eq!(
        f.state
            .storage
            .users()
            .get(rival.id)
            .await
            .unwrap()
            .unwrap()
            .email,
        rival.email
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn replace_re_matches_an_unheld_user_and_an_activation_change_queues_one_row() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    // Observing: the person has no address yet.
    let res = f.post_user(doc("later", None)).await;
    let id = res.json()["id"].as_str().unwrap().to_string();
    assert_eq!(f.row(&id).await.link_state, "unlinked");
    // The IdP now sends a work address of an existing verified account: pending_link.
    let known = f.account(&f.email("known"), true).await;
    let res = f
        .write(
            Method::PUT,
            &format!("/Users/{id}"),
            Some(doc("later", Some(&known.email))),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(f.row(&id).await.link_state, "pending_link");
    assert_eq!(f.queue_rows().await, 0, "observing queues nothing");

    // Authoritative: deactivating queues one pending row, and a second change before the worker
    // runs queues none.
    f.set_state("authoritative").await;
    let mut off = doc("later", Some(&known.email));
    off["active"] = json!(false);
    let res = f
        .write(Method::PUT, &format!("/Users/{id}"), Some(off.clone()))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(!f.row(&id).await.active);
    assert!(f.row(&id).await.deactivated_at.is_some());
    assert_eq!(f.queue_rows().await, 1);
    off["active"] = json!(true);
    f.write(Method::PUT, &format!("/Users/{id}"), Some(off))
        .await;
    assert_eq!(f.queue_rows().await, 1, "one pending row per user");
    // A PUT for another directory's id or a missing one is 404.
    let res = f
        .write(
            Method::PUT,
            &format!("/Users/{}", Uuid::new_v4()),
            Some(doc("x", None)),
        )
        .await;
    assert_scim_error(&res, StatusCode::NOT_FOUND);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_is_204_then_404_and_the_user_name_can_come_back_as_a_new_row() {
    let Some(f) = fx().await else { return };
    let res = f.post_user(doc("gone@x.in", None)).await;
    let id = res.json()["id"].as_str().unwrap().to_string();
    let res = f.write(Method::DELETE, &format!("/Users/{id}"), None).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let row = f.row(&id).await;
    assert!(row.deleted_at.is_some());
    assert_eq!(
        row.resource,
        json!({}),
        "the document is emptied at once (QE4)"
    );
    // A retried DELETE and a GET are 404.
    assert_scim_error(
        &f.write(Method::DELETE, &format!("/Users/{id}"), None).await,
        StatusCode::NOT_FOUND,
    );
    assert_scim_error(
        &get(
            &f.app,
            &format!("/scim/v2/{}/Users/{id}", f.dir.id),
            Some(&f.token),
            &ip(),
        )
        .await,
        StatusCode::NOT_FOUND,
    );
    // The same userName again is a new row.
    let again = f.post_user(doc("gone@x.in", None)).await;
    assert_eq!(again.status, StatusCode::CREATED);
    assert_ne!(again.json()["id"].as_str().unwrap(), id);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_is_audited_without_its_name_or_address() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    let address = f.email("audited");
    let res = f.post_user(doc("audited-name", Some(&address))).await;
    let id = res.json()["id"].as_str().unwrap().to_string();
    let events = f
        .state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(f.org.id),
            key_prefix: Some("Directory.User.Created".into()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(events.len(), 1);
    let dump = format!("{:?}", events[0]);
    assert!(dump.contains(&id));
    assert!(
        !dump.contains("audited-name") && !dump.contains(&address),
        "{dump}"
    );
    f.done().await;
}

/// The `Directory.User.Created` audit rows of the organization.
async fn created_rows(f: &Fx) -> Vec<String> {
    f.state
        .storage
        .audit()
        .list_events(&lullaby_storage::audit::AuditEventFilter {
            organization_id: Some(f.org.id),
            key_prefix: Some("Directory.User.Created".into()),
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
        .iter()
        .map(|e| format!("{:?}", e.metadata))
        .collect()
}

/// authentik's default mapping (live test, 3 Nov 2026): one `other` address with `primary`.
/// Without a `work` entry the primary, else the only address, is matched; several addresses that
/// cannot be told apart leave the person `unlinked` and the audit row says why.
#[tokio::test(flavor = "multi_thread")]
async fn an_other_typed_primary_or_single_address_is_matched_and_an_ambiguous_list_is_not() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    let post = |name: &str, emails: Value| {
        let doc = json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "userName": name, "active": true, "emails": emails,
        });
        let f = &f;
        async move { f.post_user(doc).await }
    };
    // authentik: type "other", primary true.
    let a = f.email("authentik");
    let res = post(
        "authentik",
        json!([{"type": "other", "primary": true, "value": a}]),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let row = f.row(res.json()["id"].as_str().unwrap()).await;
    assert_eq!(
        (row.link_state.as_str(), row.work_email.as_deref()),
        ("pending_create", Some(a.as_str())),
        "an observing directory stores a matched person as pending_create, not unlinked"
    );
    // The only address, with no type and no primary.
    let b = f.email("single");
    let res = post("single", json!([{"value": b}])).await;
    let row = f.row(res.json()["id"].as_str().unwrap()).await;
    assert_eq!(row.link_state, "pending_create");
    // Several addresses, one of them primary, and no work one: the primary.
    let (c, other) = (f.email("primary"), f.email("second"));
    let res = post(
        "primary",
        json!([{"type": "other", "value": other}, {"type": "other", "primary": true, "value": c}]),
    )
    .await;
    let row = f.row(res.json()["id"].as_str().unwrap()).await;
    assert_eq!(row.work_email.as_deref(), Some(c.as_str()));
    // Two addresses, neither work nor primary: never guessed between.
    let (d1, d2) = (f.email("amb1"), f.email("amb2"));
    let res = post(
        "ambiguous",
        json!([{"type": "other", "value": d1}, {"type": "home", "value": d2}]),
    )
    .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let row = f.row(res.json()["id"].as_str().unwrap()).await;
    assert_eq!(
        (row.link_state.as_str(), row.work_email.as_deref()),
        ("unlinked", None)
    );
    // Both stay in the stored document, and the audit row says why, with no address in it.
    let stored = row.resource.to_string();
    assert!(stored.contains(&d1) && stored.contains(&d2), "{stored}");
    let rows = created_rows(&f).await;
    let why: Vec<_> = rows
        .iter()
        .filter(|m| m.contains("ambiguous_email"))
        .collect();
    assert_eq!(why.len(), 1, "{rows:?}");
    assert!(!why[0].contains(&d1) && !why[0].contains(&d2));
    // A work address still wins over a primary one of another type.
    let (w, p) = (f.email("work"), f.email("prim"));
    let res = post(
        "worker",
        json!([{"type": "home", "primary": true, "value": p}, {"type": "work", "value": w}]),
    )
    .await;
    let row = f.row(res.json()["id"].as_str().unwrap()).await;
    assert_eq!(row.work_email.as_deref(), Some(w.as_str()));
    f.done().await;
}

/// An SSO link of `user_id` in `org_id`, as phase A's proof leaves it.
pub(super) async fn sso_link(f: &Fx, org_id: Uuid, user_id: Uuid) {
    let mut tx = f.state.storage.begin().await.unwrap();
    f.state
        .storage
        .sso_links()
        .insert_in(
            &mut tx,
            &lullaby_storage::SsoLink {
                organization_id: org_id,
                idp_key: "oidc|https://idp.example.test|client-1".into(),
                subject: format!("sub-{}", Uuid::new_v4().simple()),
                name_id_format: None,
                user_id,
                linked_at: chrono::Utc::now(),
                linked_via: lullaby_storage::LinkedVia::Proof,
            },
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_sso_linked_here_before_the_directory_existed_is_linked_and_gets_their_seat() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    let person = f.account(&f.email("early"), true).await;
    sso_link(&f, f.org.id, person.id).await;
    // The directory is authoritative with the `all` rule, so the worker makes the seat.
    sqlx::query("UPDATE scim_directories SET seat_rule = 'all' WHERE id = $1")
        .bind(f.dir.id)
        .execute(&pool().await)
        .await
        .unwrap();
    f.set_state("authoritative").await;

    let res = f.post_user(doc("early", Some(&person.email))).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let id = res.json()["id"].as_str().unwrap().to_string();
    // Their account was proved by that link already: no second proof, ever.
    let row = f.row(&id).await;
    assert_eq!(
        (row.link_state.as_str(), row.user_id),
        ("linked", Some(person.id))
    );
    let tick = crate::scim_worker::run_once(
        &f.state,
        chrono::Utc::now() + chrono::Duration::seconds(1),
        Some(f.dir.id),
    )
    .await;
    assert_eq!(tick.failed, 0);
    let seat = f
        .state
        .storage
        .organizations()
        .get_member(f.org.id, person.id)
        .await
        .unwrap()
        .expect("the worker made the seat");
    assert_eq!(seat.status, lullaby_common::MemberStatus::Active);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_and_re_created_person_who_proved_their_account_stays_linked() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    let person = f.account(&f.email("again"), true).await;
    sso_link(&f, f.org.id, person.id).await;
    let first = f.post_user(doc("again", Some(&person.email))).await;
    let first_id = first.json()["id"].as_str().unwrap().to_string();
    assert_eq!(f.row(&first_id).await.link_state, "linked");
    let res = f
        .write(Method::DELETE, &format!("/Users/{first_id}"), None)
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.text());

    // Entra re-creates them: a new directory user, the same account.
    let res = f.post_user(doc("again", Some(&person.email))).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let row = f.row(res.json()["id"].as_str().unwrap()).await;
    assert_eq!(
        (row.link_state.as_str(), row.user_id),
        ("linked", Some(person.id))
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_work_address_held_verified_as_a_secondary_credential_matches_a_linked_account() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    // The account's own address is elsewhere; the work address is a second, verified credential.
    let person = f
        .account(
            &format!("home-{}@example.invalid", Uuid::new_v4().simple()),
            true,
        )
        .await;
    let work = f.email("second");
    sqlx::query("INSERT INTO user_credentials (id, user_id, credential_type, identifier, identifier_normalized, is_verified, is_primary) VALUES ($1, $2, 'email', $3, $3, TRUE, FALSE)")
        .bind(Uuid::new_v4()).bind(person.id).bind(&work).execute(&pool().await).await.unwrap();
    sso_link(&f, f.org.id, person.id).await;

    let res = f.post_user(doc("second", Some(&work))).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let row = f.row(res.json()["id"].as_str().unwrap()).await;
    assert_eq!(
        (row.link_state.as_str(), row.user_id),
        ("linked", Some(person.id))
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_person_linked_in_another_organization_or_holding_the_address_unverified_is_not_settled()
{
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    // Linked, but in ANOTHER organization: the link proves nothing here.
    let elsewhere = f.account(&f.email("elsewhere"), true).await;
    let other = {
        let tag = Uuid::new_v4().simple().to_string();
        let org = lullaby_common::Organization::new(
            format!("Other {tag}"),
            format!("other-{tag}"),
            Uuid::new_v4(),
        );
        f.state
            .storage
            .organizations()
            .create_organization(&org)
            .await
            .unwrap();
        org
    };
    sso_link(&f, other.id, elsewhere.id).await;
    let res = f.post_user(doc("elsewhere", Some(&elsewhere.email))).await;
    let row = f.row(res.json()["id"].as_str().unwrap()).await;
    assert_eq!(
        (row.link_state.as_str(), row.user_id),
        ("pending_link", None)
    );
    // Linked here, but the address is only unverified on the account: still a conflict.
    let unproven = f.account(&f.email("unproven"), false).await;
    sso_link(&f, f.org.id, unproven.id).await;
    let res = f.post_user(doc("unproven", Some(&unproven.email))).await;
    assert_eq!(
        f.row(res.json()["id"].as_str().unwrap()).await.link_state,
        "conflict"
    );
    let _ = f
        .state
        .storage
        .organizations()
        .delete_organization(other.id)
        .await;
    f.done().await;
}
