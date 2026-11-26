//! DB-backed tests for an organization's own webhooks (migration 108,
//! `docs/designs/org-webhooks.md`): which audit rows an organization hook hears, the payload it
//! gets, the claim order (platform first, a cap of organization deliveries a pass, one in flight
//! per hook), the sticky suspension, auto-suspension after fifty failed deliveries, replay with
//! the hook's current `include_pii`, and the organization id in every method's `WHERE`.
//!
//! Runs only when `LULLABY_TEST_DATABASE_URL` points at a `lullaby_test_*` database; otherwise every
//! test is a no-op. Organizations and hooks are this test's own (unique slugs, `DESCRIPTION`);
//! assertions look at deliveries by `audit_id` or by webhook, never at global counts.

mod support;

use support::test_url;

use lullaby_common::audit::{key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::webhook::HookEvent;
use lullaby_common::Organization;
use lullaby_storage::webhooks::{
    AttemptOutcome, ClaimedDelivery, CreateOrgHook, DeliveryState, NewOrgWebhook, NewWebhook,
    ReplayOrgDelivery, UpdateOrgHook, WebhookStore, WebhookUpdate, AUTO_SUSPEND_AFTER,
    MAX_ORG_HOOKS, ORG_DELIVERIES_PER_PASS,
};
use lullaby_storage::Storage;
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

const DESCRIPTION: &str = "org-webhooks-test";
const SECRET: &str = "whsec_dGVzdC1zZWNyZXQtdGVzdC1zZWNyZXQtMDEyMzQ1";

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Env {
    storage: Storage,
    pool: PgPool,
    orgs: Vec<Uuid>,
    hooks: Vec<Uuid>,
}

impl Env {
    async fn new(url: &str) -> Self {
        let storage = Storage::connect(url, &lullaby_common::config::DatabaseConfig::default())
            .await
            .unwrap();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(8)
            .connect(url)
            .await
            .unwrap();
        Self {
            storage,
            pool,
            orgs: Vec::new(),
            hooks: Vec::new(),
        }
    }

    fn store(&self) -> WebhookStore {
        self.storage.webhooks()
    }

    async fn org(&mut self, parent: Option<Uuid>) -> Uuid {
        let tag = Uuid::new_v4().simple().to_string();
        let org = Organization::new(format!("OW {tag}"), format!("ow-{tag}"), Uuid::new_v4());
        let store = self.storage.organizations();
        match parent {
            None => store.create_organization(&org).await.unwrap(),
            Some(p) => {
                store.create_child(p, &org).await.unwrap();
            }
        }
        self.orgs.push(org.id);
        org.id
    }

    /// An organization's hook (enabled, no PII unless asked).
    async fn org_hook(&mut self, org: Uuid, events: &[HookEvent], include_pii: bool) -> Uuid {
        let id = Uuid::new_v4();
        let made = self
            .store()
            .create_org_hook(&NewOrgWebhook {
                id,
                organization_id: org,
                url: "https://hooks.example.invalid/org",
                secret: SECRET,
                events,
                include_pii,
                enabled: true,
                description: Some(DESCRIPTION),
                created_by: Uuid::new_v4(),
            })
            .await
            .unwrap();
        assert!(matches!(made, CreateOrgHook::Created(_)), "{made:?}");
        self.hooks.push(id);
        id
    }

    async fn platform_hook(&mut self, events: &[HookEvent]) -> Uuid {
        let id = Uuid::new_v4();
        self.store()
            .create_hook(&NewWebhook {
                id,
                url: "https://hooks.example.invalid/platform",
                secret: SECRET,
                events,
                include_pii: false,
                enabled: true,
                description: Some(DESCRIPTION),
                created_by: Uuid::new_v4(),
            })
            .await
            .unwrap();
        self.hooks.push(id);
        id
    }

    async fn queued(&self, hook: Uuid, audit_id: Uuid) -> Vec<Value> {
        sqlx::query_scalar::<_, Value>(
            "SELECT payload FROM webhook_deliveries WHERE webhook_id = $1 AND audit_id = $2",
        )
        .bind(hook)
        .bind(audit_id)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    /// Record an audit row for `key` naming `org` (or none) and return its id.
    async fn emit(&self, k: &str, org: Option<Uuid>, metadata: Value) -> Uuid {
        let mut event = AuditEvent::new(k)
            .actor(AuditActor::user(Uuid::new_v4()))
            .target(AuditTarget::new("user", Uuid::new_v4()))
            .metadata(metadata);
        if let Some(org) = org {
            event = event.org(org);
        }
        self.storage.audit().record_event(&event).await.unwrap();
        event.id
    }

    /// One due delivery for `hook` (a test delivery) and its id.
    async fn due_delivery(&self, org: Uuid, hook: Uuid) -> Uuid {
        let id = self
            .store()
            .enqueue_org_test(org, hook)
            .await
            .unwrap()
            .expect("hook is usable");
        id
    }

    async fn cleanup(self) {
        for id in &self.hooks {
            let _ = sqlx::query("DELETE FROM webhooks WHERE id = $1")
                .bind(id)
                .execute(&self.pool)
                .await;
        }
        for id in self.orgs.iter().rev() {
            let _ = self.storage.organizations().delete_organization(*id).await;
        }
    }
}

fn failed() -> AttemptOutcome {
    AttemptOutcome::Failed {
        status_code: Some(500),
        response_body: None,
        error: "receiver answered 500".to_string(),
    }
}

async fn claim_of(store: &WebhookStore, hook: Uuid) -> Option<ClaimedDelivery> {
    store
        .claim_due(10, Some(hook))
        .await
        .unwrap()
        .into_iter()
        .next()
}

const ALL_ORG_EVENTS: [HookEvent; 6] = [
    HookEvent::OrganizationCreated,
    HookEvent::OrganizationDataUpdated,
    HookEvent::OrganizationMembershipUpdated,
    HookEvent::OrganizationInvitationCreated,
    HookEvent::OrganizationInvitationAccepted,
    HookEvent::SecurityAlert,
];

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_organization_hook_hears_its_own_events_and_its_childrens_only() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let mut env = Env::new(&url).await;
    let a = env.org(None).await;
    let child = env.org(Some(a)).await;
    let grandchild = env.org(Some(child)).await;
    let b = env.org(None).await;
    let hook_a = env.org_hook(a, &ALL_ORG_EVENTS, false).await;
    let hook_child = env.org_hook(child, &ALL_ORG_EVENTS, false).await;
    let hook_b = env.org_hook(b, &ALL_ORG_EVENTS, false).await;
    let platform = env.platform_hook(&[]).await;

    // Its own organization's event, and a descendant's (an organization hears its departments).
    for (org, hears) in [
        (a, [true, false, false]),
        (child, [true, true, false]),
        (grandchild, [true, true, false]),
        (b, [false, false, true]),
    ] {
        let id = env
            .emit(key::ORGANIZATION_MEMBERSHIP_UPDATED, Some(org), json!({}))
            .await;
        for (hook, expect) in [hook_a, hook_child, hook_b].into_iter().zip(hears) {
            assert_eq!(env.queued(hook, id).await.len(), usize::from(expect));
        }
        // A platform hook still gets everything it selects.
        assert_eq!(env.queued(platform, id).await.len(), 1);
    }

    // An event that names no organization reaches no organization hook.
    let none = env
        .emit(key::ORGANIZATION_MEMBERSHIP_UPDATED, None, json!({}))
        .await;
    for hook in [hook_a, hook_child, hook_b] {
        assert!(env.queued(hook, none).await.is_empty());
    }
    assert_eq!(env.queued(platform, none).await.len(), 1);

    // The parent's hook hears a child's creation, carrying the child's id.
    let created = env
        .emit(key::ORGANIZATION_CHILD_CREATED, Some(child), json!({}))
        .await;
    let q = env.queued(hook_a, created).await;
    assert_eq!(q.len(), 1);
    assert_eq!(q[0]["organization_id"], json!(child));
    assert_eq!(q[0]["event"], "Organization.Created");
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keys_outside_the_allow_list_are_never_delivered_to_an_organization() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let mut env = Env::new(&url).await;
    let a = env.org(None).await;
    // Subscribed to Security.Alert and to events no organization may have.
    let hook = env
        .org_hook(
            a,
            &[
                HookEvent::SecurityAlert,
                HookEvent::UserCreated,
                HookEvent::PostSignIn,
                HookEvent::SessionRevoked,
            ],
            false,
        )
        .await;
    let platform = env.platform_hook(&[]).await;

    // The owner-audience alert is heard; the five person-scoped SSO alerts, an account-scope
    // alert that names the organization, and platform events are not.
    let heard = env
        .emit(
            key::ORGANIZATION_SSO_OWNER_BREAK_GLASS,
            Some(a),
            json!({"alert": "owner_break_glass"}),
        )
        .await;
    assert_eq!(env.queued(hook, heard).await.len(), 1);
    for k in lullaby_common::webhook::ORGANIZATION_PERSON_SCOPED_KEYS
        .iter()
        .copied()
        .chain([
            key::SECURITY_ACCOUNT_LOCKED,
            key::USER_CREATED,
            key::INTERACTION_SIGN_IN_SUBMIT,
            key::SESSION_REVOKED,
            key::ORGANIZATION_SSO_REAUTH_STEP_UP,
        ])
    {
        let id = env.emit(k, Some(a), json!({})).await;
        assert!(env.queued(hook, id).await.is_empty(), "{k}");
        assert_eq!(env.queued(platform, id).await.len(), 1, "{k} (platform)");
    }
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabled_suspended_empty_and_archived_organization_hooks_receive_nothing() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let mut env = Env::new(&url).await;
    let a = env.org(None).await;
    let archived = env.org(None).await;
    let live = env.org_hook(a, &ALL_ORG_EVENTS, false).await;
    let disabled = env.org_hook(a, &ALL_ORG_EVENTS, false).await;
    let suspended = env.org_hook(a, &ALL_ORG_EVENTS, false).await;
    let empty = env.org_hook(a, &[], false).await;
    let in_archived = env.org_hook(archived, &ALL_ORG_EVENTS, false).await;
    env.store()
        .update_org_hook(
            a,
            disabled,
            &WebhookUpdate {
                enabled: Some(false),
                ..Default::default()
            },
            true,
        )
        .await
        .unwrap();
    assert!(env
        .store()
        .suspend_org_hook(suspended, &Uuid::new_v4().to_string())
        .await
        .unwrap()
        .is_some());
    sqlx::query("UPDATE organizations SET status = 'archived' WHERE id = $1")
        .bind(archived)
        .execute(&env.pool)
        .await
        .unwrap();

    let ev = env
        .emit(key::ORGANIZATION_MEMBERSHIP_UPDATED, Some(a), json!({}))
        .await;
    let ev_archived = env
        .emit(
            key::ORGANIZATION_MEMBERSHIP_UPDATED,
            Some(archived),
            json!({}),
        )
        .await;
    assert_eq!(env.queued(live, ev).await.len(), 1);
    for hook in [disabled, suspended, empty] {
        assert!(env.queued(hook, ev).await.is_empty());
    }
    assert!(env.queued(in_archived, ev_archived).await.is_empty());
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_organization_payload_loses_country_and_extras_without_personal_data() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let mut env = Env::new(&url).await;
    let a = env.org(None).await;
    let plain = env.org_hook(a, &[HookEvent::SecurityAlert], false).await;
    let with_pii = env.org_hook(a, &[HookEvent::SecurityAlert], true).await;
    let platform = env.platform_hook(&[HookEvent::SecurityAlert]).await;
    let user = Uuid::new_v4();
    let id = env
        .emit(
            key::ORGANIZATION_POLICY_UPDATED,
            Some(a),
            json!({"alert": "policy_updated", "user_id": user, "method": "passkey",
                   "ip_country": "IN", "fields": ["enforce_sso"], "domain": "acme.example"}),
        )
        .await;
    let q = env.queued(plain, id).await;
    assert_eq!(
        q[0]["metadata"],
        json!({"alert": "policy_updated", "user_id": user, "method": "passkey"})
    );
    let q = env.queued(with_pii, id).await;
    assert_eq!(q[0]["metadata"]["ip_country"], "IN");
    assert_eq!(q[0]["metadata"]["fields"], json!(["enforce_sso"]));
    // A platform hook's payload is unchanged.
    let q = env.queued(platform, id).await;
    assert_eq!(q[0]["metadata"]["ip_country"], "IN");
    assert_eq!(q[0]["metadata"]["domain"], "acme.example");
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sixth_hook_is_refused_and_every_method_is_scoped_to_its_organization() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let mut env = Env::new(&url).await;
    let a = env.org(None).await;
    let b = env.org(None).await;
    let mut ids = Vec::new();
    for _ in 0..MAX_ORG_HOOKS {
        ids.push(env.org_hook(a, &ALL_ORG_EVENTS, false).await);
    }
    let sixth = env
        .store()
        .create_org_hook(&NewOrgWebhook {
            id: Uuid::new_v4(),
            organization_id: a,
            url: "https://hooks.example.invalid/x",
            secret: SECRET,
            events: &ALL_ORG_EVENTS,
            include_pii: false,
            enabled: true,
            description: None,
            created_by: Uuid::new_v4(),
        })
        .await
        .unwrap();
    assert!(matches!(sixth, CreateOrgHook::LimitReached), "{sixth:?}");
    // Another organization has its own five.
    env.org_hook(b, &ALL_ORG_EVENTS, false).await;
    assert_eq!(env.store().list_org_hooks(a).await.unwrap().len(), 5);
    assert_eq!(env.store().list_org_hooks(b).await.unwrap().len(), 1);

    // Another organization's id finds nothing, in every method.
    let store = env.store();
    let hook = ids[0];
    assert!(store.get_org_hook(b, hook).await.unwrap().is_none());
    assert!(matches!(
        store
            .update_org_hook(
                b,
                hook,
                &WebhookUpdate {
                    description: Some("x".into()),
                    ..Default::default()
                },
                true
            )
            .await
            .unwrap(),
        UpdateOrgHook::NotFound
    ));
    assert!(!store.rotate_org_secret(b, hook, SECRET).await.unwrap());
    assert!(store.enqueue_org_test(b, hook).await.unwrap().is_none());
    assert!(store
        .list_org_deliveries(b, hook, None, 10)
        .await
        .unwrap()
        .is_none());
    let delivery = env.due_delivery(a, hook).await;
    assert_eq!(
        store.replay_org_delivery(b, hook, delivery).await.unwrap(),
        ReplayOrgDelivery::NotFound
    );
    assert!(!store.delete_org_hook(b, hook).await.unwrap());
    assert!(store.get_org_hook(a, hook).await.unwrap().is_some());
    // The platform's update and rotate never touch an organization's hook.
    assert!(store
        .update_hook(
            hook,
            &WebhookUpdate {
                description: Some("x".into()),
                ..Default::default()
            }
        )
        .await
        .unwrap()
        .is_none());
    assert!(!store.rotate_secret(hook, SECRET).await.unwrap());
    assert!(store.enqueue_test(hook).await.unwrap().is_none());
    assert!(store.delete_org_hook(a, hook).await.unwrap());
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_owner_keeps_personal_data_on_a_changed_destination_or_a_reenabled_hook() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let mut env = Env::new(&url).await;
    let a = env.org(None).await;
    let hook = env.org_hook(a, &ALL_ORG_EVENTS, true).await;
    let store = env.store();
    // A non-owner may not move a hook that has include_pii to another destination.
    let moved = WebhookUpdate {
        url: Some("https://elsewhere.example.invalid/x".into()),
        ..Default::default()
    };
    assert!(matches!(
        store.update_org_hook(a, hook, &moved, false).await.unwrap(),
        UpdateOrgHook::OwnerRequired
    ));
    assert!(
        store
            .get_org_hook(a, hook)
            .await
            .unwrap()
            .unwrap()
            .include_pii
    );
    // On a hook without it, a non-owner's new destination leaves it off.
    let plain = env.org_hook(a, &ALL_ORG_EVENTS, false).await;
    let UpdateOrgHook::Updated(h) = store
        .update_org_hook(a, plain, &moved, false)
        .await
        .unwrap()
    else {
        panic!("updated");
    };
    assert!(!h.include_pii);
    // The owner's change keeps it.
    let hook2 = env.org_hook(a, &ALL_ORG_EVENTS, true).await;
    let UpdateOrgHook::Updated(h) = store
        .update_org_hook(
            a,
            hook2,
            &WebhookUpdate {
                url: Some("https://elsewhere.example.invalid/y".into()),
                ..Default::default()
            },
            true,
        )
        .await
        .unwrap()
    else {
        panic!("updated");
    };
    assert!(h.include_pii);
    // Disable it, and only the owner switches it back on.
    let off = WebhookUpdate {
        enabled: Some(false),
        ..Default::default()
    };
    let on = WebhookUpdate {
        enabled: Some(true),
        ..Default::default()
    };
    store.update_org_hook(a, hook2, &off, false).await.unwrap();
    assert!(matches!(
        store.update_org_hook(a, hook2, &on, false).await.unwrap(),
        UpdateOrgHook::OwnerRequired
    ));
    assert!(matches!(
        store.update_org_hook(a, hook2, &on, true).await.unwrap(),
        UpdateOrgHook::Updated(_)
    ));
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replay_rebuilds_the_payload_with_the_hooks_current_include_pii() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let mut env = Env::new(&url).await;
    let a = env.org(None).await;
    let hook = env
        .org_hook(a, &[HookEvent::OrganizationMembershipUpdated], true)
        .await;
    let audit = AuditEvent::new(key::ORGANIZATION_MEMBERSHIP_UPDATED)
        .actor(AuditActor::user(Uuid::new_v4()).named("Dr Asha Rao"))
        .target(AuditTarget::new("user", Uuid::new_v4()).named("Agent Meena"))
        .org(a)
        .context_from(Some("203.0.113.9"), Some("curl/8"), None);
    env.storage.audit().record_event(&audit).await.unwrap();
    let first = env.queued(hook, audit.id).await;
    assert_eq!(first[0]["actor"]["name"], "Dr Asha Rao");
    assert_eq!(first[0]["context"]["ip"], "203.0.113.9");
    let delivery: Uuid = sqlx::query_scalar(
        "SELECT id FROM webhook_deliveries WHERE webhook_id = $1 AND audit_id = $2",
    )
    .bind(hook)
    .bind(audit.id)
    .fetch_one(&env.pool)
    .await
    .unwrap();
    // The owner switches personal data off; the replay carries none of it.
    env.store()
        .update_org_hook(
            a,
            hook,
            &WebhookUpdate {
                include_pii: Some(false),
                ..Default::default()
            },
            true,
        )
        .await
        .unwrap();
    let ReplayOrgDelivery::Queued(replay) = env
        .store()
        .replay_org_delivery(a, hook, delivery)
        .await
        .unwrap()
    else {
        panic!("queued");
    };
    let payload: Value = sqlx::query_scalar("SELECT payload FROM webhook_deliveries WHERE id = $1")
        .bind(replay)
        .fetch_one(&env.pool)
        .await
        .unwrap();
    assert_eq!(payload["actor"].get("name"), None);
    assert_eq!(payload.get("context"), None);
    assert!(!payload.to_string().contains("Asha"));
    // The audit row gone (retention): the replay says so rather than re-sending the old copy.
    sqlx::query("UPDATE webhook_deliveries SET audit_id = $2 WHERE id = $1")
        .bind(delivery)
        .bind(Uuid::new_v4())
        .execute(&env.pool)
        .await
        .unwrap();
    assert_eq!(
        env.store()
            .replay_org_delivery(a, hook, delivery)
            .await
            .unwrap(),
        ReplayOrgDelivery::AuditGone
    );
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_claim_takes_platform_first_and_at_most_ten_organization_deliveries() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let mut env = Env::new(&url).await;
    // Twelve organizations with one due delivery each, and a platform hook with three.
    let mut mine = Vec::new();
    for _ in 0..12 {
        let org = env.org(None).await;
        let hook = env.org_hook(org, &ALL_ORG_EVENTS, false).await;
        env.due_delivery(org, hook).await;
        mine.push(hook);
    }
    let platform = env.platform_hook(&[]).await;
    for _ in 0..3 {
        env.store().enqueue_test(platform).await.unwrap().unwrap();
    }
    // The test database may hold other platform deliveries that are due: leave room for them.
    let platform_due: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM webhook_deliveries d JOIN webhooks w ON w.id = d.webhook_id \
         WHERE w.organization_id IS NULL AND w.enabled AND w.suspended_at IS NULL \
           AND d.status = 'pending' AND d.next_attempt_at <= NOW()",
    )
    .fetch_one(&env.pool)
    .await
    .unwrap();
    let claims = env
        .store()
        .claim_due(platform_due + 12, None)
        .await
        .unwrap();
    let org_claims: Vec<_> = claims
        .iter()
        .filter(|c| c.organization_id.is_some())
        .collect();
    assert_eq!(org_claims.len() as i64, ORG_DELIVERIES_PER_PASS);
    assert_eq!(
        claims.iter().filter(|c| c.webhook_id == platform).count(),
        3,
        "every due platform delivery is taken"
    );
    // Release what this test leased so the other tests' passes are not affected.
    for c in &claims {
        let _ = env.store().record_attempt(c, &failed()).await;
    }

    // A pass with room for no more than the platform's own takes no organization delivery.
    env.store().enqueue_test(platform).await.unwrap().unwrap();
    let claims = env.store().claim_due(1, None).await.unwrap();
    assert!(claims.iter().all(|c| c.organization_id.is_none()));
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_delivery_per_organization_hook_is_in_flight() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let mut env = Env::new(&url).await;
    let a = env.org(None).await;
    let hook = env.org_hook(a, &ALL_ORG_EVENTS, false).await;
    let first = env.due_delivery(a, hook).await;
    let second = env.due_delivery(a, hook).await;
    let third = env.due_delivery(a, hook).await;
    let store = env.store();
    // A pass takes one of them, the oldest.
    let claims = store.claim_due(10, Some(hook)).await.unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].id, first);
    // While it is in flight, no other pass and no test claim takes another of the hook's.
    assert!(store.claim_due(10, Some(hook)).await.unwrap().is_empty());
    assert!(store.claim_one(second).await.unwrap().is_none());
    // Recorded, the next goes.
    let state = store
        .record_attempt(
            &claims[0],
            &AttemptOutcome::Delivered {
                status_code: 200,
                response_body: String::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(state, DeliveryState::Delivered);
    let claims = store.claim_due(10, Some(hook)).await.unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].id, second);
    // Two workers racing for one hook: exactly one wins.
    store.record_attempt(&claims[0], &failed()).await.unwrap();
    sqlx::query("UPDATE webhook_deliveries SET next_attempt_at = NOW() WHERE id = ANY($1)")
        .bind(vec![second, third])
        .execute(&env.pool)
        .await
        .unwrap();
    let (s1, s2) = (env.storage.webhooks(), env.storage.webhooks());
    let (x, y) = tokio::join!(s1.claim_due(10, Some(hook)), s2.claim_due(10, Some(hook)));
    assert_eq!(x.unwrap().len() + y.unwrap().len(), 1);
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_suspended_hook_is_not_claimed_and_an_inactive_organization_fails_its_deliveries() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let mut env = Env::new(&url).await;
    let a = env.org(None).await;
    let inactive = env.org(None).await;
    let hook = env.org_hook(a, &ALL_ORG_EVENTS, false).await;
    let in_inactive = env.org_hook(inactive, &ALL_ORG_EVENTS, false).await;
    let delivery = env.due_delivery(a, hook).await;
    let stranded = env.due_delivery(inactive, in_inactive).await;
    let store = env.store();

    store
        .suspend_org_hook(hook, "an-admin")
        .await
        .unwrap()
        .unwrap();
    assert!(store.claim_due(10, Some(hook)).await.unwrap().is_empty());
    assert!(store.claim_one(delivery).await.unwrap().is_none());
    // Suspension is sticky: an organization-side update leaves it, and only the platform lifts it.
    let UpdateOrgHook::Updated(h) = store
        .update_org_hook(
            a,
            hook,
            &WebhookUpdate {
                enabled: Some(true),
                ..Default::default()
            },
            true,
        )
        .await
        .unwrap()
    else {
        panic!("updated");
    };
    assert!(h.suspended_at.is_some());
    assert_eq!(h.suspended_by.as_deref(), Some("an-admin"));
    assert!(store.enqueue_org_test(a, hook).await.unwrap().is_none());
    let lifted = store.unsuspend_org_hook(hook).await.unwrap().unwrap();
    assert!(lifted.suspended_at.is_none());
    assert_eq!(store.claim_due(10, Some(hook)).await.unwrap().len(), 1);

    // An archived organization's queued deliveries fail with a reason.
    sqlx::query("UPDATE organizations SET status = 'archived' WHERE id = $1")
        .bind(inactive)
        .execute(&env.pool)
        .await
        .unwrap();
    assert!(store
        .claim_due(10, Some(in_inactive))
        .await
        .unwrap()
        .is_empty());
    let (status, error): (String, Option<String>) =
        sqlx::query_as("SELECT status, last_error FROM webhook_deliveries WHERE id = $1")
            .bind(stranded)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(status, "failed");
    assert_eq!(error.as_deref(), Some("organization_inactive"));
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_failed_deliveries_in_a_row_suspend_an_organization_hook_once() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let mut env = Env::new(&url).await;
    let a = env.org(None).await;
    let hook = env.org_hook(a, &ALL_ORG_EVENTS, false).await;
    let store = env.store();
    // One delivery at a time, each failed for good: 49 do not suspend, a delivered one resets.
    for n in 1..=AUTO_SUSPEND_AFTER - 1 {
        let id = env.due_delivery(a, hook).await;
        let mut claim = claim_of(&store, hook).await.expect("claimed");
        assert_eq!(claim.id, id);
        let last = loop {
            match store.record_attempt(&claim, &failed()).await.unwrap() {
                DeliveryState::Retrying { .. } => claim.attempts += 1,
                other => break other,
            }
        };
        assert_eq!(last, DeliveryState::Failed, "delivery {n}");
    }
    let before = store.get_org_hook(a, hook).await.unwrap().unwrap();
    assert!(before.suspended_at.is_none());
    // A delivered one resets the count: the next failure is the first again.
    env.due_delivery(a, hook).await;
    let ok = claim_of(&store, hook).await.unwrap();
    store
        .record_attempt(
            &ok,
            &AttemptOutcome::Delivered {
                status_code: 200,
                response_body: String::new(),
            },
        )
        .await
        .unwrap();
    let failures: i32 =
        sqlx::query_scalar("SELECT consecutive_failures FROM webhooks WHERE id = $1")
            .bind(hook)
            .fetch_one(&env.pool)
            .await
            .unwrap();
    assert_eq!(failures, 0);

    // Fifty in a row: the fiftieth suspends it, and says so exactly once.
    let mut suspended_at = None;
    for n in 1..=AUTO_SUSPEND_AFTER {
        env.due_delivery(a, hook).await;
        let mut claim = claim_of(&store, hook).await.expect("claimed");
        loop {
            match store.record_attempt(&claim, &failed()).await.unwrap() {
                DeliveryState::Retrying { .. } => claim.attempts += 1,
                DeliveryState::Failed => {
                    assert!(n < AUTO_SUSPEND_AFTER, "delivery {n}");
                    break;
                }
                DeliveryState::FailedAndSuspended {
                    organization_id,
                    webhook_id,
                } => {
                    assert_eq!(n, AUTO_SUSPEND_AFTER);
                    assert_eq!((organization_id, webhook_id), (a, hook));
                    suspended_at = Some(n);
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
    }
    assert_eq!(suspended_at, Some(AUTO_SUSPEND_AFTER));
    let after = store.get_org_hook(a, hook).await.unwrap().unwrap();
    assert!(after.suspended_at.is_some());
    assert_eq!(after.suspended_by.as_deref(), Some("system"));
    // Suspended: nothing more is sent, and enqueue skips it.
    assert!(store.claim_due(10, Some(hook)).await.unwrap().is_empty());
    let ev = env
        .emit(key::ORGANIZATION_MEMBERSHIP_UPDATED, Some(a), json!({}))
        .await;
    assert!(env.queued(hook, ev).await.is_empty());
    env.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_creates_never_pass_the_cap() {
    let Some(url) = test_url() else { return };
    let _serial = SERIAL.lock().await;
    let mut env = Env::new(&url).await;
    let a = env.org(None).await;
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let store = env.storage.webhooks();
        tasks.push(tokio::spawn(async move {
            store
                .create_org_hook(&NewOrgWebhook {
                    id: Uuid::new_v4(),
                    organization_id: a,
                    url: "https://hooks.example.invalid/race",
                    secret: SECRET,
                    events: &[HookEvent::SecurityAlert],
                    include_pii: false,
                    enabled: true,
                    description: Some(DESCRIPTION),
                    created_by: Uuid::new_v4(),
                })
                .await
                .unwrap()
        }));
    }
    let mut created = 0;
    let mut refused = 0;
    for t in tasks {
        match t.await.unwrap() {
            CreateOrgHook::Created(_) => created += 1,
            CreateOrgHook::LimitReached => refused += 1,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!((created, refused), (MAX_ORG_HOOKS, 12 - MAX_ORG_HOOKS));
    assert_eq!(
        env.store().list_org_hooks(a).await.unwrap().len() as i64,
        MAX_ORG_HOOKS
    );
    env.cleanup().await;
}
