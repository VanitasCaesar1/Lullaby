//! The account and operator alerts: what their metadata may carry, that one
//! kind alerts once an hour, that a missing cache sends every time, and where an operator alert
//! goes.
//!
//! The metadata tests are pure. The rest are DB-backed (they read the audit log and a user's
//! addresses), and the de-duplication one also needs a real Redis: each returns at once without
//! `LULLABY_TEST_DATABASE_URL` (or `LULLABY_TEST_REDIS_URL`/`redis-server`), and fails under
//! `LULLABY_REQUIRE_DB=1` / `LULLABY_REQUIRE_REDIS=1`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::HeaderMap;
use axum::{extract::State, http::StatusCode, routing::post, Json, Router};
use lullaby_common::User;
use lullaby_storage::audit::AuditEventFilter;
use serde_json::{json, Value};
use uuid::Uuid;

use super::security_alert::{
    protection_metadata, raise, Alert, AlertKind, Scope, ACCOUNT_ALERT_METADATA_KEYS,
};
use crate::test_support::{test_database_url, test_state_with, test_state_with_redis};
use crate::AppState;

const WAVE6_KINDS: [AlertKind; 7] = [
    AlertKind::AccountLocked,
    AlertKind::ManyIpsFailed,
    AlertKind::SignedInAfterFailures,
    AlertKind::PasswordBreached,
    AlertKind::AdaptiveSignal,
    AlertKind::SigninSpike,
    AlertKind::SmsBudget,
];

#[test]
fn security_alert_payload_has_only_allowed_metadata_keys() {
    let user = Uuid::new_v4();
    for kind in WAVE6_KINDS {
        // A caller that tries to add an address, a country, a count or an address of the client.
        let extra = json!({
            "signal": "failures",
            "ip": "203.0.113.9",
            "ip_country": "IN",
            "country": "IN",
            "email": "ravi@example.invalid",
            "name": "Ravi",
            "failures": 12,
            "count": 12,
            "user_agent": "Mozilla/5.0",
            "alert": "overwritten",
            "user_id": "overwritten",
        });
        let metadata = protection_metadata(kind, Some(user), Some("totp"), Some(extra));
        for name in metadata.keys() {
            assert!(
                ACCOUNT_ALERT_METADATA_KEYS.contains(&name.as_str()),
                "{} carries {name}",
                kind.as_str()
            );
        }
        assert_eq!(metadata["alert"], kind.as_str());
        assert_eq!(metadata["user_id"], user.to_string());
        assert_eq!(metadata["signal"], "failures");
        assert_eq!(metadata["method"], "totp");
    }
    // Everything it keeps is a fixed word or the UUID, so nothing looks like PII to the scrubber.
    let metadata = protection_metadata(
        AlertKind::AccountLocked,
        Some(user),
        None,
        Some(json!({"signal": "failures"})),
    );
    let value = Value::Object(metadata);
    assert_eq!(lullaby_common::webhook::scrub_pii(&value), value);
}

/// `contracts/webhooks/Security.Alert.v1.json` types `metadata` from `SecurityAlertMetadata`: what
/// the raiser builds must carry the required key and give each typed key its type.
#[test]
fn alert_metadata_fits_its_webhook_schema() {
    let schema = lullaby_common::webhook::HookEvent::SecurityAlert
        .metadata_schema()
        .expect("Security.Alert metadata is typed");
    let required: Vec<&str> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let user = Uuid::new_v4();
    for kind in WAVE6_KINDS {
        let metadata = Value::Object(protection_metadata(
            kind,
            Some(user),
            Some("totp"),
            Some(json!({"signal": "failures"})),
        ));
        for name in &required {
            assert!(
                metadata.get(name).is_some(),
                "{} lacks {name}",
                kind.as_str()
            );
        }
        for (name, property) in schema["properties"].as_object().unwrap() {
            if let Some(value) = metadata.get(name) {
                assert_eq!(property["type"], "string", "{name}");
                assert!(value.is_string(), "{name}");
            }
        }
    }
}

#[test]
fn no_alert_text_contains_an_ip_or_address() {
    for kind in WAVE6_KINDS {
        let (headline, detail) = kind.notice();
        let text = format!("{headline} {detail}");
        assert!(!text.contains('@'), "{}: {text}", kind.as_str());
        assert!(
            !text.chars().any(|c| c.is_ascii_digit()),
            "{} has a digit (an IP or a count): {text}",
            kind.as_str()
        );
        assert!(!text.is_empty());
    }
}

// ── DB-backed ───────────────────────────────────────────────────────

#[derive(Clone, Default)]
pub(super) struct Mail {
    pub(super) sent: Arc<Mutex<Vec<Value>>>,
}

/// A stand-in for the Resend API (a test double of an external HTTP service): records each body.
pub(super) async fn mail_stub() -> (String, Mail) {
    async fn emails(State(m): State<Mail>, Json(body): Json<Value>) -> StatusCode {
        m.sent.lock().unwrap().push(body);
        StatusCode::OK
    }
    let mail = Mail::default();
    let app = Router::new()
        .route("/emails", post(emails))
        .with_state(mail.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (base, mail)
}

impl Mail {
    pub(super) fn to(&self, address: &str) -> Vec<Value> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m["to"].to_string().contains(address))
            .cloned()
            .collect()
    }

    /// Waits (at most 3 s) until `n` mails went to `address`, then returns how many did.
    pub(super) async fn wait_for(&self, address: &str, n: usize) -> usize {
        for _ in 0..60 {
            if self.to(address).len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.to(address).len()
    }
}

pub(super) fn mail_config(base: String) -> impl FnOnce(&mut lullaby_common::Config) {
    move |c| {
        c.email.api_key = "test-key".into();
        c.email.api_base = base;
    }
}

pub(super) async fn user_with_email(state: &AppState) -> User {
    let mut user = User::new(
        format!("alert-{}@example.invalid", Uuid::new_v4().simple()),
        String::new(),
    );
    user.email_verified = true;
    state.storage.users().create(&user).await.unwrap();
    user
}

fn account_alert(kind: AlertKind, user: &User) -> Alert<'static> {
    Alert {
        kind,
        scope: Scope::Account,
        user_id: Some(user.id),
        method: None,
        email: true,
        extra: None,
        actor: None,
    }
}

async fn events_for(
    state: &AppState,
    user: &User,
    key: &str,
) -> Vec<lullaby_common::audit::StoredAuditEvent> {
    state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            key_prefix: Some(key.to_string()),
            target_id: Some(user.id.to_string()),
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
}

#[tokio::test(flavor = "multi_thread")]
async fn second_alert_within_the_hour_sends_no_second_email() {
    if test_database_url().is_none() {
        return;
    }
    let (base, mail) = mail_stub().await;
    let Some((state, _redis)) = test_state_with_redis(mail_config(base)).await else {
        return;
    };
    let user = user_with_email(&state).await;
    let headers = HeaderMap::new();

    raise(
        &state,
        &headers,
        account_alert(AlertKind::ManyIpsFailed, &user),
    )
    .await;
    assert_eq!(mail.wait_for(&user.email, 1).await, 1);
    raise(
        &state,
        &headers,
        account_alert(AlertKind::ManyIpsFailed, &user),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(mail.to(&user.email).len(), 1, "one e-mail an hour per kind");
    // One event, so one push: the hook fires from the event.
    assert_eq!(
        events_for(&state, &user, "Security.Account.AttackSuspected")
            .await
            .len(),
        1
    );

    // Another kind for the same account is its own alert.
    raise(
        &state,
        &headers,
        account_alert(AlertKind::PasswordBreached, &user),
    )
    .await;
    assert_eq!(mail.wait_for(&user.email, 2).await, 2);
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn alert_with_no_cache_still_sends() {
    if test_database_url().is_none() {
        return;
    }
    let (base, mail) = mail_stub().await;
    // The default test state has a disabled cache: `set_if_absent` is an error.
    let state = test_state_with(mail_config(base)).await;
    let user = user_with_email(&state).await;
    let headers = HeaderMap::new();

    raise(
        &state,
        &headers,
        account_alert(AlertKind::AccountLocked, &user),
    )
    .await;
    raise(
        &state,
        &headers,
        account_alert(AlertKind::AccountLocked, &user),
    )
    .await;
    assert_eq!(mail.wait_for(&user.email, 2).await, 2);
    assert_eq!(
        events_for(&state, &user, "Security.Account.Locked")
            .await
            .len(),
        2
    );
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn account_alert_event_carries_no_org_ip_or_extra() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|_| {}).await;
    let user = user_with_email(&state).await;
    let mut headers = HeaderMap::new();
    headers.insert("x-lullaby-client-ip", "203.0.113.9".parse().unwrap());
    headers.insert("user-agent", "Mozilla/5.0 test".parse().unwrap());
    raise(
        &state,
        &headers,
        Alert {
            kind: AlertKind::PasswordBreached,
            scope: Scope::Account,
            user_id: Some(user.id),
            method: None,
            email: false,
            extra: Some(json!({"ip_country": "IN", "count": 9})),
            actor: None,
        },
    )
    .await;
    let events = events_for(&state, &user, "Security.Password.Breached").await;
    assert_eq!(events.len(), 1);
    let event = &events[0];
    assert_eq!(event.organization_id, None);
    assert_eq!(event.context.ip, None);
    assert_eq!(event.context.user_agent, None);
    let metadata = event.metadata.clone().unwrap();
    assert_eq!(
        metadata,
        json!({"alert": "password_breached", "user_id": user.id.to_string()})
    );
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn phone_only_account_raises_the_event_and_sends_no_email() {
    if test_database_url().is_none() {
        return;
    }
    let (base, mail) = mail_stub().await;
    let state = test_state_with(mail_config(base)).await;
    // The placeholder address `User::new_with_phone` gives an account with no e-mail.
    let phone = format!("+9197{:08}", Uuid::new_v4().as_u128() % 100_000_000);
    let mut user = User::new_with_phone(phone);
    user.email_verified = true;
    state.storage.users().create(&user).await.unwrap();
    raise(
        &state,
        &HeaderMap::new(),
        account_alert(AlertKind::AccountLocked, &user),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(mail.sent.lock().unwrap().is_empty(), "{:?}", mail.sent);
    assert_eq!(
        events_for(&state, &user, "Security.Account.Locked")
            .await
            .len(),
        1
    );
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn operator_scope_emails_platform_address_and_skips_when_empty() {
    if test_database_url().is_none() {
        return;
    }
    let operator = format!("platform-{}@example.invalid", Uuid::new_v4().simple());
    let (base, mail) = mail_stub().await;
    let with = {
        let operator = operator.clone();
        test_state_with(move |c| {
            mail_config(base)(c);
            c.security.platform_alert_email = operator;
        })
        .await
    };
    let spike = || Alert {
        kind: AlertKind::SigninSpike,
        scope: Scope::Operators,
        user_id: None,
        method: None,
        email: true,
        extra: Some(json!({"signal": "failures"})),
        actor: None,
    };
    raise(&with, &HeaderMap::new(), spike()).await;
    assert_eq!(mail.wait_for(&operator, 1).await, 1);
    let sent = &mail.to(&operator)[0];
    let (headline, _) = AlertKind::SigninSpike.notice();
    assert!(sent["text"].as_str().unwrap().contains(headline), "{sent}");

    // No platform address: the event is still recorded and nothing is sent.
    let (base2, mail2) = mail_stub().await;
    let without = test_state_with(mail_config(base2)).await;
    assert!(without.config.security.platform_alert_email.is_empty());
    raise(&without, &HeaderMap::new(), spike()).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(mail2.sent.lock().unwrap().is_empty());
    let events = without
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            key_prefix: Some("Security.Spike".to_string()),
            limit: 5,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    let event = events
        .iter()
        .find(|e| {
            e.metadata
                .as_ref()
                .is_some_and(|m| m["signal"] == "failures")
        })
        .expect("the spike event is recorded");
    assert!(event.targets.is_empty());
    assert_eq!(event.metadata.as_ref().unwrap()["alert"], "signin_spike");
}

// ── The alert actor and the owners-and-issuer audience ────────────

use lullaby_common::audit::{AuditActor, AuditActorType};
use lullaby_common::{
    DomainVerification, MemberRole, Organization, OrganizationMember, VerificationMethod,
};

struct AlertOrg {
    org: Organization,
    owner: User,
    /// An owner whose only address is on the organization's own verified domain.
    inside_owner: User,
    issuer: User,
    domain: String,
}

async fn alert_org(state: &AppState, with_issuer_seat: bool) -> AlertOrg {
    let tag = Uuid::new_v4().simple().to_string();
    let owner = user_with_email(state).await;
    let domain = format!("d{tag}.example.invalid");
    let mut inside_owner = User::new(format!("boss@{domain}"), String::new());
    inside_owner.email_verified = true;
    state.storage.users().create(&inside_owner).await.unwrap();
    let issuer = user_with_email(state).await;
    let org = Organization::new(format!("Alert {tag}"), format!("alert-{tag}"), owner.id);
    let store = state.storage.organizations();
    store.create_organization(&org).await.unwrap();
    for (user, role) in [
        (&owner, MemberRole::Owner),
        (&inside_owner, MemberRole::Owner),
    ] {
        store
            .add_member(&OrganizationMember::new(org.id, user.id, role))
            .await
            .unwrap();
    }
    if with_issuer_seat {
        store
            .add_member(&OrganizationMember::new(
                org.id,
                issuer.id,
                MemberRole::Admin,
            ))
            .await
            .unwrap();
    }
    store
        .create_domain_verification(&DomainVerification {
            id: Uuid::new_v4(),
            organization_id: org.id,
            domain: domain.clone(),
            verification_method: VerificationMethod::DnsText,
            verification_token: "t".into(),
            verified: true,
            verified_at: Some(chrono::Utc::now()),
            created_at: chrono::Utc::now(),
        })
        .await
        .unwrap();
    AlertOrg {
        org,
        owner,
        inside_owner,
        issuer,
        domain,
    }
}

impl AlertOrg {
    async fn cleanup(&self, state: &AppState) {
        let _ = state
            .storage
            .organizations()
            .delete_organization(self.org.id)
            .await;
        for u in [&self.owner, &self.inside_owner, &self.issuer] {
            let _ = state.storage.users().delete(u.id).await;
        }
    }

    fn locked(&self, issuer: Option<Uuid>, actor: Option<AuditActor>) -> Alert<'_> {
        Alert {
            kind: AlertKind::SetupLinkLocked,
            scope: Scope::Org(&self.org),
            user_id: issuer,
            method: None,
            email: true,
            extra: None,
            actor,
        }
    }
}

async fn org_events(
    state: &AppState,
    org: &Organization,
    key: &str,
) -> Vec<lullaby_common::audit::StoredAuditEvent> {
    state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            organization_id: Some(org.id),
            key_prefix: Some(key.to_string()),
            limit: 20,
            ..Default::default()
        })
        .await
        .unwrap()
        .events
}

#[tokio::test(flavor = "multi_thread")]
async fn an_alert_with_an_actor_records_it_on_the_audit_event() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|_| {}).await;
    let o = alert_org(&state, false).await;
    let link = Uuid::new_v4();
    let mut alert = o.locked(
        None,
        Some(AuditActor::new(AuditActorType::SetupLink, link.to_string())),
    );
    alert.email = false;
    raise(&state, &HeaderMap::new(), alert).await;
    let events = org_events(&state, &o.org, "Organization.SetupLink.Locked").await;
    assert_eq!(events.len(), 1, "{events:?}");
    let actor = events[0].actor.as_ref().expect("an actor is recorded");
    assert_eq!(actor.kind, AuditActorType::SetupLink);
    assert_eq!(actor.id, link.to_string());
    assert_eq!(actor.name, None);
    o.cleanup(&state).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_alert_without_an_actor_is_unchanged() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|_| {}).await;
    let o = alert_org(&state, false).await;
    let mut alert = o.locked(None, None);
    alert.email = false;
    raise(&state, &HeaderMap::new(), alert).await;
    let events = org_events(&state, &o.org, "Organization.SetupLink.Locked").await;
    assert_eq!(events.len(), 1);
    assert!(
        events[0].actor.is_none(),
        "no actor unless the caller names one"
    );
    assert_eq!(
        events[0].metadata.as_ref().unwrap()["alert"],
        "setup_link_locked"
    );
    o.cleanup(&state).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn owners_and_issuer_mails_both_and_applies_the_t12_filter() {
    if test_database_url().is_none() {
        return;
    }
    let (base, mail) = mail_stub().await;
    let state = test_state_with(mail_config(base)).await;
    let o = alert_org(&state, true).await;
    raise(&state, &HeaderMap::new(), o.locked(Some(o.issuer.id), None)).await;
    assert_eq!(
        mail.wait_for(&o.owner.email, 1).await,
        1,
        "an owner is told"
    );
    assert_eq!(
        mail.wait_for(&o.issuer.email, 1).await,
        1,
        "so is the issuer"
    );
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        mail.to(&format!("@{}", o.domain)).is_empty(),
        "an address on the organization's own domain gets nothing (T12): {:?}",
        mail.sent
    );
    let (headline, _) = AlertKind::SetupLinkLocked.notice();
    assert!(mail.to(&o.issuer.email)[0]["text"]
        .as_str()
        .unwrap()
        .contains(headline));
    o.cleanup(&state).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn owners_and_issuer_without_an_issuer_mails_the_owners_only() {
    if test_database_url().is_none() {
        return;
    }
    let (base, mail) = mail_stub().await;
    let state = test_state_with(mail_config(base)).await;
    let o = alert_org(&state, true).await;
    raise(&state, &HeaderMap::new(), o.locked(None, None)).await;
    assert_eq!(mail.wait_for(&o.owner.email, 1).await, 1);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(mail.to(&o.issuer.email).is_empty(), "{:?}", mail.sent);
    assert_eq!(mail.sent.lock().unwrap().len(), 1, "only the outside owner");
    o.cleanup(&state).await;
}

/// The delivery worker suspends an organization's webhook on its 50th failed delivery in a row
/// (`site/content/docs/clients/webhooks.mdx`) and the owners are told: an `Organization.Webhook.Suspended`
/// audit row naming the organization (a `Security.Alert` for the owners), with no address of the
/// endpoint in it. A hook with 49 failures in a row that fails once more is the case; the retry
/// schedule is skipped by giving the delivery its last attempt.
#[tokio::test(flavor = "multi_thread")]
async fn the_worker_suspends_an_organization_webhook_after_fifty_failures_and_tells_the_owners() {
    use lullaby_common::webhook::HookEvent;
    use lullaby_common::Organization;
    use lullaby_storage::webhooks::{NewOrgWebhook, AUTO_SUSPEND_AFTER};

    if test_database_url().is_none() {
        return;
    }
    let state = test_state_with(|_| {}).await;
    let tag = Uuid::new_v4().simple().to_string();
    let org = Organization::new(
        format!("Alert {tag}"),
        format!("alert-{tag}"),
        Uuid::new_v4(),
    );
    state
        .storage
        .organizations()
        .create_organization(&org)
        .await
        .unwrap();
    let hook = Uuid::new_v4();
    state
        .storage
        .webhooks()
        .create_org_hook(&NewOrgWebhook {
            id: hook,
            organization_id: org.id,
            // A name that does not resolve: the attempt fails fast, nothing is sent.
            url: "https://hooks.example.invalid/in",
            secret: "whsec_dGVzdC1zZWNyZXQtdGVzdC1zZWNyZXQtMDEyMzQ1",
            events: &[HookEvent::SecurityAlert],
            include_pii: false,
            enabled: true,
            description: None,
            created_by: Uuid::new_v4(),
        })
        .await
        .unwrap();
    let alert_state = state.clone();
    assert!(state.webhook_service.set_suspended_handler(Arc::new(
        move |organization_id, webhook_id| {
            let state = alert_state.clone();
            Box::pin(async move {
                super::security_alert::raise_webhook_suspended(&state, organization_id, webhook_id)
                    .await;
            })
        }
    )));
    let delivery = state
        .storage
        .webhooks()
        .enqueue_org_test(org.id, hook)
        .await
        .unwrap()
        .expect("queued");
    // 49 failures already, and this delivery has used every attempt but its last.
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query("UPDATE webhooks SET consecutive_failures = $2 WHERE id = $1")
        .bind(hook)
        .bind(AUTO_SUSPEND_AFTER - 1)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE webhook_deliveries SET attempts = $2 WHERE id = $1")
        .bind(delivery)
        .bind(lullaby_common::webhook::MAX_ATTEMPTS - 1)
        .execute(&pool)
        .await
        .unwrap();

    let done = state
        .webhook_service
        .deliver_now(&state.storage, hook, delivery)
        .await
        .unwrap()
        .expect("the delivery");
    assert_eq!(done.status, "failed");

    let stored = state
        .storage
        .webhooks()
        .get_org_hook(org.id, hook)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.suspended_at.is_some());
    assert_eq!(stored.suspended_by.as_deref(), Some("system"));
    let events = state
        .storage
        .audit()
        .list_events(&AuditEventFilter {
            key_prefix: Some("Organization.Webhook.Suspended".to_string()),
            organization_id: Some(org.id),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(events.len(), 1, "one alert");
    let text = serde_json::to_string(&events[0]).unwrap();
    assert!(text.contains("org_webhook_suspended"), "{text}");
    assert!(!text.contains("hooks.example"), "no address: {text}");
    // The alert is a Security.Alert, so the platform's own hook hears it too.
    assert_eq!(
        HookEvent::for_audit_key("Organization.Webhook.Suspended"),
        Some(HookEvent::SecurityAlert)
    );
    let _ = state
        .storage
        .organizations()
        .delete_organization(org.id)
        .await;
}
