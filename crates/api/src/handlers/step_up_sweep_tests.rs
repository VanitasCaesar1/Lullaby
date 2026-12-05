//! The step-up sweep: every console write (`POST`, `PUT`, `PATCH`, `DELETE` on an
//! admin-class route) is listed below with how it is gated, or why it is exempt. A route added to
//! the console without a row fails `every_console_write_has_a_step_up_row`; a route listed as
//! always gated that answers without a proof fails `every_always_gated_write_refuses_without_a_proof`.
//!
//! Exemptions are decisions, not gaps: each carries its reason, and `site/content/docs/operations/admin-console.mdx`
//! section 2 repeats them. The route tables of `ADMIN_CONSOLE_SECURITY.md` and `console_guard.rs`
//! (`CONSOLE_ROUTE_ROLES`) stay the other two places a console route is declared.

use std::collections::BTreeSet;

use axum::http::{header, Method, Request, StatusCode};
use chrono::{Duration, Utc};
use lullaby_common::{UserRole, UserStatus};
use lullaby_core::JwtService;
use serde_json::json;
use uuid::Uuid;

use super::console_guard::{ConsolePurpose, STEP_UP_HEADER, STEP_UP_MESSAGE, STEP_UP_REQUIRED};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{app_for, send, test_database_url, test_state, test_state_with};

/// How a console write is gated.
enum Rule {
    /// Every call needs a proof for this purpose (a layer in `routes.rs`).
    Always(ConsolePurpose),
    /// Only some calls do (the handler spends the proof on the destructive branch); the text says which.
    When(ConsolePurpose, &'static str),
    /// No proof, and why.
    Exempt(&'static str),
}
use Rule::{Always, Exempt, When};

const SUPPORT_REPAIR: &str =
    "Support-role repair that runs check_target and changes no secret, factor or address";
const SIGN_IN_LINK: &str =
    "Support-role repair that runs check_target; mails the person's own verified address the existing magic link and returns nothing, so it grants no access and changes no secret, factor or address";
const RECORD_ONLY: &str =
    "Operational record or workflow state; changes no access or configuration";
const READ_LIKE: &str = "A POST that only reads or tests; stores nothing";

/// Method, route template and rule of every console write (and the export, a bulk read of
/// personal data that is gated too).
const RULES: &[(&str, &str, Rule)] = &[
    ("PUT", "/admin/users/:id/status", When(ConsolePurpose::UserBan, "status is suspended; reactivating restores an account an administrator already held and needs none")),
    ("POST", "/admin/users/bulk-status", When(ConsolePurpose::UserBan, "status is suspended; reactivating needs none")),
    ("DELETE", "/admin/users/:id", Always(ConsolePurpose::UserDelete)),
    ("PUT", "/admin/users/:id/role", Always(ConsolePurpose::RoleChange)),
    ("POST", "/admin/users/:id/unlock", Exempt(SUPPORT_REPAIR)),
    ("POST", "/admin/users", Exempt("Creates a new account with the role user; no existing account or access is changed")),
    ("POST", "/admin/branding/preview", Exempt("Resolves a brand to show it; saves nothing")),
    ("POST", "/admin/clients/:client_id/branding/preview", Exempt("Resolves an app's brand to show it; saves nothing")),
    ("GET", "/admin/users/export", Always(ConsolePurpose::UsersExport)),
    ("PATCH", "/admin/users/:id", When(ConsolePurpose::UserContactChange, "the body changes email or phone")),
    ("POST", "/admin/users/:id/invite", Exempt(SUPPORT_REPAIR)),
    ("PUT", "/admin/users/:id/verification", Always(ConsolePurpose::UserVerification)),
    ("POST", "/admin/users/:id/verification-email", Exempt(SUPPORT_REPAIR)),
    ("POST", "/admin/users/:id/sign-in-link", Exempt(SIGN_IN_LINK)),
    ("POST", "/admin/users/:id/password-reset", Always(ConsolePurpose::UserPasswordReset)),
    ("PUT", "/admin/users/:id/metadata", Always(ConsolePurpose::MetadataChange)),
    ("DELETE", "/admin/users/:id/mfa/totp", Always(ConsolePurpose::MfaRemove)),
    ("DELETE", "/admin/users/:id/mfa/passkeys/:passkey_id", Always(ConsolePurpose::MfaRemove)),
    ("POST", "/admin/users/:id/sessions/revoke", Always(ConsolePurpose::SessionsRevokeAll)),
    ("POST", "/admin/setup-links/scrub-contact", Exempt("Removes a contact address from setup-link rows (privacy clean-up); keeps no copy and changes no access")),
    ("PUT", "/admin/sign-in-experience", Always(ConsolePurpose::SignInExperienceChange)),
    ("PUT", "/admin/organizations/:org_id/mfa-required", Always(ConsolePurpose::OrgMfaChange)),
    ("POST", "/admin/webhooks", Always(ConsolePurpose::WebhookChange)),
    ("PATCH", "/admin/webhooks/:id", When(ConsolePurpose::WebhookChange, "the body sends url or include_pii: true, or suspended: false on an organization's webhook; events, enabled, description and suspended: true send nothing to a new destination")),
    ("PUT", "/admin/webhooks/:id", When(ConsolePurpose::WebhookChange, "the body sends url or include_pii: true, or suspended: false on an organization's webhook")),
    ("DELETE", "/admin/webhooks/:id", Always(ConsolePurpose::WebhookChange)),
    ("POST", "/admin/webhooks/:id/rotate-secret", Always(ConsolePurpose::SecretRotate)),
    ("POST", "/admin/webhooks/:id/deliveries/:delivery_id/replay", Exempt("Queues a past delivery again to the destination already approved")),
    ("POST", "/admin/webhooks/:id/test", Exempt("Sends one synthetic event to the destination already approved")),
    ("POST", "/admin/signing-keys/rotate", Always(ConsolePurpose::SigningKeyRotate)),
    ("POST", "/admin/signing-keys/:kid/revoke", Always(ConsolePurpose::SigningKeyRevoke)),
    ("PUT", "/admin/organizations/:org_id/branding", Always(ConsolePurpose::BrandingChange)),
    ("DELETE", "/admin/organizations/:org_id/branding", Always(ConsolePurpose::BrandingChange)),
    ("POST", "/admin/management-keys", When(ConsolePurpose::ManagementKeyChange, "every create, after the body, the scopes and the key limit are checked, so a refused create keeps the proof")),
    ("DELETE", "/admin/management-keys/:id", Exempt("Revoking a management key only takes access away")),
    ("POST", "/admin/log-streams", Always(ConsolePurpose::LogStreamChange)),
    ("PATCH", "/admin/log-streams/:id", Always(ConsolePurpose::LogStreamChange)),
    ("DELETE", "/admin/log-streams/:id", Always(ConsolePurpose::LogStreamChange)),
    ("POST", "/admin/log-streams/:id/test", Always(ConsolePurpose::LogStreamChange)),
    ("PUT", "/admin/messaging/:channel", Always(ConsolePurpose::MessagingChange)),
    ("DELETE", "/admin/messaging/:channel", Always(ConsolePurpose::MessagingChange)),
    ("POST", "/admin/messaging/:channel/test", Exempt("Sends one fixed test message, with no link or code, through the provider already approved to the address or number the administrator types; five an hour per administrator; stores nothing but the delivery outcome")),
    ("PUT", "/admin/branding", Always(ConsolePurpose::BrandingChange)),
    ("DELETE", "/admin/branding", Always(ConsolePurpose::BrandingChange)),
    ("PUT", "/admin/clients/:client_id/branding", Always(ConsolePurpose::BrandingChange)),
    ("DELETE", "/admin/clients/:client_id/branding", Always(ConsolePurpose::BrandingChange)),
    ("POST", "/admin/branding/assets", Exempt("Stores an image or font that is checked by its bytes (SVG element by element) and shows nowhere until a branding save, which needs a proof, names it; 200 files at most")),
    ("DELETE", "/admin/branding/assets/:id", Exempt("Refused while any branding names the file, so it changes no page; the upload it removes needed no proof either")),
    ("POST", "/admin/authz/outbox/:id/retry", Always(ConsolePurpose::AuthzRepair)),
    ("POST", "/admin/authz/reconcile", Always(ConsolePurpose::AuthzRepair)),
    ("POST", "/admin/secrets/rotate", Always(ConsolePurpose::SecretRotate)),
    ("PUT", "/admin/retention/:class", Always(ConsolePurpose::RetentionChange)),
    ("POST", "/admin/erasure-jobs/:id/cancel", Always(ConsolePurpose::ErasureCancel)),
    ("POST", "/admin/incidents", Exempt(RECORD_ONLY)),
    ("PUT", "/admin/incidents/:id", Exempt(RECORD_ONLY)),
    ("POST", "/admin/impersonate/:user_id", Always(ConsolePurpose::ImpersonationStart)),
    ("DELETE", "/admin/impersonate/sessions/:session_id", Always(ConsolePurpose::ImpersonationEnd)),
    ("POST", "/admin/impersonate/sessions/:session_id/revoke", Always(ConsolePurpose::ImpersonationEnd)),
    ("POST", "/admin/ldap/test", Exempt(READ_LIKE)),
    ("POST", "/admin/clients/:client_id/rotate-secret", Always(ConsolePurpose::SecretRotate)),
    ("PUT", "/admin/clients/:client_id/jwt-template", Always(ConsolePurpose::ClientChange)),
    ("DELETE", "/admin/clients/:client_id/jwt-template", Always(ConsolePurpose::ClientChange)),
    ("POST", "/admin/clients/:client_id/jwt-template/preview", Exempt(READ_LIKE)),
    ("POST", "/admin/developer-scopes", Always(ConsolePurpose::DeveloperScopeChange)),
    ("PUT", "/admin/developer-scopes/:name", Always(ConsolePurpose::DeveloperScopeChange)),
    ("DELETE", "/admin/developer-scopes/:name", Always(ConsolePurpose::DeveloperScopeChange)),
    ("POST", "/admin/global-roles", Always(ConsolePurpose::AccessCatalogChange)),
    ("PUT", "/admin/global-roles/:name", Always(ConsolePurpose::AccessCatalogChange)),
    ("DELETE", "/admin/global-roles/:name", Always(ConsolePurpose::AccessCatalogChange)),
    ("POST", "/admin/organization-scopes", Always(ConsolePurpose::AccessCatalogChange)),
    ("PUT", "/admin/organization-scopes/:name", Always(ConsolePurpose::AccessCatalogChange)),
    ("DELETE", "/admin/organization-scopes/:name", Always(ConsolePurpose::AccessCatalogChange)),
    ("POST", "/admin/organization-roles", Always(ConsolePurpose::AccessCatalogChange)),
    ("PUT", "/admin/organization-roles/:name", Always(ConsolePurpose::AccessCatalogChange)),
    ("DELETE", "/admin/organization-roles/:name", Always(ConsolePurpose::AccessCatalogChange)),
    ("DELETE", "/admin/sessions/:id", Exempt("Ends one session; Support-role repair that grants nothing and the person signs in again")),
    ("PUT", "/admin/organizations/:org_id/metadata", Always(ConsolePurpose::MetadataChange)),
    ("POST", "/admin/organizations/:org_id/restore", Always(ConsolePurpose::OrgRestore)),
    ("PUT", "/admin/upstream-providers/:id", Always(ConsolePurpose::UpstreamChange)),
    ("DELETE", "/admin/upstream-providers/:id", Always(ConsolePurpose::UpstreamChange)),
    ("POST", "/clients", When(ConsolePurpose::ClientChange, "the body has first_party: true; any other client needs the user's consent and cannot skip it")),
    ("PUT", "/clients/:client_id", Always(ConsolePurpose::ClientChange)),
    ("DELETE", "/clients/:client_id", Always(ConsolePurpose::ClientDelete)),
    ("POST", "/clients/register", Exempt("Dynamic registration makes a third-party client (consent required, never first-party)")),
    ("POST", "/admin/consent-notices", Always(ConsolePurpose::ConsentNoticePublish)),
    ("PUT", "/admin/rights-requests/:id", Exempt(RECORD_ONLY)),
    ("PUT", "/admin/users/:id/minor", Always(ConsolePurpose::UserMinorChange)),
];

fn is_write(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
}

async fn recorded() -> BTreeSet<(String, String)> {
    let (_, recorded) = crate::routes::create_router_recorded(test_state().await);
    recorded
        .iter()
        .filter(|r| r.class == crate::route_policy::RouteClass::Admin)
        .map(|r| (r.method.to_string(), r.path.to_string()))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn every_console_write_has_a_step_up_row() {
    let routes = recorded().await;
    let rows: BTreeSet<(String, String)> = RULES
        .iter()
        .map(|(m, p, _)| (m.to_string(), p.to_string()))
        .collect();
    assert_eq!(rows.len(), RULES.len(), "a route has two rows");
    let missing: Vec<String> = routes
        .iter()
        .filter(|(m, _)| is_write(m))
        .filter(|r| !rows.contains(*r))
        .map(|(m, p)| format!("{m} {p}"))
        .collect();
    assert!(
        missing.is_empty(),
        "console writes with no row in step_up_sweep_tests::RULES (gate them or exempt them with a reason): {missing:?}"
    );
    let stale: Vec<String> = rows
        .iter()
        .filter(|r| !routes.contains(*r))
        .map(|(m, p)| format!("{m} {p}"))
        .collect();
    assert!(
        stale.is_empty(),
        "rows for routes that do not exist: {stale:?}"
    );
    for (m, p, rule) in RULES {
        match rule {
            Exempt(reason) => assert!(reason.len() > 15, "{m} {p}: say why"),
            When(purpose, reason) => {
                assert!(reason.len() > 15, "{m} {p}: say which calls");
                assert!(lullaby_common::step_up::valid_step_up_purpose(
                    purpose.as_str()
                ));
            }
            Always(_) => {}
        }
    }
}

/// `:param` segments filled with something no row has; the gate answers before the handler reads
/// the path.
fn fill(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            if seg.starts_with(':') {
                Uuid::nil().to_string()
            } else {
                seg.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[tokio::test(flavor = "multi_thread")]
async fn every_always_gated_write_refuses_without_a_proof() {
    if test_database_url().is_none() {
        return;
    }
    let mut state = test_state_with(|c| c.security.console_step_up_required = true).await;
    // About a hundred console calls from one address.
    state.admin_rate_limiter =
        std::sync::Arc::new(crate::ratelimit::AdminRateLimiter::new(1_000_000, 60));
    let app = app_for(state.clone()).await;
    let owner = make_user(&state, UserStatus::Active, UserRole::SuperAdmin).await;
    let (token, session) = session_token(&state, &owner).await;
    // A proof for a purpose no row below uses as its own.
    let other = |purpose: ConsolePurpose| {
        ConsolePurpose::ALL
            .into_iter()
            .find(|p| *p != purpose)
            .expect("more than one purpose")
    };
    for (method, path, rule) in RULES {
        let Always(purpose) = rule else { continue };
        let uri = fill(path);
        let send_it = |proof: Option<&str>| {
            let mut b = Request::builder()
                .method(Method::from_bytes(method.as_bytes()).expect("method"))
                .uri(&uri)
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json");
            if let Some(p) = proof {
                b = b.header(STEP_UP_HEADER, p);
            }
            b.body(axum::body::Body::from(json!({}).to_string()))
                .expect("request")
        };
        let res = send(&app, send_it(None)).await;
        assert!(
            res.status == StatusCode::FORBIDDEN
                && res.json() == json!({ "error": STEP_UP_REQUIRED, "message": STEP_UP_MESSAGE }),
            "{method} {path} without a proof: {} {}",
            res.status,
            res.text()
        );
        let wrong = format!("spt_{}", Uuid::new_v4());
        state
            .storage
            .step_up_proofs()
            .insert_step_up_proof(
                &JwtService::hash_refresh_token(&wrong),
                owner.id,
                session,
                other(*purpose).as_str(),
                Utc::now() + Duration::seconds(300),
            )
            .await
            .expect("store proof");
        let res = send(&app, send_it(Some(&wrong))).await;
        assert!(
            res.status == StatusCode::FORBIDDEN
                && res.json() == json!({ "error": STEP_UP_REQUIRED, "message": STEP_UP_MESSAGE }),
            "{method} {path} with a proof for another purpose: {} {}",
            res.status,
            res.text()
        );
    }
    let _ = state.storage.users().delete(owner.id).await;
}
