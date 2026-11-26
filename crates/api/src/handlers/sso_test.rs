//! Test sign-ins of an organization's SSO connection (enterprise SSO design, Phase B, commit B2).
//!
//! An administrator proves a connection works before anyone depends on it, against the draft
//! before it is approved and against the live connection after:
//!
//! 1. `POST /organizations/:org_id/sso/tests {target, return_to}` (an owner, an admin or a
//!    platform admin; `return_to` is a path on this site, as for re-authentication) saves a login
//!    state that says what is under test, at which version and who started it
//!    (`sso_login_states.test_*`), and answers `{redirect}` to the IdP with the binding cookie.
//!    It does not ask the launch gate (a test creates no session, so no token reaches the
//!    backend) and works with no live connection at all. Budgets: an admin who is not an owner
//!    gets 10 starts per organization per hour (`429 sso_test_budget`); owners and platform
//!    admins are exempt from that budget; every start counts against 30 per client address per
//!    hour (the route is protected, so the public `sso` tier does not cover it).
//! 2. The ACS and the OIDC callback read the login state first. A test state skips the launch
//!    gate and the live-connection check and loads the connection it names (the draft, whose
//!    version must still match, or the live connection at the version tested); every other
//!    state keeps today's gate and checks. The IdP's answer is verified as for a sign-in, then
//!    `sso_flow::dry_run` says what a sign-in would have done. **Nothing is created**: no user,
//!    session, handoff, link, pending link or seat.
//! 3. The verdict is stored as a masked result (`sso_test_results`) and the browser goes to
//!    `303 <return_to>#test=<id>`. A test is `verified` when the IdP's response verified and a
//!    subject and an address were mapped, whatever the sign-in would have decided about the
//!    tester; a response that did not verify, or that lacks a subject or an address, is `failed`
//!    with a short reason.
//!
//! The result holds the masked address, the names (never the values) of the attributes or claims
//! the IdP sent, whether it said the person used more than one factor, and the verdict
//! (`would_sign_in`, `would_provision`, `would_need_proof`, `refused:<code>`).
//! `GET /organizations/:org_id/sso/tests` lists the newest ten, for owners, admins and platform
//! admins.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use lullaby_common::audit::{key as audit_key, AuditActor, AuditEvent, AuditTarget};
use lullaby_common::{MemberRole, MemberStatus, Organization, SsoConfig, SsoLoginState};
use lullaby_storage::NewSsoTestResult;

use super::sso::{mask_email, require_org_admin, Start};
use super::sso_draft::{actor_for, Actor};
use super::sso_flow::Verdict;
use crate::error::ApiError;
use crate::AppState;

/// Results `GET .../sso/tests` answers.
const LIST_LIMIT: i64 = 10;
/// Attribute or claim names kept in a result, and the longest one kept whole.
const MAX_NAMES: usize = 64;
const MAX_NAME_LEN: usize = 128;

/// Which connection a test runs against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TestTarget {
    Draft,
    Live,
}

impl TestTarget {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Live => "live",
        }
    }

    pub(super) fn parse(label: &str) -> Option<Self> {
        match label {
            "draft" => Some(Self::Draft),
            "live" => Some(Self::Live),
            _ => None,
        }
    }
}

/// What a login state started for a test carries to the callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TestState {
    pub target: TestTarget,
    /// The draft's version, or the live version at the start.
    pub version: i64,
    /// The user who started the test; `None` for a setup link (its id is not a user's).
    pub actor_id: Option<Uuid>,
    /// The setup link that started the test (phase D, migration 086).
    pub setup_link_id: Option<Uuid>,
    /// A path on this site: where the browser lands with `#test=<id>`.
    pub return_to: String,
}

impl TestState {
    /// The test a login state was started for, if it was. It fails closed: a state that names a
    /// target is a test even when the rest of its columns are missing, because treating it as a
    /// sign-in would create a session.
    pub(super) fn of(state: &SsoLoginState) -> Option<Self> {
        let label = state.test_target.as_deref()?;
        Some(Self {
            // An unknown target cannot be written (the column is checked); read it as the draft,
            // which is the connection that is not live.
            target: TestTarget::parse(label).unwrap_or(TestTarget::Draft),
            version: state.test_version.unwrap_or_default(),
            actor_id: state.test_actor_id,
            setup_link_id: state.test_setup_link_id,
            return_to: state
                .redirect_uri
                .clone()
                .filter(|p| super::sso_reauth::valid_return_to(p))
                .unwrap_or_else(|| "/".to_string()),
        })
    }
}

/// The connection a test state names, read now: the draft only while it is still at the version
/// that was started, the live connection only while it is still at the version that was started.
/// The error is the reason a `failed` result records.
pub(super) async fn config_under_test(
    state: &AppState,
    org: &Organization,
    test: &TestState,
) -> Result<SsoConfig, &'static str> {
    match test.target {
        TestTarget::Draft => match state.storage.sso_drafts().get(org.id).await {
            Ok(Some(draft)) if draft.version == test.version => Ok(draft.config),
            Ok(_) => Err("draft_changed"),
            Err(e) => {
                tracing::error!(org_id = %org.id, error = %e, "SSO draft unreadable for a test");
                Err("storage_error")
            }
        },
        TestTarget::Live => {
            let Some(config) = org.sso_config.clone() else {
                return Err("live_changed");
            };
            match state.storage.organizations().sso_versions(org.id).await {
                Ok(Some(v)) if v.config_version == test.version => Ok(config),
                Ok(_) => Err("live_changed"),
                Err(e) => {
                    tracing::error!(org_id = %org.id, error = %e, "SSO version unreadable for a test");
                    Err("storage_error")
                }
            }
        }
    }
}

/// What a verified IdP answer showed, before it is masked into a result.
pub(super) struct Observed {
    /// The mapped address (masked when stored).
    pub email: String,
    /// The names of the attributes or claims the IdP sent.
    pub names: Vec<String>,
    pub idp_mfa: bool,
    /// The cipher the assertion was encrypted with (`aes128-cbc`, `aes128-gcm`): a name only.
    /// `None` for a plaintext assertion and for OIDC.
    pub encrypted_with: Option<String>,
    pub verdict: Verdict,
}

impl Observed {
    fn result(&self) -> Value {
        let mut names: Vec<String> = self
            .names
            .iter()
            .map(|n| n.chars().take(MAX_NAME_LEN).collect::<String>())
            .collect();
        names.sort();
        names.dedup();
        names.truncate(MAX_NAMES);
        json!({
            "email": mask_email(&self.email),
            "attributes": names,
            "idp_mfa": self.idp_mfa,
            "encrypted": self.encrypted_with.is_some(),
            "encryption_algorithm": self.encrypted_with,
            "verdict": self.verdict.label(),
        })
    }
}

/// How a test ended.
enum Ended<'a> {
    Verified(Observed),
    /// The reason, and, for a refused cipher, its name.
    Failed(&'a str, Option<&'a str>, Option<Value>),
}

/// Store the result of a test and send the browser back to the page that started it.
async fn finish(
    state: &AppState,
    headers: &HeaderMap,
    org: &Organization,
    test: &TestState,
    ended: Ended<'_>,
) -> Result<Response, ApiError> {
    let (verified, reason, idp_mfa, result) = match &ended {
        Ended::Verified(observed) => (true, None, Some(observed.idp_mfa), observed.result()),
        Ended::Failed(reason, detail, algorithms) => (false, Some(*reason), None, {
            let mut result = match detail {
                Some(name) => json!({ "reason": reason, "encryption_algorithm": name }),
                None => json!({ "reason": reason }),
            };
            if let (Some(algorithms), Some(map)) = (algorithms, result.as_object_mut()) {
                map.insert("encryption".into(), algorithms.clone());
            }
            result
        }),
    };
    let id = state
        .storage
        .sso_tests()
        .insert(&NewSsoTestResult {
            organization_id: org.id,
            target: test.target.label().to_string(),
            version: test.version,
            actor_id: test.actor_id.filter(|id| !id.is_nil()),
            setup_link_id: test.setup_link_id,
            verified,
            reason: reason.map(str::to_string),
            idp_mfa,
            result,
        })
        .await?;
    // A link's test is audited as the link, never as a user (and never with a name).
    let actor = match test.setup_link_id {
        Some(link) => Actor::SetupLink(link).audit(),
        None => AuditActor::user(test.actor_id.unwrap_or_default()),
    };
    let event = AuditEvent::new(audit_key::ORGANIZATION_SSO_TEST_RUN)
        .actor(actor)
        .target(AuditTarget::new("organization", org.id))
        .org(org.id)
        .metadata(json!({
            "target": test.target.label(),
            "version": test.version,
            "status": if verified { "verified" } else { "failed" },
            "reason": reason,
            "via": test.setup_link_id.map(|_| "setup_link"),
        }));
    let event = super::console_audit::with_request(event, headers);
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(organization_id = %org.id, error = %e, "Failed to audit an SSO test");
    }
    Ok(Redirect::to(&format!("{}#test={id}", test.return_to)).into_response())
}

/// The IdP's answer verified, and a subject and an address were mapped.
pub(super) async fn finish_verified(
    state: &AppState,
    headers: &HeaderMap,
    org: &Organization,
    test: &TestState,
    observed: Observed,
) -> Result<Response, ApiError> {
    finish(state, headers, org, test, Ended::Verified(observed)).await
}

/// The test did not get as far as a verified answer with a subject and an address. `reason` is
/// the short code the audit event of a refused sign-in would carry.
pub(super) async fn finish_failed(
    state: &AppState,
    headers: &HeaderMap,
    org: &Organization,
    test: &TestState,
    reason: &str,
) -> Result<Response, ApiError> {
    finish_failed_with(state, headers, org, test, reason, None, None).await
}

/// [`finish_failed`], also recording the name of the cipher the connection refused (a fixed name
/// like `aes256-cbc`, never input) and, when known, the `encryption` object of the algorithm
/// identifiers the assertion asked for.
pub(super) async fn finish_failed_with(
    state: &AppState,
    headers: &HeaderMap,
    org: &Organization,
    test: &TestState,
    reason: &str,
    detail: Option<&str>,
    algorithms: Option<Value>,
) -> Result<Response, ApiError> {
    tracing::warn!(org_id = %org.id, reason, "SSO test failed");
    finish(
        state,
        headers,
        org,
        test,
        Ended::Failed(reason, detail, algorithms),
    )
    .await
}

// ============================================================================
// Routes
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct StartTestRequest {
    pub target: String,
    pub return_to: String,
}

fn budget_exhausted() -> ApiError {
    ApiError::coded(
        StatusCode::TOO_MANY_REQUESTS,
        "sso_test_budget",
        "Too many test sign-ins this hour. Ask an owner, or try again later",
    )
}

/// Whether the caller is exempt from the per-organization budget: a platform admin acting by
/// that power, or an owner of the organization (`owner_id` or an Owner seat).
async fn exempt_from_budget(
    state: &AppState,
    org: &Organization,
    actor: Actor,
) -> Result<bool, ApiError> {
    if matches!(actor, Actor::PlatformAdmin(_)) {
        return Ok(true);
    }
    // A setup link is nobody's owner: it is never exempt.
    let Some(user_id) = actor.user_id() else {
        return Ok(false);
    };
    if org.owner_id == user_id {
        return Ok(true);
    }
    Ok(state
        .storage
        .organizations()
        .get_member(org.id, user_id)
        .await?
        .is_some_and(|m| m.status == MemberStatus::Active && m.role == MemberRole::Owner))
}

/// Start a test of `target` for `org`. The core: authorization (an owner, an admin or a platform
/// admin of the organization) stays in the handler.
pub(super) async fn run_test(
    state: &AppState,
    headers: &HeaderMap,
    org: Organization,
    actor: Actor,
    target: TestTarget,
    return_to: String,
) -> Result<Response, ApiError> {
    // Every start counts against the address, owners included.
    let ip = crate::client_ip::from_headers(headers);
    let ip_key = if ip.is_empty() {
        "unknown"
    } else {
        ip.as_str()
    };
    if !state
        .public_rate_limiter
        .sso_test_ip()
        .check_shared(&state.cache, ip_key)
        .await
    {
        tracing::warn!(org_id = %org.id, "SSO test starts of an address exceeded");
        return Err(ApiError::coded(
            StatusCode::TOO_MANY_REQUESTS,
            "sso_test_rate_limited",
            "Too many test sign-ins from this address. Try again later",
        ));
    }
    if let Actor::SetupLink(link_id) = actor {
        // A link tests the draft only, and has a budget of its own that never touches the
        // organization's (which an outsider would otherwise spend for the owners).
        if target == TestTarget::Live {
            return Err(ApiError::coded(
                StatusCode::FORBIDDEN,
                "setup_link_test_draft_only",
                "A setup link can test the draft, not the live connection",
            ));
        }
        if !state
            .public_rate_limiter
            .setup_link_test()
            .check_shared(&state.cache, &link_id.to_string())
            .await
        {
            tracing::warn!(link_id = %link_id, "Setup link test budget exceeded");
            return Err(budget_exhausted());
        }
    } else if !exempt_from_budget(state, &org, actor).await?
        && !state
            .public_rate_limiter
            .sso_test()
            .check_shared(&state.cache, &org.id.to_string())
            .await
    {
        tracing::warn!(org_id = %org.id, "SSO test budget of an organization exceeded");
        return Err(budget_exhausted());
    }
    super::organizations::require_active_for_sign_in(&org)?;

    let (config, version) = match target {
        TestTarget::Draft => {
            let draft = state
                .storage
                .sso_drafts()
                .get(org.id)
                .await?
                .ok_or_else(|| {
                    ApiError::not_found("draft_not_found", "There is no pending draft to test")
                })?;
            (draft.config, draft.version)
        }
        TestTarget::Live => {
            let config = org
                .sso_config
                .clone()
                .ok_or_else(|| ApiError::bad_request("sso_not_configured", "SSO not configured"))?;
            let version = state
                .storage
                .organizations()
                .sso_versions(org.id)
                .await?
                .map_or(0, |v| v.config_version);
            (config, version)
        }
    };
    let start = Start {
        flow_id: None,
        login_hint: None,
        reauth: None,
        test: Some(TestState {
            target,
            version,
            actor_id: actor.user_id(),
            setup_link_id: actor.setup_link_id(),
            return_to,
        }),
    };
    let started = super::sso::begin_with(state, &org, &config, start).await?;
    super::sso::started_response(started)
}

/// `POST /organizations/:org_id/sso/tests {target, return_to}`: `200 {redirect}`.
pub async fn start_test(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    headers: HeaderMap,
    Path(org_id): Path<Uuid>,
    Json(req): Json<StartTestRequest>,
) -> Result<Response, ApiError> {
    let org = require_org_admin(&state, user_id, org_id).await?;
    let actor = actor_for(&state, user_id, org_id).await?;
    let Some(target) = TestTarget::parse(&req.target) else {
        return Err(ApiError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_test_target",
            "target must be draft or live",
        ));
    };
    if !super::sso_reauth::valid_return_to(&req.return_to) {
        return Err(ApiError::coded(
            StatusCode::BAD_REQUEST,
            "invalid_return_to",
            "return_to must be a path on this site.",
        ));
    }
    run_test(&state, &headers, org, actor, target, req.return_to).await
}

/// `GET /organizations/:org_id/sso/tests`: `{results: [...]}`, the newest ten.
pub async fn list_tests(
    State(state): State<AppState>,
    axum::Extension(user_id): axum::Extension<Uuid>,
    Path(org_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    require_org_admin(&state, user_id, org_id).await?;
    let results = state.storage.sso_tests().list(org_id, LIST_LIMIT).await?;
    let results: Vec<Value> = results
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id,
                "target": r.target,
                "version": r.version,
                "status": r.status,
                "reason": r.reason,
                "idp_mfa": r.idp_mfa,
                "result": r.result,
                "created_at": r.created_at,
            })
        })
        .collect();
    Ok(Json(json!({ "results": results })))
}
