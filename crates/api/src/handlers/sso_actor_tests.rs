//! The actor types of phase D, D2: a setup-link actor audits as `setup_link` with no name, has no
//! user id, and cannot become the member actor the owner-only operations take.
//!
//! The DB-backed test is skipped without `LULLABY_TEST_DATABASE_URL`; the others run anywhere.

use axum::http::{Method, StatusCode};
use lullaby_common::audit::{AuditActor, AuditEvent};
use lullaby_common::UserRole;
use serde_json::Value;
use uuid::Uuid;

use super::sso_draft::{Actor, MemberActor};
use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
use crate::test_support::{app_for, test_database_url, test_state};

#[test]
fn a_setup_link_actor_audits_as_setup_link_with_no_name() {
    let link = Uuid::new_v4();
    let audit = Actor::SetupLink(link).audit();
    assert_eq!(audit.kind.as_str(), "setup_link");
    assert_eq!(audit.id, link.to_string());
    assert_eq!(audit.name, None, "never an address or a label");
    let json = serde_json::to_value(&audit).unwrap();
    assert_eq!(json["type"], "setup_link");
    assert!(json.get("name").is_none(), "{json}");
    // The other two keep their types.
    let id = Uuid::new_v4();
    assert_eq!(Actor::User(id).audit().kind.as_str(), "user");
    assert_eq!(Actor::PlatformAdmin(id).audit().kind.as_str(), "admin");
}

#[test]
fn user_id_is_none_for_a_setup_link() {
    let id = Uuid::new_v4();
    assert_eq!(Actor::SetupLink(id).user_id(), None);
    assert_eq!(Actor::User(id).user_id(), Some(id));
    assert_eq!(Actor::PlatformAdmin(id).user_id(), Some(id));
}

#[test]
fn as_member_is_none_for_a_setup_link() {
    let id = Uuid::new_v4();
    assert_eq!(Actor::SetupLink(id).as_member(), None);
    assert_eq!(Actor::User(id).as_member(), Some(MemberActor::User(id)));
    assert_eq!(
        Actor::PlatformAdmin(id).as_member(),
        Some(MemberActor::PlatformAdmin(id))
    );
    assert_eq!(Actor::from(MemberActor::User(id)), Actor::User(id));
}

/// Source files of the handlers that call `require_owner`, with how many times. A new call in
/// any other file (or a new one in these) fails the test, so whoever adds an owner-only handler
/// reads this and `require_owner`'s return type.
const OWNER_ONLY_CALLERS: &[(&str, &str, usize)] = &[
    ("sso_approval.rs", include_str!("sso_approval.rs"), 2),
    ("sso_domain.rs", include_str!("sso_domain.rs"), 2),
    ("sso_key.rs", include_str!("sso_key.rs"), 1),
    ("sso_policy.rs", include_str!("sso_policy.rs"), 1),
    // `sso.rs` also asks it in `get_sso_config`, only to tell the console how the caller changes
    // the SP key (`sp_key.change_as`); the answer is not used to authorize anything.
    ("sso.rs", include_str!("sso.rs"), 2),
    // The owner's side of the IT setup link (D4): issue and revoke, each holding the member actor.
    ("setup_link.rs", include_str!("setup_link.rs"), 2),
    // The owner's side of the SAML SP key life cycle (phase C, C9): rotate, promote, cancel and
    // revoke share one `check`, which holds the member actor.
    ("sso_sp_key.rs", include_str!("sso_sp_key.rs"), 1),
    // The owner's side of directory sync (E2b): create the directory, make and revoke a token. The
    // cores take an `Actor` so the setup portal can call them; these three routes hold a member.
    ("scim_admin.rs", include_str!("scim_admin.rs"), 3),
    // Group-to-role mappings (E8): make and delete, each holding the member actor.
    ("scim_mappings.rs", include_str!("scim_mappings.rs"), 2),
    // The switch and its dry run (E5a): the dry run and every state change that is not a pause.
    ("scim_authority.rs", include_str!("scim_authority.rs"), 3),
];

fn count_calls(source: &str) -> usize {
    // A call is `require_owner(` that is not the definition and not part of a longer name
    // (`require_owner_authority`).
    source
        .match_indices("require_owner(")
        .filter(|(at, _)| {
            let before = &source[..*at];
            !before.ends_with("fn ") && !before.ends_with(|c: char| c.is_alphanumeric() || c == '_')
        })
        .count()
}

#[test]
fn owner_only_handlers_hold_a_member_actor() {
    // 1. The type: `require_owner` returns a `MemberActor`, which has no setup-link variant.
    let approval = include_str!("sso_approval.rs");
    let at = approval
        .find("fn require_owner(")
        .expect("require_owner is defined in sso_approval.rs");
    let signature = &approval[at..at + approval[at..].find('{').expect("a body")];
    assert!(
        signature.contains("Result<MemberActor, ApiError>"),
        "require_owner must return MemberActor: {signature}"
    );
    let draft = include_str!("sso_draft.rs");
    let member = &draft[draft.find("pub enum MemberActor").expect("MemberActor")..];
    let member = &member[..member.find('}').expect("end of enum")];
    assert!(!member.contains("SetupLink"), "{member}");
    let actor_impl = &draft[draft.find("impl Actor {").expect("impl Actor")..];
    let actor_impl = &actor_impl[..actor_impl.find("\n}\n").expect("end of impl")];
    assert!(
        !actor_impl.contains("fn id("),
        "Actor::id() is gone (B1): a link id must not pass for a user id"
    );

    // 2. Every caller is listed, and the result is used or deliberately checked: the owner-only
    //    handlers pass `.id()` of the member actor to storage, never `Actor::user_id`.
    for (file, source, expected) in OWNER_ONLY_CALLERS {
        assert_eq!(
            count_calls(source),
            *expected,
            "{file}: the owner-only call sites changed; read this test"
        );
    }
    // 3. No other handler calls it.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![dir];
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(&path).expect("readable source dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !name.ends_with(".rs")
                || name.ends_with("_tests.rs")
                || name == "sso_actor_tests.rs"
                || OWNER_ONLY_CALLERS.iter().any(|(f, _, _)| *f == name)
            {
                continue;
            }
            let source = std::fs::read_to_string(&path).expect("readable source");
            assert_eq!(
                count_calls(&source),
                0,
                "{name} calls require_owner but is not listed in OWNER_ONLY_CALLERS"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn events_api_returns_actor_type_setup_link_and_filters_by_the_link_id() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let (admin, token) = user_with_token(&state, UserRole::Admin).await;
    let link = Uuid::new_v4();
    let org = Uuid::new_v4();
    for _ in 0..2 {
        let event = AuditEvent::new("Organization.Domain.Added")
            .actor(Actor::SetupLink(link).audit())
            .target(lullaby_common::audit::AuditTarget::new("organization", org));
        state.storage.audit().record_event(&event).await.unwrap();
    }
    // Another actor's row does not show under the link's id.
    let other =
        AuditEvent::new("Organization.Domain.Added").actor(AuditActor::user(Uuid::new_v4()));
    state.storage.audit().record_event(&other).await.unwrap();

    let uri = format!("/admin/audit/events?actor_id={link}");
    let res = authed(&app, Method::GET, &uri, &token, None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body: Value = res.json();
    let events = body["events"].as_array().expect("events");
    assert_eq!(events.len(), 2, "{body}");
    for e in events {
        assert_eq!(e["actor"]["type"], "setup_link", "{e}");
        assert_eq!(e["actor"]["id"], link.to_string());
        assert!(e["actor"].get("name").is_none_or(|n| n.is_null()), "{e}");
    }
    let _ = state.storage.users().delete(admin.id).await;
}
