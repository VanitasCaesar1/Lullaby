//! The scope `org:credentials:write` (Wave 4, M1; migration 080) is one more string in the tenant
//! scope list of every owner's and admin's token, and those lists count against the 3,500-byte
//! claims budget. These tests build real claims for owners and admins and measure.
//!
//! DB-backed: return at once without `TREATO_TEST_DATABASE_URL`.

use treato_common::{MemberRole, Organization, OrganizationMember, User};
use uuid::Uuid;

use crate::handlers::claims::{
    build_treato_claims_for_session, ClaimsRequest, MAX_ENCODED_CLAIMS_BYTES, MAX_TENANTS,
};
use crate::sso_binding::SessionBinding;
use crate::test_support::{test_database_url, test_state};
use crate::AppState;

const SCOPE: &str = "org:credentials:write";
/// Encoded bytes the claims outside `treato` use (the builder's own reserve).
const RESERVE: usize = 600;

fn encoded_len(claims: &treato_auth_core::TreatoClaims) -> usize {
    (serde_json::to_vec(claims).unwrap().len() * 4).div_ceil(3)
}

/// The same claims as if the migration had never added the scope.
fn without_scope(claims: &treato_auth_core::TreatoClaims) -> treato_auth_core::TreatoClaims {
    let mut old = claims.clone();
    if let Some(active) = old.active_org.as_mut() {
        active.permissions.retain(|p| p != SCOPE);
    }
    for tenant in old.tenants.iter_mut().flatten() {
        tenant.scopes.retain(|s| s != SCOPE);
    }
    old
}

async fn user_with_seats(state: &AppState, role: MemberRole, seats: usize) -> (User, Vec<Uuid>) {
    let tag = Uuid::new_v4().simple().to_string();
    let user = User::new(format!("scope-{tag}@example.invalid"), "x".to_string());
    state.storage.users().create(&user).await.unwrap();
    crate::test_support::ensure_test_vocabulary().await;
    state
        .storage
        .rbac()
        .assign_global_role(user.id, crate::test_support::TEST_GLOBAL_ROLE, None)
        .await
        .unwrap();
    let orgs = state.storage.organizations();
    let mut ids = Vec::new();
    for n in 0..seats {
        let org = Organization::new(
            format!("Scope {tag} {n}"),
            format!("sc-{}-{n}", &tag[..12]),
            user.id,
        );
        orgs.create_organization(&org).await.unwrap();
        orgs.add_member(&OrganizationMember::new(org.id, user.id, role))
            .await
            .unwrap();
        ids.push(org.id);
    }
    (user, ids)
}

async fn cleanup(state: &AppState, user: &User, orgs: &[Uuid]) {
    for id in orgs {
        let _ = state.storage.organizations().delete_organization(*id).await;
    }
    let _ = state.storage.users().delete(user.id).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn owner_token_with_new_scope_still_fits_claims_budget() {
    if test_database_url().is_none() {
        return;
    }
    let state = test_state().await;
    let binding = SessionBinding::none();

    // Owners and admins at the usual size: three seats. The scope is in the active
    // organization's permissions and in every tenant's scopes, nothing is dropped, and there is
    // room to spare.
    for role in [MemberRole::Owner, MemberRole::Admin] {
        let (user, orgs) = user_with_seats(&state, role, 3).await;
        let claims = build_treato_claims_for_session(
            &state,
            &ClaimsRequest::new(user.id, &binding).org(Some(orgs[0]), None),
        )
        .await
        .unwrap();
        let active = claims.active_org.as_ref().unwrap();
        assert!(active.permissions.iter().any(|p| p == SCOPE), "{role:?}");
        assert!(!claims.tenants_truncated, "{role:?}");
        let tenants = claims.tenants.as_ref().unwrap();
        assert_eq!(tenants.len(), 3);
        assert!(tenants.iter().all(|t| t.scopes.iter().any(|s| s == SCOPE)));
        let used = encoded_len(&claims) + RESERVE;
        let before = encoded_len(&without_scope(&claims)) + RESERVE;
        eprintln!("{role:?} x3: {before} -> {used} of {MAX_ENCODED_CLAIMS_BYTES}");
        assert!(used <= MAX_ENCODED_CLAIMS_BYTES);
        // The scope costs one string in the active organization and one in each tenant.
        let one = SCOPE.len() + 4;
        assert!(
            used - before <= (one * 4).div_ceil(3) * 4,
            "{before} -> {used}"
        );
        cleanup(&state, &user, &orgs).await;
    }

    // Where it bites: an owner of many organizations. Scopes of every tenant are dropped, then
    // seats, when the token would not fit (`tenants_truncated`), so the budget always holds;
    // what the scope can change is the seat count at which scopes start to be dropped. Measure
    // each count and require that the budget holds and the active organization stays.
    for seats in [4, 5, 6, 7, MAX_TENANTS] {
        let (user, orgs) = user_with_seats(&state, MemberRole::Owner, seats).await;
        let claims = build_treato_claims_for_session(
            &state,
            &ClaimsRequest::new(user.id, &binding).org(Some(orgs[0]), None),
        )
        .await
        .unwrap();
        let used = encoded_len(&claims) + RESERVE;
        assert!(used <= MAX_ENCODED_CLAIMS_BYTES, "{seats} seats: {used}");
        let old = without_scope(&claims);
        eprintln!(
            "owner x{seats}: truncated={} used={used}; the same claims without the scope: {}",
            claims.tenants_truncated,
            encoded_len(&old) + RESERVE
        );
        assert!(claims.active_org.is_some());
        cleanup(&state, &user, &orgs).await;
    }
}
