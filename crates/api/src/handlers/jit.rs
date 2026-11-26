//! Just-in-time organization membership by verified email domain.
//!
//! An organization can list email domains it has verified (`organization_jit_domains`) and the
//! roles people from those domains receive (`organization_jit_roles`). [`apply_jit_membership`]
//! is the one function the sign-up and first-login paths call once a user's email is verified:
//! email sign-up completion, a user's first email-code login, and social sign-in with a
//! provider-verified email. It never runs for phone-only accounts or unverified emails.

use treato_common::audit::AuditEvent;
use treato_common::{AuditAction, AuditLog, User, UserStatus};
use uuid::Uuid;

use super::organizations::ADMIN_SCOPES;
use crate::AppState;

/// Add `user` to the organization that has verified their email domain for auto-join, with
/// the organization's auto-join roles, and write an audit event. Returns the organization
/// joined, or `None` when nothing applied: phone-only account, unverified email, inactive
/// account, no matching verified domain, or the user already has a membership there (a
/// suspended member is not re-admitted).
///
/// Best effort: a storage failure is logged and never blocks the sign-in. Roles that carry
/// administrative scopes are never granted this way, whatever the configuration says.
pub async fn apply_jit_membership(state: &AppState, user: &User) -> Option<Uuid> {
    if user.is_phone_only() || !user.email_verified || user.status != UserStatus::Active {
        return None;
    }
    let (_, domain) = user.email.trim().rsplit_once('@')?;
    let domain = domain.trim().to_lowercase();
    if domain.is_empty() {
        return None;
    }

    let orgs = state.storage.organizations();
    let org_id = match orgs.jit_org_for_email_domain(&domain).await {
        Ok(Some(org_id)) => org_id,
        Ok(None) => return None,
        Err(e) => {
            tracing::error!(user_id = %user.id, error = %e, "Auto-join domain lookup failed");
            return None;
        }
    };
    // An authoritative directory makes the seats; a sign-in never joins an organization by domain.
    match super::scim_authority::directory_authoritative(state, org_id).await {
        Ok(false) => {}
        Ok(true) => return None,
        Err(_) => return None,
    }
    let deny: Vec<String> = ADMIN_SCOPES.iter().map(|s| s.to_string()).collect();
    let roles = match orgs.join_via_jit(org_id, user.id, &deny).await {
        Ok(Some(roles)) => roles,
        Ok(None) => return None,
        Err(e) => {
            tracing::error!(user_id = %user.id, org_id = %org_id, error = %e, "Auto-join failed");
            return None;
        }
    };

    let audit =
        AuditLog::new(user.id, AuditAction::OrganizationMemberRolesChanged).with_details(&format!(
            "organization.member.jit_joined org_id={org_id} roles={}",
            roles.join(",")
        ));
    // Named for the organization joined, so the events feed and its webhooks see the seat.
    let event = AuditEvent::from(&audit).org(org_id);
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!(user_id = %user.id, error = %e, "Failed to write auto-join audit event");
    }
    tracing::info!(user_id = %user.id, org_id = %org_id, "User joined organization by verified email domain");
    Some(org_id)
}

#[cfg(test)]
mod tests {
    //! DB-backed: each test returns at once when `TREATO_TEST_DATABASE_URL` is unset.

    use treato_common::{
        AuditAction, DomainVerification, MemberStatus, Organization, OrganizationKind,
        OrganizationRole, User, VerificationMethod,
    };

    use super::*;
    use crate::test_support::{test_database_url, test_state};

    async fn org(state: &AppState) -> Organization {
        let tag = Uuid::new_v4().simple().to_string();
        let mut org = Organization::new(format!("JIT {tag}"), format!("jit-{tag}"), Uuid::new_v4());
        org.kind = OrganizationKind::Clinic;
        state
            .storage
            .organizations()
            .create_organization(&org)
            .await
            .unwrap();
        org
    }

    /// Verify `domain` for `org` and make it an auto-join domain granting `role`.
    async fn enable_jit(state: &AppState, org: &Organization, domain: &str, role: &str) {
        let store = state.storage.organizations();
        store
            .create_domain_verification(&DomainVerification {
                id: Uuid::new_v4(),
                organization_id: org.id,
                domain: domain.to_string(),
                verification_method: VerificationMethod::DnsText,
                verification_token: "test".to_string(),
                verified: true,
                verified_at: Some(chrono::Utc::now()),
                created_at: chrono::Utc::now(),
            })
            .await
            .unwrap();
        store
            .set_jit_domains(org.id, &[domain.to_string()])
            .await
            .unwrap();
        let roles: Vec<OrganizationRole> = store
            .resolve_role_names(org.id, &[role.to_string()])
            .await
            .unwrap();
        let ids: Vec<Uuid> = roles.iter().map(|r| r.id).collect();
        store.set_jit_roles(org.id, &ids).await.unwrap();
    }

    async fn user(state: &AppState, email: String, verified: bool) -> User {
        let mut user = User::new(email, String::new());
        user.email_verified = verified;
        state.storage.users().create(&user).await.unwrap();
        user
    }

    async fn cleanup(state: &AppState, orgs: &[Uuid], users: &[Uuid]) {
        for id in orgs {
            let _ = state.storage.organizations().delete_organization(*id).await;
        }
        for id in users {
            let _ = state.storage.users().delete(*id).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn phone_only_accounts_never_auto_join() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        // A phone-only account's placeholder address is on `treato.local`; even a verified
        // auto-join domain by that name must not pull it in.
        let org = org(&state).await;
        enable_jit(&state, &org, "treato.local", "viewer").await;
        let mut phone_only = User::new_with_phone(format!(
            "+91{:010}",
            Uuid::new_v4().as_u128() % 10_000_000_000
        ));
        phone_only.email_verified = true;
        assert!(phone_only.is_phone_only());
        state.storage.users().create(&phone_only).await.unwrap();

        assert_eq!(apply_jit_membership(&state, &phone_only).await, None);
        assert!(state
            .storage
            .organizations()
            .get_member(org.id, phone_only.id)
            .await
            .unwrap()
            .is_none());
        cleanup(&state, &[org.id], &[phone_only.id]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn verified_email_on_a_jit_domain_joins_once_with_an_audit_event() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let org = org(&state).await;
        let domain = format!("jit-{}.example.invalid", Uuid::new_v4().simple());
        enable_jit(&state, &org, &domain, "viewer").await;
        let store = state.storage.organizations();

        // Unverified email: nothing, however well the domain matches.
        let unverified = user(&state, format!("new.hire@{domain}"), false).await;
        assert_eq!(apply_jit_membership(&state, &unverified).await, None);
        assert!(store
            .get_member(org.id, unverified.id)
            .await
            .unwrap()
            .is_none());

        // Verified email on another domain: nothing.
        let elsewhere = user(
            &state,
            format!("someone-{}@other.example.invalid", Uuid::new_v4().simple()),
            true,
        )
        .await;
        assert_eq!(apply_jit_membership(&state, &elsewhere).await, None);

        // Verified email on the domain, any letter case: joins with the JIT roles.
        let joiner = user(
            &state,
            format!(
                "Joiner-{}@{}",
                Uuid::new_v4().simple(),
                domain.to_uppercase()
            ),
            true,
        )
        .await;
        assert_eq!(apply_jit_membership(&state, &joiner).await, Some(org.id));
        let member = store.get_member(org.id, joiner.id).await.unwrap().unwrap();
        assert_eq!(member.status, MemberStatus::Active);
        assert_eq!(member.roles, ["viewer"]);
        assert_eq!(
            store.effective_scopes(org.id, joiner.id).await.unwrap(),
            [
                "org:appointments:read",
                "org:members:read",
                "org:patients:read"
            ]
        );
        let log = state
            .storage
            .audit()
            .get_user_audit_logs(joiner.id, 20)
            .await
            .unwrap();
        let event = log
            .iter()
            .find(|l| l.action == AuditAction::OrganizationMemberRolesChanged)
            .and_then(|l| l.details.clone())
            .expect("audit event");
        assert!(event.contains("jit_joined"), "{event}");
        assert!(event.contains(&org.id.to_string()), "{event}");
        assert!(!event.contains("example.invalid"), "{event}");

        // Already a member: nothing more happens, roles an admin changed are not reset.
        let doctor = store
            .resolve_role_names(org.id, &["doctor".to_string()])
            .await
            .unwrap();
        store
            .set_member_roles(org.id, joiner.id, &[doctor[0].id], None)
            .await
            .unwrap();
        assert_eq!(apply_jit_membership(&state, &joiner).await, None);
        let member = store.get_member(org.id, joiner.id).await.unwrap().unwrap();
        assert_eq!(member.roles, ["doctor"]);

        cleanup(&state, &[org.id], &[unverified.id, elsewhere.id, joiner.id]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_auto_join_names_the_organization_in_its_audit_row() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let org = org(&state).await;
        let domain = format!("jit-{}.example.invalid", Uuid::new_v4().simple());
        enable_jit(&state, &org, &domain, "viewer").await;
        let joiner = user(
            &state,
            format!("scope-{}@{domain}", Uuid::new_v4().simple()),
            true,
        )
        .await;
        assert_eq!(apply_jit_membership(&state, &joiner).await, Some(org.id));
        assert_eq!(
            crate::test_support::audit_organizations(
                &state,
                "Organization.Membership.Updated",
                joiner.id
            )
            .await,
            vec![Some(org.id)]
        );
        cleanup(&state, &[org.id], &[joiner.id]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_domain_whose_verification_lapsed_does_not_match() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let org = org(&state).await;
        let domain = format!("lapsed-{}.example.invalid", Uuid::new_v4().simple());
        // Configured but never verified: stored, never matched.
        state
            .storage
            .organizations()
            .set_jit_domains(org.id, std::slice::from_ref(&domain))
            .await
            .unwrap();
        let u = user(
            &state,
            format!("x-{}@{domain}", Uuid::new_v4().simple()),
            true,
        )
        .await;
        assert_eq!(apply_jit_membership(&state, &u).await, None);
        cleanup(&state, &[org.id], &[u.id]).await;
    }
}
