//! Notices of an IdP signing certificate running out (enterprise SSO design, Phase B, commit B8).
//!
//! Once a day, for each active organization whose live connection is SAML, the newest of the
//! IdP's signing certificates decides (an older one beside it is a normal roll-over). At 30, 14,
//! 7 and 1 days before it runs out, and once after, every owner is mailed, at every verified
//! address, an address on the organization's own domain included (QB10). The notice of a
//! threshold is claimed by inserting its row (`sso_cert_notices`), so two replicas send one set;
//! a threshold already passed when the certificate is first seen is recorded without a mail; a
//! failed send gives the claim back and the next run tries again (owners already mailed in that
//! run may get it twice; it is logged).

use chrono::{DateTime, Duration, Utc};
use lullaby_common::email::CertificateKind;
use lullaby_common::SsoConfig;
use lullaby_core::saml;
use uuid::Uuid;

use crate::error::ApiError;
use crate::AppState;

/// Days before expiry at which owners are told; 0 is "it has run out".
const THRESHOLDS: [i32; 4] = [30, 14, 7, 1];
const EXPIRED: i32 = 0;

/// The threshold a certificate `left` before expiry is at: the smallest of 30, 14, 7 and 1 days
/// not below the days left (rounded up), [`EXPIRED`] once it has run out, `None` beyond 30 days.
fn threshold(left: Duration) -> Option<i32> {
    if left <= Duration::zero() {
        return Some(EXPIRED);
    }
    let days = (left.num_seconds() + 86_399) / 86_400;
    THRESHOLDS
        .iter()
        .rev()
        .copied()
        .find(|t| i64::from(*t) >= days)
}

/// Wipe the private half of every SP key that was retired seven days ago or more (phase C, C9),
/// in every organization, whatever its connection looks like now: a retired key must not outlive
/// its week because the connection was removed. Not part of the per-organization loop below. The
/// number of organizations that had one.
pub(crate) async fn wipe_sp_keys(state: &AppState, now: DateTime<Utc>) -> Result<usize, ApiError> {
    let orgs = state
        .saml_keys
        .wipe_due(now)
        .await
        .map_err(|e| ApiError::internal_from(e.to_string()))?;
    for org in &orgs {
        tracing::info!(org_id = %org, "A retired SP key was wiped");
    }
    Ok(orgs.len())
}

/// One pass at `now`. The number of mails sent.
pub(crate) async fn run_once(state: &AppState, now: DateTime<Utc>) -> Result<usize, ApiError> {
    run_among(state, None, now).await
}

/// [`run_once`] limited to `only` (tests share one database).
pub(crate) async fn run_among(
    state: &AppState,
    only: Option<&[Uuid]>,
    now: DateTime<Utc>,
) -> Result<usize, ApiError> {
    let mut sent = 0;
    for org_id in state
        .storage
        .sso_cert_notices()
        .saml_organizations()
        .await?
    {
        if only.is_some_and(|only| !only.contains(&org_id)) {
            continue;
        }
        match notify_org(state, org_id, now).await {
            Ok(n) => sent += n,
            Err(e) => {
                tracing::error!(org_id = %org_id, error = %e.message(), "Certificate notice failed")
            }
        }
    }
    Ok(sent)
}

/// One organization's notices: the SP certificates first (a separate step, so it never waits on
/// the IdP side's early returns), then the IdP's. A failure of one does not stop the other.
async fn notify_org(state: &AppState, org_id: Uuid, now: DateTime<Utc>) -> Result<usize, ApiError> {
    let Some(org) = state
        .storage
        .organizations()
        .get_organization(org_id)
        .await?
    else {
        return Ok(0);
    };
    let Some(SsoConfig::Saml(config)) = org.sso_config.as_ref() else {
        return Ok(0);
    };
    let mut sent = 0;
    match notify_sp(state, &org, now).await {
        Ok(n) => sent += n,
        Err(e) => {
            tracing::error!(org_id = %org_id, error = %e.message(), "SP certificate notice failed")
        }
    }
    sent += notify_idp(state, &org, config, now).await?;
    Ok(sent)
}

/// The IdP side: the newest IdP signing certificate decides (an older one beside it is a normal
/// roll-over).
async fn notify_idp(
    state: &AppState,
    org: &lullaby_common::Organization,
    config: &lullaby_common::SamlConfig,
    now: DateTime<Utc>,
) -> Result<usize, ApiError> {
    let org_id = org.id;
    let expiries = match saml::certificate_expiries(&config.signing_certificates()) {
        Ok(expiries) => expiries,
        Err(e) => {
            tracing::warn!(org_id = %org_id, error = %e, "IdP certificates unreadable");
            return Ok(0);
        }
    };
    let Some((sha, not_after)) = expiries.into_iter().max_by_key(|(_, at)| *at) else {
        return Ok(0);
    };
    notify_certificate(state, org, &sha, not_after, CertificateKind::Idp, now).await
}

/// The SP side (phase C): the organization's `active` and its published `next` key each have a
/// certificate that runs out. A revoked or retired key is not told (nobody is asked to renew it),
/// and a connection that is only a draft is not walked at all (the runner reads live SAML
/// connections only). The claim rows are keyed by the certificate's hash, so an SP notice and an
/// IdP notice never collide.
async fn notify_sp(
    state: &AppState,
    org: &lullaby_common::Organization,
    now: DateTime<Utc>,
) -> Result<usize, ApiError> {
    let mut sent = 0;
    for row in state.storage.saml_sp_keys().list_for_org(org.id).await? {
        let live = matches!(
            row.status,
            Some(lullaby_storage::saml_sp_keys::SpKeyStatus::Active)
                | Some(lullaby_storage::saml_sp_keys::SpKeyStatus::Next)
        ) && row.private_sealed.is_some();
        if !live {
            continue;
        }
        let expiries = match saml::certificate_expiries(&[row.certificate_pem.as_str()]) {
            Ok(expiries) => expiries,
            Err(e) => {
                tracing::warn!(org_id = %org.id, error = %e, "SP certificate unreadable");
                continue;
            }
        };
        for (sha, not_after) in expiries {
            sent +=
                notify_certificate(state, org, &sha, not_after, CertificateKind::Sp, now).await?;
        }
    }
    Ok(sent)
}

/// The notice for one certificate at `now`: claim its threshold, mail every owner, give the claim
/// back when a send failed.
async fn notify_certificate(
    state: &AppState,
    org: &lullaby_common::Organization,
    sha: &str,
    not_after: DateTime<Utc>,
    kind: CertificateKind,
    now: DateTime<Utc>,
) -> Result<usize, ApiError> {
    let org_id = org.id;
    let Some(at) = threshold(not_after - now) else {
        return Ok(0);
    };
    let notices = state.storage.sso_cert_notices();
    // Thresholds the certificate passed before it was first seen: recorded, not mailed.
    for earlier in THRESHOLDS.iter().copied().filter(|t| *t > at) {
        notices.claim(org_id, sha, earlier).await?;
    }
    if !notices.claim(org_id, sha, at).await? {
        return Ok(0);
    }

    let days_left = (at != EXPIRED).then(|| ((not_after - now).num_seconds() + 86_399) / 86_400);
    let expires_on = not_after.format("%-d %b %Y").to_string();
    let mut sent = 0;
    let mut failed = false;
    for owner in super::security_alert::owners(state, org).await? {
        let Some(user) = state.storage.users().get(owner).await? else {
            continue;
        };
        for to in super::security_alert::own_addresses(state, &user, &[]).await? {
            match state
                .email_service
                .send_sso_certificate_notice(
                    &to,
                    user.name.as_deref(),
                    &org.name,
                    &expires_on,
                    days_left,
                    kind,
                )
                .await
            {
                Ok(()) => sent += 1,
                Err(e) => {
                    failed = true;
                    tracing::warn!(org_id = %org_id, user_id = %owner, error = %e, "Certificate notice not sent");
                }
            }
        }
    }
    if failed {
        notices.release(org_id, sha, at).await?;
        tracing::warn!(org_id = %org_id, sent, "Certificate notice will be retried; some owners may get it twice");
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_threshold_is_the_next_one_at_or_after_the_days_left() {
        let d = Duration::days;
        assert_eq!(threshold(d(31)), None);
        assert_eq!(threshold(d(30)), Some(30));
        assert_eq!(threshold(d(29)), Some(30));
        assert_eq!(threshold(d(13)), Some(14));
        assert_eq!(threshold(d(6)), Some(7));
        assert_eq!(threshold(Duration::hours(5)), Some(1));
        assert_eq!(threshold(Duration::zero()), Some(EXPIRED));
        assert_eq!(threshold(-d(2)), Some(EXPIRED));
    }
}
