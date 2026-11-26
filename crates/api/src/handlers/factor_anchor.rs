//! Which second factors and phones an organization's IdP, or the hospital's mailbox, could not
//! have created (enterprise SSO design §A.9, commit A11).
//!
//! A factor is *anchored* for an organization when it was on the account in a way the
//! organization's identity provider could not have influenced. Link proofs (A13), widening a
//! bound session (A13) and the enrolment-only token (A14) accept only anchored factors. This
//! module is the rules, the loader and the helpers every enrolment site uses to record where a
//! factor came from.
//!
//! The rules, in order, for a passkey or the authenticator app (`enrolment_anchored`):
//!
//! 1. Not anchored when the enrolling session was bound (`sso_org_id`) or its `amr` holds `sso`,
//!    `email_otp`, `magic_link` or `fed` (and `email`, the value Health's email-code sign-in wrote
//!    before A11).
//! 2. Anchored when enrolled strictly before the organization's enterprise start (no start: every
//!    factor is earlier). A factor with no recorded date counts as enrolled when migration 067
//!    ran, which is after every backfilled start and before any start set later.
//! 3. Anchored when enrolled with the enrolment-only token (A14 sets the flag).
//! 4. Anchored when the enrolling session's `auth_factor_ref` names an anchored factor, to depth 8
//!    (a missing or cyclic reference is not anchored).
//! 5. Otherwise not.
//!
//! A phone (`phone_anchored`) anchors under the stricter rule of §A.9 rule 4: it passes rule 1;
//! then a `legacy` phone verified before the start anchors, a phone attached with proof
//! `sms_signup` or `password` anchors, and one attached with proof `phone` anchors only if the
//! attaching session's factor does. `email`, `none` and no recorded proof never anchor, and a
//! phone attached before the start with one of those is not rescued by rule 2. Backup codes are
//! never factors.

use chrono::{DateTime, Utc};
use treato_auth_core::Claims;
use treato_common::factor::{
    AttachProof, EnrolmentRecord, FactorRef, PhoneAttachment, PhoneProvenance, UserFactors,
};
use uuid::Uuid;

use crate::error::ApiError;
use crate::AppState;

/// `amr` values that say the enrolling session was signed in by something an organization's IdP
/// or mailbox controls. `email` is the legacy Health email-code value.
const TAINTED_AMR: [&str; 5] = ["sso", "email_otp", "magic_link", "fed", "email"];

/// How far a chain of `auth_factor_ref` is followed.
const MAX_DEPTH: usize = 8;

/// A factor of one account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FactorId {
    /// A passkey, by its row id.
    Passkey(Uuid),
    Totp,
    /// A phone credential, by its row id.
    Phone(Uuid),
}

/// What the rules measure against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AnchorContext {
    /// When the organization first saved an SSO configuration; `None` when it never has.
    pub enterprise_started_at: Option<DateTime<Utc>>,
    /// When migration 067 ran.
    pub installed_on: DateTime<Utc>,
}

impl AnchorContext {
    /// Whether `at` is strictly before the enterprise start (always, when there is none).
    fn before_start(&self, at: DateTime<Utc>) -> bool {
        self.enterprise_started_at.is_none_or(|start| at < start)
    }
}

fn tainted(record: &EnrolmentRecord) -> bool {
    record.sso_org_id.is_some()
        || record
            .amr
            .iter()
            .flatten()
            .any(|m| TAINTED_AMR.contains(&m.as_str()))
}

/// Whether `factor` of the account `factors` describes is anchored for the organization `ctx`
/// describes.
pub(crate) fn is_anchored(factors: &UserFactors, factor: FactorId, ctx: &AnchorContext) -> bool {
    anchored(factors, factor, ctx, 0)
}

fn anchored(factors: &UserFactors, factor: FactorId, ctx: &AnchorContext, depth: usize) -> bool {
    if depth >= MAX_DEPTH {
        return false;
    }
    match factor {
        FactorId::Passkey(id) => factors
            .passkeys
            .iter()
            .find(|p| p.id == id)
            .is_some_and(|p| enrolment_anchored(factors, &p.record, p.created_at, ctx, depth)),
        FactorId::Totp => factors
            .totp
            .as_ref()
            .filter(|t| t.enabled)
            .is_some_and(|t| {
                let enrolled_at = t.enrolled_at.unwrap_or(ctx.installed_on);
                enrolment_anchored(factors, &t.record, enrolled_at, ctx, depth)
            }),
        FactorId::Phone(id) => factors
            .phones
            .iter()
            .find(|p| p.id == id)
            .is_some_and(|p| phone_anchored(factors, p, ctx, depth)),
    }
}

fn enrolment_anchored(
    factors: &UserFactors,
    record: &EnrolmentRecord,
    enrolled_at: DateTime<Utc>,
    ctx: &AnchorContext,
    depth: usize,
) -> bool {
    if tainted(record) {
        return false;
    }
    if ctx.before_start(enrolled_at) || record.via_enrol_token {
        return true;
    }
    via_factor_anchored(factors, record.via_factor.as_deref(), ctx, depth)
}

/// Rule 4: the factor that signed the enrolling session in.
fn via_factor_anchored(
    factors: &UserFactors,
    via: Option<&str>,
    ctx: &AnchorContext,
    depth: usize,
) -> bool {
    let Some(reference) = via.and_then(|v| v.parse::<FactorRef>().ok()) else {
        return false;
    };
    let id = match reference {
        FactorRef::Totp => FactorId::Totp,
        FactorRef::Phone(id) => FactorId::Phone(id),
        FactorRef::Passkey(hex) => {
            match factors.passkeys.iter().find(|p| p.credential_id_hex == hex) {
                Some(p) => FactorId::Passkey(p.id),
                None => return false,
            }
        }
    };
    anchored(factors, id, ctx, depth + 1)
}

fn phone_anchored(
    factors: &UserFactors,
    phone: &PhoneProvenance,
    ctx: &AnchorContext,
    depth: usize,
) -> bool {
    let Some(attachment) = phone.attachment.as_ref().filter(|_| phone.is_verified) else {
        return false;
    };
    let as_record = EnrolmentRecord {
        amr: Some(attachment.amr.clone()),
        sso_org_id: attachment.sso_org_id,
        via_factor: None,
        via_enrol_token: false,
    };
    if tainted(&as_record) {
        return false;
    }
    match attachment.proof {
        // The row existed when migration 067 ran: enrolled at `installed_on`, and it must also
        // have been verified before the start.
        AttachProof::Legacy => {
            ctx.before_start(ctx.installed_on)
                && phone.verified_at.is_some_and(|at| ctx.before_start(at))
        }
        AttachProof::SmsSignup | AttachProof::Password => true,
        AttachProof::Phone => {
            via_factor_anchored(factors, attachment.via_factor.as_deref(), ctx, depth)
        }
        AttachProof::Email | AttachProof::None => false,
    }
}

/// Every factor of `user_id` with its provenance.
pub(crate) async fn load_user_factors(
    state: &AppState,
    user_id: Uuid,
) -> Result<UserFactors, ApiError> {
    Ok(UserFactors {
        passkeys: state
            .storage
            .passkeys()
            .provenance_for_user(user_id)
            .await?,
        totp: state.storage.users().totp_provenance(user_id).await?,
        phones: state
            .storage
            .credentials()
            .phone_provenance(user_id)
            .await?,
    })
}

/// The measuring stick for organization `org_id`.
pub(crate) async fn anchor_context(
    state: &AppState,
    org_id: Uuid,
) -> Result<AnchorContext, ApiError> {
    let store = state.storage.organizations();
    // A database the migrator did not build has no install time: fail closed, as if the
    // migration ran just now.
    let installed_on = store
        .factor_provenance_installed_on()
        .await?
        .unwrap_or_else(Utc::now);
    Ok(AnchorContext {
        enterprise_started_at: store.enterprise_started_at(org_id).await?,
        installed_on,
    })
}

/// Whether `factor` of `user_id` is anchored for organization `org_id`.
pub(crate) async fn is_anchored_for_org(
    state: &AppState,
    user_id: Uuid,
    org_id: Uuid,
    factor: FactorId,
) -> Result<bool, ApiError> {
    let factors = load_user_factors(state, user_id).await?;
    let ctx = anchor_context(state, org_id).await?;
    Ok(is_anchored(&factors, factor, &ctx))
}

// ── Recording provenance ────────────────────────────────────────────────────────────────────

/// What the session `session_id` says about how a factor enrolled in it came to be: its
/// organization binding and the factor that signed it in. A failed read is logged and leaves both
/// empty, which can only make the factor not anchored.
async fn session_provenance(
    state: &AppState,
    session_id: Option<Uuid>,
) -> (Option<Uuid>, Option<String>) {
    let binding = crate::sso_binding::current_or_none().sso_org_id;
    let Some(id) = session_id else {
        return (binding, None);
    };
    match state.storage.sessions().get(id).await {
        Ok(Some(session)) => (
            session.sso_org_id.or(binding),
            session.auth_factor_ref.clone(),
        ),
        Ok(None) => (binding, None),
        Err(e) => {
            tracing::error!(error = %e, "Could not read the session that enrolled a factor");
            (binding, None)
        }
    }
}

fn session_id_of(claims: &Claims) -> Option<Uuid> {
    claims.sid.as_deref().and_then(|s| Uuid::parse_str(s).ok())
}

/// How a passkey or the authenticator app is being enrolled by the request carrying `claims`.
/// No claims (a sign-in's enrolment token: no session) records nothing, and never sets
/// `via_enrol_token`: that flag is for the enrolment-only token of design §A.13, whose handlers
/// record through `sso_enrol::record`; the forced-enrolment token of a code sign-in proves
/// nothing about the person.
pub(crate) async fn enrolment_record(state: &AppState, claims: Option<&Claims>) -> EnrolmentRecord {
    let Some(claims) = claims else {
        return EnrolmentRecord::default();
    };
    let (sso_org_id, via_factor) = session_provenance(state, session_id_of(claims)).await;
    EnrolmentRecord {
        amr: Some(claims.amr.clone()),
        sso_org_id,
        via_factor,
        via_enrol_token: false,
    }
}

/// [`enrolment_record`] for an enrolment made through Health's session `session_id`, whose
/// methods are `amr`.
pub(crate) async fn enrolment_record_for_session(
    state: &AppState,
    session_id: Uuid,
    amr: Vec<String>,
) -> EnrolmentRecord {
    let (sso_org_id, via_factor) = session_provenance(state, Some(session_id)).await;
    EnrolmentRecord {
        amr: Some(amr),
        sso_org_id,
        via_factor,
        via_enrol_token: false,
    }
}

/// How a phone is being attached by the request carrying `claims`, proved by `proof`.
pub(crate) async fn phone_attachment(
    state: &AppState,
    claims: Option<&Claims>,
    proof: AttachProof,
) -> PhoneAttachment {
    let Some(claims) = claims else {
        return PhoneAttachment {
            amr: Vec::new(),
            sso_org_id: crate::sso_binding::current_or_none().sso_org_id,
            proof,
            via_factor: None,
        };
    };
    let (sso_org_id, via_factor) = session_provenance(state, session_id_of(claims)).await;
    PhoneAttachment {
        amr: claims.amr.clone(),
        sso_org_id,
        proof,
        via_factor,
    }
}

/// The attachment of a phone that created its own account with a phone code: the sign-in that
/// made the account is the proof, and there is no session yet.
pub(crate) fn sms_signup_attachment() -> PhoneAttachment {
    PhoneAttachment {
        amr: vec![treato_common::amr::method::SMS.to_string()],
        sso_org_id: None,
        proof: AttachProof::SmsSignup,
        via_factor: None,
    }
}

/// The `auth_factor_ref` of a phone-code sign-in with the phone `identifier_normalized`, if its
/// credential can be found. A failed read is logged and gives `None`.
pub(crate) async fn phone_factor_ref(
    state: &AppState,
    identifier_normalized: &str,
    user_id: Uuid,
) -> Option<FactorRef> {
    match state
        .storage
        .credentials()
        .find_by_identifier(treato_common::CredentialType::Phone, identifier_normalized)
        .await
    {
        Ok(Some(cred)) if cred.user_id == user_id => Some(FactorRef::Phone(cred.id)),
        Ok(_) => None,
        Err(e) => {
            tracing::error!(error = %e, "Could not find the phone credential of a sign-in");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use treato_common::factor::{PasskeyProvenance, TotpProvenance};

    use super::*;

    /// When migration 067 ran in these tests.
    fn installed() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    /// An organization that started enterprise 10 days after the migration.
    fn late() -> AnchorContext {
        AnchorContext {
            enterprise_started_at: Some(installed() + Duration::days(10)),
            installed_on: installed(),
        }
    }

    /// An organization whose start was backfilled from `created_at`: before the migration.
    fn backfilled() -> AnchorContext {
        AnchorContext {
            enterprise_started_at: Some(installed() - Duration::days(30)),
            installed_on: installed(),
        }
    }

    fn never_started() -> AnchorContext {
        AnchorContext {
            enterprise_started_at: None,
            installed_on: installed(),
        }
    }

    fn days(n: i64) -> DateTime<Utc> {
        installed() + Duration::days(n)
    }

    fn rec(amr: &[&str]) -> EnrolmentRecord {
        EnrolmentRecord {
            amr: Some(amr.iter().map(|m| m.to_string()).collect()),
            ..Default::default()
        }
    }

    fn via(reference: impl ToString) -> EnrolmentRecord {
        EnrolmentRecord {
            via_factor: Some(reference.to_string()),
            ..rec(&["password"])
        }
    }

    struct Passkey(PasskeyProvenance);

    fn passkey(n: u8, created_at: DateTime<Utc>, record: EnrolmentRecord) -> Passkey {
        Passkey(PasskeyProvenance {
            id: Uuid::from_u128(n as u128),
            credential_id_hex: format!("{n:02x}"),
            created_at,
            record,
        })
    }

    fn pk_ref(n: u8) -> FactorRef {
        FactorRef::Passkey(format!("{n:02x}"))
    }

    fn pk(n: u8) -> FactorId {
        FactorId::Passkey(Uuid::from_u128(n as u128))
    }

    fn totp(enabled: bool, at: Option<DateTime<Utc>>, record: EnrolmentRecord) -> TotpProvenance {
        TotpProvenance {
            enabled,
            enrolled_at: at,
            record,
        }
    }

    fn phone(
        n: u128,
        verified_at: Option<DateTime<Utc>>,
        proof: Option<AttachProof>,
        amr: &[&str],
        via_factor: Option<String>,
    ) -> PhoneProvenance {
        PhoneProvenance {
            id: Uuid::from_u128(1000 + n),
            is_verified: verified_at.is_some(),
            verified_at,
            attachment: proof.map(|proof| PhoneAttachment {
                amr: amr.iter().map(|m| m.to_string()).collect(),
                sso_org_id: None,
                proof,
                via_factor,
            }),
        }
    }

    fn ph(n: u128) -> FactorId {
        FactorId::Phone(Uuid::from_u128(1000 + n))
    }

    fn ph_ref(n: u128) -> FactorRef {
        FactorRef::Phone(Uuid::from_u128(1000 + n))
    }

    fn with(
        passkeys: Vec<Passkey>,
        totp: Option<TotpProvenance>,
        phones: Vec<PhoneProvenance>,
    ) -> UserFactors {
        UserFactors {
            passkeys: passkeys.into_iter().map(|p| p.0).collect(),
            totp,
            phones,
        }
    }

    /// One row of the table: a name, the account's factors, the factor asked about, the
    /// organization, and whether it is anchored.
    struct Case {
        name: &'static str,
        factors: UserFactors,
        factor: FactorId,
        ctx: AnchorContext,
        anchored: bool,
    }

    fn case(
        name: &'static str,
        factors: UserFactors,
        factor: FactorId,
        ctx: AnchorContext,
        anchored: bool,
    ) -> Case {
        Case {
            name,
            factors,
            factor,
            ctx,
            anchored,
        }
    }

    fn tainted_by_binding() -> EnrolmentRecord {
        EnrolmentRecord {
            sso_org_id: Some(Uuid::new_v4()),
            ..rec(&["password"])
        }
    }

    fn table() -> Vec<Case> {
        let mut cases = Vec::new();
        let only = |p: Passkey| with(vec![p], None, vec![]);

        // Rule 1: the enrolling session was the IdP's or the mailbox's doing.
        cases.push(case(
            "rule 1: enrolled in a bound session, even before the start",
            only(passkey(1, days(-5), tainted_by_binding())),
            pk(1),
            late(),
            false,
        ));
        for method in ["sso", "email_otp", "magic_link", "fed", "email"] {
            cases.push(case(
                Box::leak(
                    format!("rule 1: amr holds {method}, even before the start").into_boxed_str(),
                ),
                only(passkey(1, days(-5), rec(&["password", method]))),
                pk(1),
                late(),
                false,
            ));
        }
        cases.push(case(
            "rule 1 comes before rule 3: the enrolment token cannot clean a tainted session",
            only(passkey(
                1,
                days(20),
                EnrolmentRecord {
                    via_enrol_token: true,
                    ..rec(&["email_otp"])
                },
            )),
            pk(1),
            late(),
            false,
        ));

        // Rule 2: before the start.
        cases.push(case(
            "rule 2: enrolled before the start",
            only(passkey(1, days(9), rec(&["password"]))),
            pk(1),
            late(),
            true,
        ));
        cases.push(case(
            "rule 2 is strict: enrolled at the start",
            only(passkey(1, days(10), rec(&["password"]))),
            pk(1),
            late(),
            false,
        ));
        cases.push(case(
            "rule 5: enrolled after the start with nothing to vouch for it",
            only(passkey(1, days(11), rec(&["password"]))),
            pk(1),
            late(),
            false,
        ));
        cases.push(case(
            "no enterprise start: every factor is earlier",
            only(passkey(1, days(500), rec(&["password"]))),
            pk(1),
            never_started(),
            true,
        ));
        cases.push(case(
            "a passkey enrolled by an enrolment token (no amr) after the start, with no flag",
            only(passkey(1, days(20), EnrolmentRecord::default())),
            pk(1),
            late(),
            false,
        ));

        // Rule 3: the enrolment-only token.
        cases.push(case(
            "rule 3: enrolled with the enrolment-only token after the start",
            only(passkey(
                1,
                days(20),
                EnrolmentRecord {
                    via_enrol_token: true,
                    ..Default::default()
                },
            )),
            pk(1),
            late(),
            true,
        ));

        // Rule 4: the factor that signed the enrolling session in.
        let old = passkey(1, days(-5), rec(&["password"]));
        cases.push(case(
            "rule 4: enrolled after the start in a session signed in by an anchored passkey",
            with(
                vec![old, passkey(2, days(20), via(pk_ref(1)))],
                None,
                vec![],
            ),
            pk(2),
            late(),
            true,
        ));
        cases.push(case(
            "rule 4: signed in by a passkey that is not anchored",
            with(
                vec![
                    passkey(1, days(15), rec(&["password"])),
                    passkey(2, days(20), via(pk_ref(1))),
                ],
                None,
                vec![],
            ),
            pk(2),
            late(),
            false,
        ));
        cases.push(case(
            "rule 4: signed in by a passkey that is not there any more",
            only(passkey(2, days(20), via(pk_ref(9)))),
            pk(2),
            late(),
            false,
        ));
        cases.push(case(
            "rule 4: a reference that does not parse",
            only(passkey(2, days(20), via("sms"))),
            pk(2),
            late(),
            false,
        ));
        cases.push(case(
            "rule 4: signed in by the authenticator app enrolled before the start",
            with(
                vec![passkey(2, days(20), via(FactorRef::Totp))],
                Some(totp(true, Some(days(-3)), rec(&["password"]))),
                vec![],
            ),
            pk(2),
            late(),
            true,
        ));
        cases.push(case(
            "rule 4: signed in by a legacy phone verified before the start",
            with(
                vec![passkey(2, days(20), via(ph_ref(1)))],
                None,
                vec![phone(
                    1,
                    Some(days(-40)),
                    Some(AttachProof::Legacy),
                    &[],
                    None,
                )],
            ),
            pk(2),
            late(),
            true,
        ));
        cases.push(case(
            "rule 4: signed in by a phone attached with an email code",
            with(
                vec![passkey(2, days(20), via(ph_ref(1)))],
                None,
                vec![phone(
                    1,
                    Some(days(-40)),
                    Some(AttachProof::Email),
                    &["password"],
                    None,
                )],
            ),
            pk(2),
            late(),
            false,
        ));
        cases.push(case(
            "rule 4: two passkeys that vouch for each other",
            with(
                vec![
                    passkey(1, days(20), via(pk_ref(2))),
                    passkey(2, days(20), via(pk_ref(1))),
                ],
                None,
                vec![],
            ),
            pk(1),
            late(),
            false,
        ));
        // Depth: a chain of `n` enrolments after the start ending in one before it.
        let chain = |length: u8| {
            let mut passkeys = vec![passkey(1, days(-5), rec(&["password"]))];
            for n in 2..=length {
                passkeys.push(passkey(n, days(20), via(pk_ref(n - 1))));
            }
            with(passkeys, None, vec![])
        };
        cases.push(case(
            "rule 4: a chain of 7 hops reaches the anchor",
            chain(8),
            pk(8),
            late(),
            true,
        ));
        cases.push(case(
            "rule 4: a chain of 8 hops is too deep",
            chain(9),
            pk(9),
            late(),
            false,
        ));

        // The authenticator app.
        cases.push(case(
            "totp: no recorded date counts as the migration, before a later start",
            with(
                vec![],
                Some(totp(true, None, EnrolmentRecord::default())),
                vec![],
            ),
            FactorId::Totp,
            late(),
            true,
        ));
        cases.push(case(
            "totp: no recorded date is after a backfilled start",
            with(
                vec![],
                Some(totp(true, None, EnrolmentRecord::default())),
                vec![],
            ),
            FactorId::Totp,
            backfilled(),
            false,
        ));
        cases.push(case(
            "totp: switched off is no factor",
            with(
                vec![],
                Some(totp(false, Some(days(-5)), rec(&["password"]))),
                vec![],
            ),
            FactorId::Totp,
            late(),
            false,
        ));
        cases.push(case(
            "totp: enrolled after the start in an email-code session",
            with(
                vec![],
                Some(totp(true, Some(days(20)), rec(&["email_otp"]))),
                vec![],
            ),
            FactorId::Totp,
            late(),
            false,
        ));
        cases.push(case(
            "totp: no row at all",
            with(vec![], None, vec![]),
            FactorId::Totp,
            late(),
            false,
        ));

        // Phones.
        let phones = |p: PhoneProvenance| with(vec![], None, vec![p]);
        cases.push(case(
            "phone: legacy, verified before a later start",
            phones(phone(
                1,
                Some(days(-40)),
                Some(AttachProof::Legacy),
                &[],
                None,
            )),
            ph(1),
            late(),
            true,
        ));
        cases.push(case(
            "phone: legacy is after a backfilled start (the migration came later)",
            phones(phone(
                1,
                Some(days(-40)),
                Some(AttachProof::Legacy),
                &[],
                None,
            )),
            ph(1),
            backfilled(),
            false,
        ));
        cases.push(case(
            "phone: legacy but verified after the start",
            phones(phone(
                1,
                Some(days(12)),
                Some(AttachProof::Legacy),
                &[],
                None,
            )),
            ph(1),
            late(),
            false,
        ));
        cases.push(case(
            "phone: legacy with no verification time",
            legacy_phone_without_a_verification_time(),
            ph(1),
            late(),
            false,
        ));
        cases.push(case(
            "phone: sign-up with a phone code",
            phones(phone(
                1,
                Some(days(20)),
                Some(AttachProof::SmsSignup),
                &["sms"],
                None,
            )),
            ph(1),
            late(),
            true,
        ));
        cases.push(case(
            "phone: attached with the password",
            phones(phone(
                1,
                Some(days(20)),
                Some(AttachProof::Password),
                &["password"],
                None,
            )),
            ph(1),
            late(),
            true,
        ));
        cases.push(case(
            "phone: attached with an email proof, even before the start",
            phones(phone(
                1,
                Some(days(-20)),
                Some(AttachProof::Email),
                &["password"],
                None,
            )),
            ph(1),
            late(),
            false,
        ));
        cases.push(case(
            "phone: added by add_credential (none), even before the start",
            phones(phone(
                1,
                Some(days(-20)),
                Some(AttachProof::None),
                &["password"],
                None,
            )),
            ph(1),
            late(),
            false,
        ));
        cases.push(case(
            "phone: a NULL row (no recorded proof) never anchors",
            phones(phone(1, Some(days(-20)), None, &[], None)),
            ph(1),
            late(),
            false,
        ));
        cases.push(case(
            "phone: not verified",
            phones(PhoneProvenance {
                id: Uuid::from_u128(1001),
                is_verified: false,
                verified_at: None,
                attachment: Some(PhoneAttachment {
                    amr: vec![],
                    sso_org_id: None,
                    proof: AttachProof::SmsSignup,
                    via_factor: None,
                }),
            }),
            ph(1),
            late(),
            false,
        ));
        cases.push(case(
            "phone: attached with the password in a bound session",
            phones(PhoneProvenance {
                id: Uuid::from_u128(1001),
                is_verified: true,
                verified_at: Some(days(20)),
                attachment: Some(PhoneAttachment {
                    amr: vec!["password".into()],
                    sso_org_id: Some(Uuid::new_v4()),
                    proof: AttachProof::Password,
                    via_factor: None,
                }),
            }),
            ph(1),
            late(),
            false,
        ));
        cases.push(case(
            "phone: attached with the password in an email-code session",
            phones(phone(
                1,
                Some(days(20)),
                Some(AttachProof::Password),
                &["email_otp"],
                None,
            )),
            ph(1),
            late(),
            false,
        ));
        cases.push(case(
            "phone: attached with a code to an anchored phone",
            with(
                vec![],
                None,
                vec![
                    phone(1, Some(days(-40)), Some(AttachProof::Legacy), &[], None),
                    phone(
                        2,
                        Some(days(20)),
                        Some(AttachProof::Phone),
                        &["sms"],
                        Some(ph_ref(1).to_string()),
                    ),
                ],
            ),
            ph(2),
            late(),
            true,
        ));
        cases.push(case(
            "phone: a phone cannot launder itself through a phone attached by email",
            with(
                vec![],
                None,
                vec![
                    phone(
                        1,
                        Some(days(15)),
                        Some(AttachProof::Email),
                        &["password"],
                        None,
                    ),
                    phone(
                        2,
                        Some(days(20)),
                        Some(AttachProof::Phone),
                        &["sms"],
                        Some(ph_ref(1).to_string()),
                    ),
                ],
            ),
            ph(2),
            late(),
            false,
        ));
        cases.push(case(
            "phone: a code to a phone with no session factor recorded",
            phones(phone(
                2,
                Some(days(20)),
                Some(AttachProof::Phone),
                &["sms"],
                None,
            )),
            ph(2),
            late(),
            false,
        ));
        cases.push(case(
            "a factor that is not on the account",
            with(vec![], None, vec![]),
            ph(7),
            late(),
            false,
        ));
        cases
    }

    /// A `legacy` phone row whose verification time is unknown.
    fn legacy_phone_without_a_verification_time() -> UserFactors {
        with(
            vec![],
            None,
            vec![PhoneProvenance {
                id: Uuid::from_u128(1001),
                is_verified: true,
                verified_at: None,
                attachment: Some(PhoneAttachment {
                    amr: vec![],
                    sso_org_id: None,
                    proof: AttachProof::Legacy,
                    via_factor: None,
                }),
            }],
        )
    }

    /// Every anchoring rule of design §A.9, one row each, including a phone attached with an
    /// email proof, a phone added by `add_credential` (`none`) and a NULL row.
    #[test]
    fn every_anchoring_rule() {
        let mut failures = Vec::new();
        for c in table() {
            let got = is_anchored(&c.factors, c.factor, &c.ctx);
            if got != c.anchored {
                failures.push(format!("{}: expected {}, got {got}", c.name, c.anchored));
            }
        }
        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }
}
