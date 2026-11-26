//! Where a second factor or a phone came from (enterprise SSO design §A.9).
//!
//! An organization's IdP, or the organization's mailbox, must not be able to create a factor that
//! later passes for the person's own. The records here say how each factor got onto the account;
//! `lullaby::handlers::factor_anchor::is_anchored` reads them.

use std::{fmt, str::FromStr};

use chrono::{DateTime, Utc};
use uuid::Uuid;

/// The factor that signed a session in (`sessions.auth_factor_ref`). Written as
/// `passkey:<credential id hex>`, `totp` or `phone:<credential id>` (the `user_credentials` row
/// of the phone that received the code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FactorRef {
    /// A passkey, by the lower-case hex of its WebAuthn credential id.
    Passkey(String),
    /// The authenticator app.
    Totp,
    /// A phone credential.
    Phone(Uuid),
}

impl fmt::Display for FactorRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Passkey(hex) => write!(f, "passkey:{hex}"),
            Self::Totp => f.write_str("totp"),
            Self::Phone(id) => write!(f, "phone:{id}"),
        }
    }
}

impl FromStr for FactorRef {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, ()> {
        if s == "totp" {
            return Ok(Self::Totp);
        }
        if let Some(hex) = s.strip_prefix("passkey:") {
            let valid = !hex.is_empty()
                && hex.len() % 2 == 0
                && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            return valid.then(|| Self::Passkey(hex.to_string())).ok_or(());
        }
        if let Some(id) = s.strip_prefix("phone:") {
            return Uuid::parse_str(id).map(Self::Phone).map_err(|_| ());
        }
        Err(())
    }
}

/// How a phone was proved when it was attached (`user_credentials.attached_proof`). A phone row
/// with no recorded proof (NULL) never anchors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachProof {
    /// The account was created by a phone code.
    SmsSignup,
    /// The account's current password.
    Password,
    /// A code sent to an existing phone of the account.
    Phone,
    /// A code sent to the account's mailbox.
    Email,
    /// Nothing was proved (`add_credential`).
    None,
    /// No recorded proof: counts as attached when the schema was installed.
    Legacy,
}

impl AttachProof {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SmsSignup => "sms_signup",
            Self::Password => "password",
            Self::Phone => "phone",
            Self::Email => "email",
            Self::None => "none",
            Self::Legacy => "legacy",
        }
    }
}

impl FromStr for AttachProof {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, ()> {
        Ok(match s {
            "sms_signup" => Self::SmsSignup,
            "password" => Self::Password,
            "phone" => Self::Phone,
            "email" => Self::Email,
            "none" => Self::None,
            "legacy" => Self::Legacy,
            _ => return Err(()),
        })
    }
}

/// How a passkey or the authenticator app was enrolled: what the enrolling session looked like.
/// `amr` is `None` when there was no session (a sign-in's enrolment token) or none was
/// recorded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrolmentRecord {
    pub amr: Option<Vec<String>>,
    pub sso_org_id: Option<Uuid>,
    /// The enrolling session's [`FactorRef`].
    pub via_factor: Option<String>,
    /// Enrolled with the enrolment-only token of design §A.13 (`handlers/sso_enrol.rs`); never
    /// set for the forced-enrolment token that follows a password or email-code sign-in, which
    /// proves nothing about the first factor.
    pub via_enrol_token: bool,
}

/// How a phone credential was attached: the columns `attached_amr`, `attached_sso_org_id`,
/// `attached_proof` and `attached_via_factor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneAttachment {
    pub amr: Vec<String>,
    pub sso_org_id: Option<Uuid>,
    pub proof: AttachProof,
    /// The attaching session's [`FactorRef`], read only for [`AttachProof::Phone`].
    pub via_factor: Option<String>,
}

/// A passkey as the anchoring rules read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyProvenance {
    pub id: Uuid,
    /// The WebAuthn credential id, lower-case hex (what [`FactorRef::Passkey`] names).
    pub credential_id_hex: String,
    pub created_at: DateTime<Utc>,
    pub record: EnrolmentRecord,
}

/// The authenticator app as the anchoring rules read it. `enrolled_at` is `None` for an app
/// with no recorded enrolment time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpProvenance {
    pub enabled: bool,
    pub enrolled_at: Option<DateTime<Utc>>,
    pub record: EnrolmentRecord,
}

/// A phone credential as the anchoring rules read it. `attachment` is `None` when `attached_proof`
/// is NULL (never anchors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhoneProvenance {
    pub id: Uuid,
    pub is_verified: bool,
    pub verified_at: Option<DateTime<Utc>>,
    pub attachment: Option<PhoneAttachment>,
}

/// Every factor of one account with its provenance: the input of `is_anchored`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserFactors {
    pub passkeys: Vec<PasskeyProvenance>,
    pub totp: Option<TotpProvenance>,
    pub phones: Vec<PhoneProvenance>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_factor_ref_round_trips_and_rejects_everything_else() {
        let id = Uuid::new_v4();
        for factor in [
            FactorRef::Totp,
            FactorRef::Phone(id),
            FactorRef::Passkey("00ff10ab".into()),
        ] {
            assert_eq!(factor.to_string().parse::<FactorRef>(), Ok(factor));
        }
        for bad in [
            "",
            "totp:1",
            "passkey:",
            "passkey:0",
            "passkey:ZZ",
            "passkey:AB",
            "phone:abc",
            "sms",
        ] {
            assert!(bad.parse::<FactorRef>().is_err(), "{bad}");
        }
    }

    #[test]
    fn an_attach_proof_round_trips() {
        for proof in [
            AttachProof::SmsSignup,
            AttachProof::Password,
            AttachProof::Phone,
            AttachProof::Email,
            AttachProof::None,
            AttachProof::Legacy,
        ] {
            assert_eq!(proof.as_str().parse::<AttachProof>(), Ok(proof));
        }
        assert!("".parse::<AttachProof>().is_err());
    }
}
