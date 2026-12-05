//! Privacy consent and data-subject rights records (optional compliance features).
//!
//! Wire and storage vocabulary shared by the storage and api crates: the channels a consent
//! can be given through, the kinds and states of a rights request, the SLA ceiling, and the
//! row types both stores hand out. See `site/content/docs/operations/privacy.mdx`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The language every purpose must have a notice in; other languages fall back to it.
pub const DEFAULT_LANGUAGE: &str = "en";

/// Ceiling for answering a rights request: 30 days, within what the common data-protection laws
/// allow (one month under the GDPR, 45 days under the CCPA, 90 days under India's DPDP Rules).
/// `rights_requests.due_at` is `received_at` plus this.
pub const RIGHTS_REQUEST_SLA_DAYS: i32 = 30;

/// Longest purpose or language tag we accept.
const MAX_TAG_LEN: usize = 40;

/// A purpose is a lower-case snake_case name (`account`, `marketing`, `analytics`).
pub fn is_valid_purpose(purpose: &str) -> bool {
    !purpose.is_empty()
        && purpose.len() <= MAX_TAG_LEN
        && purpose
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && purpose.as_bytes()[0].is_ascii_lowercase()
}

/// A language is a short BCP 47 style tag (`en`, `hi`, `ta-IN`).
pub fn is_valid_language(language: &str) -> bool {
    !language.is_empty()
        && language.len() <= 12
        && language
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && language.as_bytes()[0].is_ascii_alphabetic()
}

/// Where a person gave consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConsentChannel {
    /// A browser.
    Web,
    /// A native app.
    Mobile,
    /// Recorded by staff on the person's behalf; no endpoint a user can reach sets it.
    Admin,
    /// Carried over from a legacy system.
    Import,
}

impl ConsentChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Mobile => "mobile",
            Self::Admin => "admin",
            Self::Import => "import",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "web" => Some(Self::Web),
            "mobile" => Some(Self::Mobile),
            "admin" => Some(Self::Admin),
            "import" => Some(Self::Import),
            _ => None,
        }
    }

    /// The channels a signed-in person may claim for their own consent.
    pub fn is_self_service(self) -> bool {
        matches!(self, Self::Web | Self::Mobile)
    }
}

/// A published notice (`consent_notices`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ConsentNotice {
    pub id: Uuid,
    pub purpose: String,
    pub version: i32,
    pub language: String,
    pub title: Option<String>,
    pub body_url: String,
    /// SHA-256 of the notice text as published, hex on the wire.
    #[serde(with = "hex_bytes")]
    #[schema(value_type = String)]
    pub body_hash: Vec<u8>,
    pub published_at: DateTime<Utc>,
    pub retired_at: Option<DateTime<Utc>>,
}

/// One grant (`consents`), with the notice it was given against.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Consent {
    pub id: Uuid,
    pub user_id: Uuid,
    pub purpose: String,
    pub notice_id: Option<Uuid>,
    pub notice_version: Option<i32>,
    pub notice_language: Option<String>,
    pub granted_at: DateTime<Utc>,
    pub withdrawn_at: Option<DateTime<Utc>>,
    pub channel: ConsentChannel,
    pub evidence: serde_json::Value,
    pub guardian_user_id: Option<Uuid>,
}

impl Consent {
    pub fn is_active(&self) -> bool {
        self.withdrawn_at.is_none()
    }
}

/// What a person asks for (`rights_requests.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RightsKind {
    Access,
    Correction,
    Erasure,
    Grievance,
    Nomination,
}

impl RightsKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Correction => "correction",
            Self::Erasure => "erasure",
            Self::Grievance => "grievance",
            Self::Nomination => "nomination",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "access" => Some(Self::Access),
            "correction" => Some(Self::Correction),
            "erasure" => Some(Self::Erasure),
            "grievance" => Some(Self::Grievance),
            "nomination" => Some(Self::Nomination),
            _ => None,
        }
    }
}

/// Where a rights request stands (`rights_requests.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RightsStatus {
    Received,
    InProgress,
    Fulfilled,
    Rejected,
}

impl RightsStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::InProgress => "in_progress",
            Self::Fulfilled => "fulfilled",
            Self::Rejected => "rejected",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "received" => Some(Self::Received),
            "in_progress" => Some(Self::InProgress),
            "fulfilled" => Some(Self::Fulfilled),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }

    /// Received and in progress are open; fulfilled and rejected are final.
    pub fn is_open(self) -> bool {
        matches!(self, Self::Received | Self::InProgress)
    }
}

/// One rights request (`rights_requests`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RightsRequest {
    pub id: Uuid,
    pub user_id: Uuid,
    pub kind: RightsKind,
    pub status: RightsStatus,
    pub received_at: DateTime<Utc>,
    pub due_at: DateTime<Utc>,
    /// Set when the request is fulfilled. A rejection's time is in its audit event.
    pub fulfilled_at: Option<DateTime<Utc>>,
    pub details: serde_json::Value,
    pub export_audit_id: Option<Uuid>,
    pub handled_by: Option<Uuid>,
    pub response: Option<String>,
}

/// Lower-case hex of `bytes`.
pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// The bytes of a hex string (either case), or `None` when it is not valid hex.
pub fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// Hex text on the wire for a byte string.
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::encode_hex(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        super::decode_hex(&text).ok_or_else(|| serde::de::Error::custom("invalid hex"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purposes_and_languages_are_validated() {
        for ok in ["account", "marketing", "analytics", "a1"] {
            assert!(is_valid_purpose(ok), "{ok}");
        }
        for bad in [
            "",
            "Account",
            "account data",
            "1abc",
            "_x",
            "a-b",
            &"a".repeat(41),
        ] {
            assert!(!is_valid_purpose(bad), "{bad}");
        }
        for ok in ["en", "hi", "ta-IN"] {
            assert!(is_valid_language(ok), "{ok}");
        }
        for bad in ["", "-en", "en_IN", "e n", "english-language-tag"] {
            assert!(!is_valid_language(bad), "{bad}");
        }
    }

    #[test]
    fn wire_names_round_trip() {
        for c in [
            ConsentChannel::Web,
            ConsentChannel::Mobile,
            ConsentChannel::Admin,
            ConsentChannel::Import,
        ] {
            assert_eq!(ConsentChannel::parse(c.as_str()), Some(c));
            assert_eq!(serde_json::to_value(c).unwrap(), c.as_str());
        }
        for k in [
            RightsKind::Access,
            RightsKind::Correction,
            RightsKind::Erasure,
            RightsKind::Grievance,
            RightsKind::Nomination,
        ] {
            assert_eq!(RightsKind::parse(k.as_str()), Some(k));
            assert_eq!(serde_json::to_value(k).unwrap(), k.as_str());
        }
        for s in [
            RightsStatus::Received,
            RightsStatus::InProgress,
            RightsStatus::Fulfilled,
            RightsStatus::Rejected,
        ] {
            assert_eq!(RightsStatus::parse(s.as_str()), Some(s));
            assert_eq!(serde_json::to_value(s).unwrap(), s.as_str());
        }
        assert_eq!(ConsentChannel::parse("sms"), None);
        assert_eq!(ConsentChannel::parse("health_app"), None);
        assert!(ConsentChannel::Web.is_self_service() && ConsentChannel::Mobile.is_self_service());
        assert!(!ConsentChannel::Admin.is_self_service());
        assert!(!ConsentChannel::Import.is_self_service());
        assert!(RightsStatus::InProgress.is_open() && !RightsStatus::Rejected.is_open());
    }

    #[test]
    fn hex_round_trips_and_rejects_garbage() {
        assert_eq!(decode_hex("00AbFf"), Some(vec![0x00, 0xab, 0xff]));
        assert_eq!(encode_hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(decode_hex(""), Some(Vec::new()));
        for bad in ["0", "zz", "0g", "é1"] {
            assert_eq!(decode_hex(bad), None, "{bad}");
        }
    }

    #[test]
    fn notice_hash_is_hex_on_the_wire() {
        let n = ConsentNotice {
            id: Uuid::nil(),
            purpose: "account".into(),
            version: 1,
            language: "en".into(),
            title: None,
            body_url: "/legal/account".into(),
            body_hash: vec![0x00, 0xab, 0xff],
            published_at: Utc::now(),
            retired_at: None,
        };
        let json = serde_json::to_value(&n).unwrap();
        assert_eq!(json["body_hash"], "00abff");
        let back: ConsentNotice = serde_json::from_value(json).unwrap();
        assert_eq!(back, n);
    }
}
