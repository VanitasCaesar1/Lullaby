use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A user credential (phone, email, passkey, SSO, password).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credential {
    pub id: Uuid,
    pub user_id: Uuid,
    pub credential_type: CredentialType,
    pub identifier: String,
    pub identifier_normalized: String,
    pub is_verified: bool,
    pub verified_at: Option<DateTime<Utc>>,
    pub is_primary: bool,
    pub metadata: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub detached_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CredentialType {
    Phone,
    Email,
    Passkey,
    Sso,
    Password,
}

impl std::fmt::Display for CredentialType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Phone => write!(f, "phone"),
            Self::Email => write!(f, "email"),
            Self::Passkey => write!(f, "passkey"),
            Self::Sso => write!(f, "sso"),
            Self::Password => write!(f, "password"),
        }
    }
}

impl std::str::FromStr for CredentialType {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "phone" => Ok(Self::Phone),
            "email" => Ok(Self::Email),
            "passkey" => Ok(Self::Passkey),
            "sso" => Ok(Self::Sso),
            "password" => Ok(Self::Password),
            other => Err(format!("invalid credential type: {other}")),
        }
    }
}

/// Audit log entry for credential changes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialChange {
    pub id: Uuid,
    pub user_id: Uuid,
    pub credential_id: Option<Uuid>,
    pub change_type: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub reason: Option<String>,
    pub performed_by: Option<Uuid>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Recovery contact for account recovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryContact {
    pub id: Uuid,
    pub user_id: Uuid,
    pub contact_user_id: Option<Uuid>,
    pub contact_phone: String,
    pub contact_name: String,
    pub relationship: String,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
}

/// Recovery attempt record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryAttempt {
    pub id: Uuid,
    pub user_id: Uuid,
    pub method: String,
    pub status: String,
    pub cooling_until: Option<DateTime<Utc>>,
    pub verification_data: Option<serde_json::Value>,
    pub reviewed_by: Option<Uuid>,
    pub review_notes: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub created_at: DateTime<Utc>,
    pub resolved_at: Option<DateTime<Utc>>,
}

/// Account merge record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountMerge {
    pub id: Uuid,
    pub survivor_id: Uuid,
    pub donor_id: Uuid,
    pub initiated_by: String,
    pub admin_id: Option<Uuid>,
    pub credentials_moved: i32,
    pub records_migrated: serde_json::Value,
    pub donor_snapshot: serde_json::Value,
    pub status: String,
    pub rolled_back_at: Option<DateTime<Utc>>,
    pub rollback_reason: Option<String>,
    pub created_at: DateTime<Utc>,
}
