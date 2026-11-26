//! Account lockout with progressive delays (Google-style)

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Tracks progressive lockout state per user
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountLockout {
    pub user_id: Uuid,
    pub consecutive_lockouts: i32,
    pub last_lockout_at: Option<DateTime<Utc>>,
    pub last_failed_at: Option<DateTime<Utc>>,
    pub total_failed_attempts: i32,
}

impl AccountLockout {
    /// Get the lockout duration for the current lockout level.
    /// Progressive: 1min → 5min → 15min → 1hr → 1hr (capped)
    pub fn lockout_duration_secs(&self) -> u64 {
        match self.consecutive_lockouts {
            0 => 0,
            1 => 60,   // 1 minute
            2 => 300,  // 5 minutes
            3 => 900,  // 15 minutes
            _ => 3600, // 1 hour (capped)
        }
    }

    /// Check if the account is currently locked
    pub fn is_locked(&self) -> bool {
        if self.consecutive_lockouts == 0 {
            return false;
        }
        if let Some(locked_at) = self.last_lockout_at {
            let duration = self.lockout_duration_secs() as i64;
            let unlock_at = locked_at + chrono::Duration::seconds(duration);
            Utc::now() < unlock_at
        } else {
            false
        }
    }

    /// Get seconds remaining until unlock (0 if not locked)
    pub fn seconds_until_unlock(&self) -> u64 {
        if let Some(locked_at) = self.last_lockout_at {
            let duration = self.lockout_duration_secs() as i64;
            let unlock_at = locked_at + chrono::Duration::seconds(duration);
            let remaining = (unlock_at - Utc::now()).num_seconds();
            if remaining > 0 {
                remaining as u64
            } else {
                0
            }
        } else {
            0
        }
    }
}

/// Known IP address for a user (suspicious login detection)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserKnownIp {
    pub id: Uuid,
    pub user_id: Uuid,
    pub ip_address: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub login_count: i32,
    pub is_trusted: bool,
    pub user_agent: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
}

/// Impersonation session log
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpersonationLog {
    pub id: Uuid,
    pub admin_id: Uuid,
    pub target_user_id: Uuid,
    pub reason: Option<String>,
    pub started_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub ended_at: Option<DateTime<Utc>>,
    pub end_reason: Option<String>,
    pub access_token_jti: Option<Uuid>,
}
