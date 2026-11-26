use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("User not found")]
    UserNotFound,

    #[error("User already exists")]
    UserAlreadyExists,

    #[error("Invalid credentials")]
    InvalidCredentials,

    #[error("Session not found")]
    SessionNotFound,

    #[error("Session expired")]
    SessionExpired,

    #[error("Invalid token")]
    InvalidToken,

    #[error("Token expired")]
    TokenExpired,

    /// An RS256 token names a `kid` the key ring does not hold. For every caller that does not
    /// retry (`AppState::verify_bearer` does, once, after a rate-limited reload) it is as final as
    /// [`Error::InvalidToken`]; the kid is deliberately not in the text.
    #[error("Unknown signing key")]
    UnknownKid(String),

    /// The key ring has no active signing key (it was revoked or wiped and nothing replaced it).
    /// Minting answers 503; verification of the keys still published carries on.
    #[error("No signing key available")]
    NoSigner,

    #[error("Account locked")]
    AccountLocked,

    #[error("Validation error: {0}")]
    Validation(String),

    #[error("Storage error: {0}")]
    Storage(String),

    #[error("Config error: {0}")]
    Config(String),

    #[error("Internal error: {0}")]
    Internal(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML error: {0}")]
    Toml(#[from] toml::de::Error),

    /// A code proved a phone that a clinic registered for a placeholder (migration 110) and the
    /// person has not answered "Is this you?" yet. Nothing changed. Neither the text nor `Debug`
    /// carries the name or the number.
    #[error("A clinic registered this number for a placeholder; the person must answer the claim question")]
    ClaimRequired {
        placeholder_id: uuid::Uuid,
        first_name: ClaimName,
    },

    /// A claim answer (a ticket) no longer matches the number: the placeholder whose name was
    /// shown no longer holds it, or a verified owner holds it now. Nothing changed.
    #[error("The claim answer no longer matches the placeholder holding this number")]
    ClaimStale,

    /// A hand edit of an unclaimed placeholder's email or phone (console). Its contact details
    /// are the registering clinic's and change only through the backend's placeholder route.
    #[error("The account is a clinic-registered placeholder nobody has claimed")]
    UnclaimedPlaceholder,
}

/// The first name a clinic typed for a placeholder, shown to the person only after they proved
/// the number by code. `Debug` hides it, so an error logged with `{:?}` cannot leak it.
#[derive(Clone, PartialEq, Eq)]
pub struct ClaimName(String);

impl ClaimName {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_inner(self) -> String {
        self.0
    }
}

impl std::fmt::Debug for ClaimName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClaimName(<redacted>)")
    }
}

#[cfg(test)]
mod claim_tests {
    use super::*;

    #[test]
    fn a_claim_error_never_prints_the_name() {
        let err = Error::ClaimRequired {
            placeholder_id: uuid::Uuid::nil(),
            first_name: ClaimName::new("Lakshmi"),
        };
        assert!(!err.to_string().contains("Lakshmi"));
        assert!(!format!("{err:?}").contains("Lakshmi"));
    }
}
