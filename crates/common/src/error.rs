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
}
