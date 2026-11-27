//! Secrets for organization API keys and machine apps.
//!
//! Two formats, one generator:
//!
//! * API key: `lsk_<live|dev>_<id>.<secret>`
//! * machine-app credential: `lsm_<live|dev>_<id>.<secret>`
//! * management key (admin API): `lsa_<live|dev>_<id>.<secret>`
//!
//! `id` is 16 random bytes and `secret` 32 random bytes, both base64url without padding, both
//! from the operating system's CSPRNG. The id is the lookup key and is not secret. Only the
//! SHA-256 digest of the secret text is stored (32 raw bytes; a secret with 256 random bits needs
//! no slow hash) and it is compared in constant time. The full value exists once, in
//! the return of [`generate`], so the caller can show it once; nothing here logs it, and
//! [`NewSecret`]'s `Debug` hides it.
//!
//! The marker (`live` on production, `dev` elsewhere) comes from the deployment. A secret with the
//! other marker is refused by [`parse`] before any lookup, so a development key never costs a
//! production database read.

use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use subtle::ConstantTimeEq;

/// Prefix of an API key; it makes the key findable by secret scanners.
pub const API_KEY_PREFIX: &str = "lsk_";
/// Prefix of a machine-app secret.
pub const MACHINE_SECRET_PREFIX: &str = "lsm_";
/// Prefix of a management key (the admin API's bearer credential).
pub const MANAGEMENT_KEY_PREFIX: &str = "lsa_";
/// The two deployment markers.
pub const MARKERS: [&str; 2] = ["live", "dev"];

const ID_BYTES: usize = 16;
const SECRET_BYTES: usize = 32;
/// Length of 16 bytes in base64url without padding.
const ID_CHARS: usize = 22;
/// Length of 32 bytes in base64url without padding.
const SECRET_CHARS: usize = 43;
/// Characters of the secret kept as the hint.
const HINT_CHARS: usize = 4;

/// Which of the two formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretKind {
    ApiKey,
    MachineSecret,
    ManagementKey,
}

impl SecretKind {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::ApiKey => API_KEY_PREFIX,
            Self::MachineSecret => MACHINE_SECRET_PREFIX,
            Self::ManagementKey => MANAGEMENT_KEY_PREFIX,
        }
    }
}

/// A freshly generated secret. `value` is shown to the person once and never stored.
#[derive(Clone, PartialEq, Eq)]
pub struct NewSecret {
    /// The whole string the caller presents.
    pub value: String,
    /// The lookup id inside it.
    pub id: String,
    /// SHA-256 of the secret part: what the table stores.
    pub secret_hash: [u8; 32],
    /// Last four characters of the secret part.
    pub hint: String,
}

impl std::fmt::Debug for NewSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewSecret")
            .field("id", &self.id)
            .field("value", &"<hidden>")
            .finish()
    }
}

/// What a presented string says: the id to look up and the digest to compare with the row's.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedSecret {
    pub id: String,
    pub secret_hash: [u8; 32],
}

impl std::fmt::Debug for ParsedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedSecret")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Why a presented string is not a secret of this deployment. Carries nothing from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// Does not start with the format's prefix.
    #[error("not a secret of this kind")]
    NotASecret,
    /// The marker is not this deployment's (or not a marker at all).
    #[error("wrong deployment marker")]
    WrongMarker,
    /// Right prefix and marker, wrong shape.
    #[error("malformed secret")]
    Malformed,
}

fn random_b64url(bytes: usize) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// SHA-256 of a secret's text.
pub fn hash_secret(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

/// Generate a secret for `marker` (`live` or `dev`) from the OS CSPRNG.
pub fn generate(kind: SecretKind, marker: &str) -> NewSecret {
    let id = random_b64url(ID_BYTES);
    let secret = random_b64url(SECRET_BYTES);
    let hint = secret[secret.len() - HINT_CHARS..].to_string();
    NewSecret {
        value: format!("{}{}_{}.{}", kind.prefix(), marker, id, secret),
        secret_hash: hash_secret(&secret),
        id,
        hint,
    }
}

fn is_b64url(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Split a presented secret. The marker is checked first and a mismatch is refused before any
/// other work; the caller then looks the id up and compares digests with [`digests_match`].
pub fn parse(kind: SecretKind, marker: &str, raw: &str) -> Result<ParsedSecret, ParseError> {
    let rest = raw
        .strip_prefix(kind.prefix())
        .ok_or(ParseError::NotASecret)?;
    let (found, rest) = rest.split_once('_').ok_or(ParseError::Malformed)?;
    if found != marker || !MARKERS.contains(&found) {
        return Err(ParseError::WrongMarker);
    }
    let (id, secret) = rest.split_once('.').ok_or(ParseError::Malformed)?;
    if !is_b64url(id, ID_CHARS) || !is_b64url(secret, SECRET_CHARS) {
        return Err(ParseError::Malformed);
    }
    Ok(ParsedSecret {
        id: id.to_string(),
        secret_hash: hash_secret(secret),
    })
}

/// Constant-time comparison of a stored digest with a presented one. A stored value of the wrong
/// length (it cannot be, the column is checked) never matches.
pub fn digests_match(stored: &[u8], presented: &[u8; 32]) -> bool {
    stored.len() == presented.len() && bool::from(stored.ct_eq(presented))
}

/// A digest to compare against when the id is unknown, so the work done does not say whether the
/// id exists. Random per process, so it matches nothing a caller can present.
pub fn dummy_hash() -> &'static [u8; 32] {
    static DUMMY: OnceLock<[u8; 32]> = OnceLock::new();
    DUMMY.get_or_init(|| {
        let mut buf = [0u8; 32];
        OsRng.fill_bytes(&mut buf);
        buf
    })
}

/// A new machine-app client id: `m2m_` and 32 lowercase hex characters (16 random bytes).
pub fn new_machine_client_id() -> String {
    let mut buf = [0u8; 16];
    OsRng.fill_bytes(&mut buf);
    format!("m2m_{}", hex::encode(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret_part(value: &str) -> &str {
        value.rsplit_once('.').unwrap().1
    }

    #[test]
    fn api_key_has_the_documented_shape() {
        let key = generate(SecretKind::ApiKey, "dev");
        assert!(key.value.starts_with("lsk_dev_"), "{}", key.value);
        assert_eq!(key.id.len(), 22);
        assert_eq!(secret_part(&key.value).len(), 43);
        assert!(key.value.contains(&format!("_{}.", key.id)));
        let machine = generate(SecretKind::MachineSecret, "live");
        assert!(machine.value.starts_with("lsm_live_"), "{}", machine.value);
        let management = generate(SecretKind::ManagementKey, "dev");
        assert!(
            management.value.starts_with("lsa_dev_"),
            "{}",
            management.value
        );
        assert_eq!(
            parse(SecretKind::ApiKey, "dev", &management.value).unwrap_err(),
            ParseError::NotASecret,
            "a management key is never read as an organization key"
        );
    }

    #[test]
    fn secret_is_256_random_bits_and_never_repeats() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let a = generate(SecretKind::ApiKey, "dev");
        let b = generate(SecretKind::ApiKey, "dev");
        assert_ne!(a.value, b.value);
        assert_ne!(a.id, b.id);
        assert_eq!(
            URL_SAFE_NO_PAD.decode(secret_part(&a.value)).unwrap().len(),
            32
        );
        assert_eq!(URL_SAFE_NO_PAD.decode(&a.id).unwrap().len(), 16);
    }

    #[test]
    fn hash_round_trips_as_32_raw_bytes() {
        let key = generate(SecretKind::ApiKey, "dev");
        assert_eq!(key.secret_hash, hash_secret(secret_part(&key.value)));
        let parsed = parse(SecretKind::ApiKey, "dev", &key.value).unwrap();
        assert_eq!(parsed.id, key.id);
        assert_eq!(parsed.secret_hash, key.secret_hash);
        assert!(digests_match(&key.secret_hash, &parsed.secret_hash));
        // The digest is of the secret alone, not of the whole string.
        assert_ne!(key.secret_hash, hash_secret(&key.value));
    }

    #[test]
    fn a_different_secret_does_not_match() {
        let key = generate(SecretKind::ApiKey, "dev");
        let other = generate(SecretKind::ApiKey, "dev");
        let forged = key
            .value
            .replace(secret_part(&key.value), secret_part(&other.value));
        let parsed = parse(SecretKind::ApiKey, "dev", &forged).unwrap();
        assert_eq!(parsed.id, key.id);
        assert!(!digests_match(&key.secret_hash, &parsed.secret_hash));
        assert!(!digests_match(&key.secret_hash[..31], &parsed.secret_hash));
        assert!(!digests_match(&[], &parsed.secret_hash));
        assert!(!digests_match(dummy_hash(), &parsed.secret_hash));
    }

    #[test]
    fn marker_mismatch_is_refused_before_anything_else() {
        let dev = generate(SecretKind::ApiKey, "dev");
        assert_eq!(
            parse(SecretKind::ApiKey, "live", &dev.value).unwrap_err(),
            ParseError::WrongMarker
        );
        let live = generate(SecretKind::MachineSecret, "live");
        assert_eq!(
            parse(SecretKind::MachineSecret, "dev", &live.value).unwrap_err(),
            ParseError::WrongMarker
        );
        // A marker that is neither is wrong even when it equals the (misconfigured) caller's.
        let odd = generate(SecretKind::ApiKey, "staging");
        assert_eq!(
            parse(SecretKind::ApiKey, "staging", &odd.value).unwrap_err(),
            ParseError::WrongMarker
        );
        // A wrong marker is reported even when the rest is garbage: no later check ran.
        assert_eq!(
            parse(SecretKind::ApiKey, "live", "lsk_dev_x").unwrap_err(),
            ParseError::WrongMarker
        );
    }

    #[test]
    fn the_two_kinds_are_not_interchangeable() {
        let key = generate(SecretKind::ApiKey, "dev");
        assert_eq!(
            parse(SecretKind::MachineSecret, "dev", &key.value).unwrap_err(),
            ParseError::NotASecret
        );
        let machine = generate(SecretKind::MachineSecret, "dev");
        assert_eq!(
            parse(SecretKind::ApiKey, "dev", &machine.value).unwrap_err(),
            ParseError::NotASecret
        );
    }

    #[test]
    fn malformed_secrets_are_refused() {
        let key = generate(SecretKind::ApiKey, "dev");
        let secret = secret_part(&key.value).to_string();
        for bad in [
            String::new(),
            "lsk_".to_string(),
            "lsk_dev".to_string(),
            "lsk_dev_".to_string(),
            format!("lsk_dev_{}", key.id),
            format!("lsk_dev_{}.", key.id),
            format!("lsk_dev_.{secret}"),
            format!("lsk_dev_{}.{}", &key.id[1..], secret),
            format!("lsk_dev_{}.{}x", key.id, secret),
            format!("lsk_dev_{}.{}", key.id, &secret[..42]),
            format!("lsk_dev_{}.{}+", key.id, &secret[..42]),
            format!("lsk_dev_{}.{} ", key.id, &secret[..42]),
            format!("lsk_dev_{}.{}.{}", key.id, secret, secret),
            "Bearer lsk_dev_x.y".to_string(),
        ] {
            assert!(
                parse(SecretKind::ApiKey, "dev", &bad).is_err(),
                "accepted {bad:?}"
            );
        }
    }

    #[test]
    fn hint_is_the_last_four_characters_of_the_secret() {
        let key = generate(SecretKind::MachineSecret, "dev");
        let secret = secret_part(&key.value);
        assert_eq!(key.hint, &secret[secret.len() - 4..]);
        assert_eq!(key.hint.len(), 4);
        assert!(key.value.ends_with(&key.hint));
    }

    #[test]
    fn debug_never_shows_the_value_or_the_digest() {
        let key = generate(SecretKind::ApiKey, "dev");
        let shown = format!("{key:?}");
        assert!(!shown.contains(secret_part(&key.value)));
        assert!(!shown.contains("lsk_"));
        let parsed = parse(SecretKind::ApiKey, "dev", &key.value).unwrap();
        let shown = format!("{parsed:?}");
        assert!(!shown.contains(&format!("{:?}", parsed.secret_hash)));
    }

    #[test]
    fn machine_client_ids_match_the_table_check() {
        let id = new_machine_client_id();
        assert_eq!(id.len(), 36);
        assert!(id.starts_with("m2m_"));
        assert!(id[4..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_ne!(id, new_machine_client_id());
    }
}
