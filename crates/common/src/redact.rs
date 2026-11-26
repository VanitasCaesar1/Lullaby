//! Log-safe stand-ins for personal data.
//!
//! Logs must never carry an email, phone number, IP, name, token or code. When
//! two log lines need to be correlated without revealing the value, log
//! `redact(value)` instead: a short keyed hash that is stable within one
//! process and cannot be reversed or brute-forced offline (the key is random
//! per process and never leaves it).

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::OnceLock;

fn hasher_state() -> &'static RandomState {
    static STATE: OnceLock<RandomState> = OnceLock::new();
    STATE.get_or_init(RandomState::new)
}

/// Eight hex characters of a per-process keyed hash of `value`.
pub fn redact(value: &str) -> String {
    let digest = hasher_state().hash_one(value);
    format!("{:08x}", digest >> 32)
}

/// First eight characters of an already-hashed identifier (e.g. a stored
/// token hash), enough to correlate lines without exposing the full value.
pub fn hash_prefix(hash: &str) -> &str {
    let end = hash
        .char_indices()
        .nth(8)
        .map(|(i, _)| i)
        .unwrap_or(hash.len());
    &hash[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_is_stable_short_and_hides_the_value() {
        let a = redact("someone@example.com");
        assert_eq!(a, redact("someone@example.com"));
        assert_ne!(a, redact("other@example.com"));
        assert_eq!(a.len(), 8);
        assert!(!a.contains("someone"));
    }

    #[test]
    fn hash_prefix_truncates_on_char_boundaries() {
        assert_eq!(hash_prefix("0123456789abcdef"), "01234567");
        assert_eq!(hash_prefix("abc"), "abc");
        assert_eq!(hash_prefix(""), "");
        assert_eq!(hash_prefix("ééééééééé"), "éééééééé");
    }
}
