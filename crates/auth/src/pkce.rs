use base64::Engine;
use lullaby_common::{Error, Result};
use sha2::{Digest, Sha256};

/// Verify PKCE code challenge.
///
/// Only S256 is supported (RFC 7636 §4.2). The `plain` method is rejected
/// because it provides no protection against authorization code interception.
pub fn verify_pkce(
    code_verifier: &str,
    code_challenge: &str,
    code_challenge_method: &str,
) -> Result<bool> {
    match code_challenge_method {
        "S256" => {
            let mut hasher = Sha256::new();
            hasher.update(code_verifier.as_bytes());
            let hash = hasher.finalize();
            let computed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash);
            Ok(computed == code_challenge)
        }
        "plain" => {
            // M3: Reject plain method — it provides no security benefit
            Err(Error::Validation(
                "code_challenge_method 'plain' is not supported. Use 'S256'.".to_string(),
            ))
        }
        _ => Err(Error::Validation(format!(
            "Unsupported code_challenge_method: {}. Use 'S256'.",
            code_challenge_method
        ))),
    }
}

/// Generate a code verifier (for testing/client use)
pub fn generate_code_verifier() -> String {
    use rand::rngs::OsRng;
    use rand::Rng;
    let bytes: [u8; 32] = OsRng.gen();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Generate code challenge from verifier
pub fn generate_code_challenge(verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(verifier.as_bytes());
    let hash = hasher.finalize();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn test_pkce_s256() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = generate_code_challenge(verifier);
        assert!(verify_pkce(verifier, &challenge, "S256").unwrap());
    }

    #[test]
    fn test_pkce_plain_rejected() {
        let verifier = "test_verifier";
        assert!(verify_pkce(verifier, verifier, "plain").is_err());
    }

    #[test]
    fn test_pkce_unknown_method_rejected() {
        assert!(verify_pkce("v", "c", "unknown").is_err());
    }

    // --- Property-based tests ---

    proptest! {
        /// Any valid RFC 7636 verifier (43-128 unreserved chars) must roundtrip through S256.
        #[test]
        fn pkce_s256_roundtrip(verifier in "[a-zA-Z0-9\\-._~]{43,128}") {
            let challenge = generate_code_challenge(&verifier);
            prop_assert!(verify_pkce(&verifier, &challenge, "S256").unwrap());
        }

        /// A wrong verifier must never pass verification (collision astronomically unlikely).
        #[test]
        fn pkce_wrong_verifier_rejected(
            verifier in "[a-zA-Z0-9\\-._~]{43,128}",
            wrong in "[a-zA-Z0-9\\-._~]{43,128}",
        ) {
            prop_assume!(verifier != wrong);
            let challenge = generate_code_challenge(&verifier);
            prop_assert!(!verify_pkce(&wrong, &challenge, "S256").unwrap());
        }

        /// The plain method must always be rejected regardless of input.
        #[test]
        fn pkce_plain_always_rejected(verifier in "\\PC{1,128}") {
            prop_assert!(verify_pkce(&verifier, &verifier, "plain").is_err());
        }

        /// generate_code_verifier produces unique values.
        #[test]
        fn code_verifier_uniqueness(_seed in 0u64..10000) {
            let v1 = generate_code_verifier();
            let v2 = generate_code_verifier();
            prop_assert_ne!(v1, v2);
        }

        /// Challenge is deterministic for the same verifier.
        #[test]
        fn challenge_deterministic(verifier in "[a-zA-Z0-9]{43,128}") {
            let c1 = generate_code_challenge(&verifier);
            let c2 = generate_code_challenge(&verifier);
            prop_assert_eq!(c1, c2);
        }

        /// Different verifiers produce different challenges.
        #[test]
        fn different_verifiers_different_challenges(
            a in "[a-zA-Z0-9]{43,128}",
            b in "[a-zA-Z0-9]{43,128}",
        ) {
            prop_assume!(a != b);
            prop_assert_ne!(generate_code_challenge(&a), generate_code_challenge(&b));
        }
    }
}
