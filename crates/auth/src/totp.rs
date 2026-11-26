use totp_rs::{Algorithm, Secret, TOTP};
use treato_common::{Error, Result};

/// Length of one TOTP time step, in seconds.
const PERIOD_SECS: u64 = 30;

/// TOTP 2FA Service (Google Authenticator compatible)
pub struct TotpService;

impl TotpService {
    /// Generate a new TOTP secret for a user
    pub fn generate_secret() -> Result<String> {
        let secret = Secret::generate_secret();
        Ok(secret.to_encoded().to_string())
    }

    /// Generate a QR code URL for authenticator apps
    pub fn generate_qr_uri(secret: &str, email: &str, issuer: &str) -> Result<String> {
        let totp = Self::create_totp(secret, email, issuer)?;
        Ok(totp.get_url())
    }

    /// Verify a TOTP code
    pub fn verify(secret: &str, code: &str, email: &str, issuer: &str) -> Result<bool> {
        let totp = Self::create_totp(secret, email, issuer)?;
        Ok(totp.check_current(code).unwrap_or(false))
    }

    /// The time step (Unix time / 30) whose code is `code`, among the steps `verify` accepts:
    /// the current one and one either side. `None` when it matches none.
    ///
    /// totp-rs checks codes but does not stop a code being used twice; RFC 6238 section 5.2
    /// leaves that to the verifier. Callers store the returned step and accept only later ones
    /// (as django-otp does with `last_t`). The comparison is totp-rs's own constant-time `check`.
    pub fn matching_step(
        secret: &str,
        code: &str,
        email: &str,
        issuer: &str,
    ) -> Result<Option<u64>> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| Error::Internal(format!("Clock before 1970: {}", e)))?
            .as_secs();
        Self::matching_step_at(secret, code, email, issuer, now)
    }

    /// [`TotpService::matching_step`] at Unix time `now`.
    pub fn matching_step_at(
        secret: &str,
        code: &str,
        email: &str,
        issuer: &str,
        now: u64,
    ) -> Result<Option<u64>> {
        // Skew 0, so each `check` tests exactly one step.
        let totp = Self::build(secret, email, issuer, 0)?;
        let current = now / PERIOD_SECS;
        Ok([current.saturating_sub(1), current, current + 1]
            .into_iter()
            .find(|step| totp.check(code, step * PERIOD_SECS)))
    }

    /// Generate current TOTP code (for testing)
    pub fn generate_current(secret: &str, email: &str, issuer: &str) -> Result<String> {
        let totp = Self::create_totp(secret, email, issuer)?;
        totp.generate_current()
            .map_err(|e| Error::Validation(format!("Failed to generate TOTP: {}", e)))
    }

    fn create_totp(secret: &str, email: &str, issuer: &str) -> Result<TOTP> {
        // Skew 1: one period before and after the current one.
        Self::build(secret, email, issuer, 1)
    }

    fn build(secret: &str, email: &str, issuer: &str, skew: u8) -> Result<TOTP> {
        let secret = Secret::Encoded(secret.to_string());

        TOTP::new(
            Algorithm::SHA1,
            6, // digits
            skew,
            PERIOD_SECS,
            secret
                .to_bytes()
                .map_err(|e| Error::Validation(format!("Invalid secret: {}", e)))?,
            Some(issuer.to_string()),
            email.to_string(),
        )
        .map_err(|e| Error::Validation(format!("Failed to create TOTP: {}", e)))
    }
}

/// Generate backup codes (one-time use recovery codes)
pub fn generate_backup_codes(count: usize) -> Vec<String> {
    use rand::rngs::OsRng;
    use rand::Rng;

    (0..count)
        .map(|_| {
            // Generate 8-character alphanumeric codes in format XXXX-XXXX
            let part1: String = (0..4)
                .map(|_| {
                    let idx = OsRng.gen_range(0..36);
                    if idx < 10 {
                        (b'0' + idx) as char
                    } else {
                        (b'A' + idx - 10) as char
                    }
                })
                .collect();
            let part2: String = (0..4)
                .map(|_| {
                    let idx = OsRng.gen_range(0..36);
                    if idx < 10 {
                        (b'0' + idx) as char
                    } else {
                        (b'A' + idx - 10) as char
                    }
                })
                .collect();
            format!("{}-{}", part1, part2)
        })
        .collect()
}

/// Hash a backup code for storage
pub fn hash_backup_code(code: &str) -> String {
    use sha2::{Digest, Sha256};
    let normalized = code.to_uppercase().replace("-", "");
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    hex_encode(&hasher.finalize())
}

/// Verify a backup code against stored hashes (constant-time comparison)
pub fn verify_backup_code(code: &str, hashed_codes: &[String]) -> Option<usize> {
    let code_hash = hash_backup_code(code);
    let code_hash_bytes = code_hash.as_bytes();

    // H1: Use constant-time comparison to prevent timing side-channel attacks.
    // We check ALL hashes regardless of match to avoid leaking which index matched.
    let mut found_index: Option<usize> = None;
    for (i, h) in hashed_codes.iter().enumerate() {
        let h_bytes = h.as_bytes();
        if h_bytes.len() == code_hash_bytes.len() {
            let mut diff: u8 = 0;
            for (a, b) in code_hash_bytes.iter().zip(h_bytes.iter()) {
                diff |= a ^ b;
            }
            if diff == 0 {
                found_index = Some(i);
            }
        }
    }
    found_index
}

fn hex_encode(data: &[u8]) -> String {
    hex::encode(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn test_totp_flow() {
        let secret = TotpService::generate_secret().unwrap();
        let uri = TotpService::generate_qr_uri(&secret, "test@example.com", "Treato ID").unwrap();
        assert!(uri.starts_with("otpauth://totp/"));

        // Generate and verify current code
        let code = TotpService::generate_current(&secret, "test@example.com", "Treato ID").unwrap();
        assert!(TotpService::verify(&secret, &code, "test@example.com", "Treato ID").unwrap());
    }

    #[test]
    fn matching_step_names_the_step_of_the_code() {
        let secret = TotpService::generate_secret().unwrap();
        let step = 58_000_000_u64;
        let code = TotpService::build(&secret, "a@example.com", "Treato ID", 0)
            .unwrap()
            .generate(step * PERIOD_SECS);
        let at = |now: u64| {
            TotpService::matching_step_at(&secret, &code, "a@example.com", "Treato ID", now)
                .unwrap()
        };
        // Accepted in its own step and one step either side, always naming its own step.
        assert_eq!(at(step * PERIOD_SECS + 5), Some(step));
        assert_eq!(at((step + 1) * PERIOD_SECS), Some(step));
        assert_eq!(at((step - 1) * PERIOD_SECS + 29), Some(step));
        // Two steps away it is refused, as `verify` refuses it.
        assert_eq!(at((step + 2) * PERIOD_SECS), None);
        assert_eq!(at((step - 2) * PERIOD_SECS), None);
    }

    #[test]
    fn test_backup_codes() {
        let codes = generate_backup_codes(10);
        assert_eq!(codes.len(), 10);

        let hashed: Vec<String> = codes.iter().map(|c| hash_backup_code(c)).collect();

        // Verify first code
        let idx = verify_backup_code(&codes[0], &hashed);
        assert_eq!(idx, Some(0));

        // Invalid code
        let idx = verify_backup_code("XXXX-XXXX", &hashed);
        assert_eq!(idx, None);
    }

    // --- Property-based tests ---

    proptest! {
        /// Random strings should never pass as valid TOTP codes.
        #[test]
        fn random_string_never_passes_totp(code in "[a-zA-Z0-9]{1,20}") {
            let secret = TotpService::generate_secret().unwrap();
            let result = TotpService::verify(&secret, &code, "test@example.com", "Treato");
            // Either returns Ok(false) or Err — never Ok(true) for random input
            // (astronomically unlikely to match the current 6-digit window)
            if let Ok(true) = result {
                // If it somehow matched, it must be exactly 6 digits
                prop_assert!(code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()));
            }
        }

        /// Backup code hashing is deterministic.
        #[test]
        fn backup_code_hash_deterministic(code in "[A-Z0-9]{4}-[A-Z0-9]{4}") {
            let h1 = hash_backup_code(&code);
            let h2 = hash_backup_code(&code);
            prop_assert_eq!(h1, h2);
        }

        /// Backup code verification is case-insensitive and dash-insensitive.
        #[test]
        fn backup_code_case_insensitive(code in "[A-Z0-9]{4}-[A-Z0-9]{4}") {
            let hashed = vec![hash_backup_code(&code)];
            // Lowercase version should also verify
            let lower = code.to_lowercase();
            prop_assert!(verify_backup_code(&lower, &hashed).is_some());
            // Without dash should also verify
            let no_dash = code.replace('-', "");
            prop_assert!(verify_backup_code(&no_dash, &hashed).is_some());
        }

        /// Wrong backup codes must never verify against any stored hash.
        #[test]
        fn wrong_backup_code_rejected(
            real in "[A-Z0-9]{4}-[A-Z0-9]{4}",
            fake in "[A-Z0-9]{4}-[A-Z0-9]{4}",
        ) {
            prop_assume!(real.to_uppercase().replace('-', "") != fake.to_uppercase().replace('-', ""));
            let hashed = vec![hash_backup_code(&real)];
            prop_assert!(verify_backup_code(&fake, &hashed).is_none());
        }

        /// Generated backup codes are all unique.
        #[test]
        fn backup_codes_unique(count in 5usize..20) {
            let codes = generate_backup_codes(count);
            let mut seen = std::collections::HashSet::new();
            for code in &codes {
                prop_assert!(seen.insert(code.clone()), "Duplicate backup code: {}", code);
            }
        }

        /// Backup codes match the expected format XXXX-XXXX.
        #[test]
        fn backup_code_format(_seed in 0u64..1000) {
            let codes = generate_backup_codes(1);
            let code = &codes[0];
            prop_assert_eq!(code.len(), 9); // 4 + 1 + 4
            prop_assert_eq!(&code[4..5], "-");
            prop_assert!(code[..4].chars().all(|c| c.is_ascii_alphanumeric()));
            prop_assert!(code[5..].chars().all(|c| c.is_ascii_alphanumeric()));
        }
    }
}
