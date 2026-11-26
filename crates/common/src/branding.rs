//! What the service calls itself where people see it (`[branding]`).
//!
//! One `product_name` is used by every user-facing string the server writes: email subjects,
//! bodies and the sender name, the text of an SMS code, the issuer an authenticator app shows
//! next to a TOTP code, and the relying-party name a passkey prompt shows (unless
//! `[webauthn] rp_name` says otherwise).

use serde::{Deserialize, Serialize};

/// The product name when `[branding]` sets none.
pub const DEFAULT_PRODUCT_NAME: &str = "Lullaby";

/// The longest product name accepted, in characters.
pub const PRODUCT_NAME_MAX_CHARS: usize = 64;

/// `[branding]`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct BrandingConfig {
    /// The name people see (`PRODUCT_NAME` overrides). Default `Lullaby`.
    #[serde(default = "default_product_name")]
    pub product_name: String,
}

fn default_product_name() -> String {
    DEFAULT_PRODUCT_NAME.to_string()
}

impl Default for BrandingConfig {
    fn default() -> Self {
        Self {
            product_name: default_product_name(),
        }
    }
}

impl BrandingConfig {
    /// Apply `PRODUCT_NAME` (surrounding space removed; a blank value is ignored).
    pub fn apply_env(&mut self, env: &dyn Fn(&str) -> Option<String>) {
        if let Some(v) = env("PRODUCT_NAME").filter(|v| !v.trim().is_empty()) {
            self.product_name = v.trim().to_string();
        }
    }

    /// The name must be printable and short, and must not contain `:`: an `otpauth://` URI uses
    /// the issuer as the label prefix before a colon, so a colon in it would break every
    /// authenticator app enrolment.
    pub fn validate(&self) -> Result<(), String> {
        let name = self.product_name.trim();
        if name.is_empty() {
            return Err("branding.product_name is empty".to_string());
        }
        if name.chars().count() > PRODUCT_NAME_MAX_CHARS {
            return Err(format!(
                "branding.product_name is longer than {PRODUCT_NAME_MAX_CHARS} characters"
            ));
        }
        if name.chars().any(|c| c.is_control() || c == ':') {
            return Err(
                "branding.product_name must not contain a colon or control characters".to_string(),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_lullaby_and_the_env_overrides_it() {
        let mut b = BrandingConfig::default();
        assert_eq!(b.product_name, "Lullaby");
        b.apply_env(&|k| (k == "PRODUCT_NAME").then(|| "  Acme ID ".to_string()));
        assert_eq!(b.product_name, "Acme ID");
        b.apply_env(&|_| Some("   ".to_string()));
        assert_eq!(b.product_name, "Acme ID", "a blank value is ignored");
    }

    #[test]
    fn a_name_an_authenticator_cannot_show_is_refused() {
        for bad in ["", "  ", "Acme: ID", "Acme\nID", &"x".repeat(65)] {
            let b = BrandingConfig {
                product_name: bad.to_string(),
            };
            assert!(b.validate().is_err(), "{bad:?}");
        }
        assert!(BrandingConfig::default().validate().is_ok());
    }
}
