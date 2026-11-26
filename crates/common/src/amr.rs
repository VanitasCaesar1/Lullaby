//! Authentication methods (`amr`, RFC 8176) and what they prove.
//!
//! A session is multi-factor only when the methods it records, as verified by the server, come
//! from two different factor classes. The marker `mfa` proves nothing by itself: it is added to a
//! token only after [`is_multi_factor`] holds, and it is never counted.
//!
//! | class         | `amr` values                         |
//! |---------------|--------------------------------------|
//! | knowledge     | `password`, `pwd`, `ldap`            |
//! | inbox         | `email_otp`, `magic_link`            |
//! | phone         | `sms`, `otp`                         |
//! | federated     | `fed`                                |
//! | authenticator | `totp`, `backup` (the app's backup)  |
//! | passkey       | `passkey`, `webauthn`, `hwk`         |
//! | user verified | `uv` (only beside a passkey value)   |
//!
//! `uv`: the authenticator verified the person (biometric or device PIN) during a passkey
//! assertion; only the server adds it, after checking the UV flag
//! (`AuthenticationResult::user_verified()`). It is the "something you are or know" next to the
//! "something you have" of the key itself, so a passkey sign-in with `uv` is multi-factor on its
//! own, as NIST treats a multi-factor cryptographic authenticator (founder decision, 6 Nov 2026,
//! replacing the 29 Oct rule that a passkey alone is one factor). `uv` counts only when a passkey
//! value is also recorded: alone, or beside a password, a code or a federated sign-in, it is no
//! factor at all, so it cannot make a code multi-factor.
//!
//! So a password or a code followed by an authenticator code, a password followed by a passkey,
//! and a passkey with `uv` are multi-factor; an email code, a magic link, a phone code, a
//! federated sign-in or a passkey without `uv` alone are not.

/// The marker a token carries next to its methods once they are multi-factor.
pub const MFA_MARKER: &str = "mfa";

/// The `amr` value of each first factor that can be followed by a second one.
pub mod method {
    pub const PASSWORD: &str = "password";
    pub const EMAIL_OTP: &str = "email_otp";
    pub const MAGIC_LINK: &str = "magic_link";
    pub const SMS: &str = "sms";
    pub const FEDERATED: &str = "fed";
    pub const TOTP: &str = "totp";
    pub const BACKUP: &str = "backup";
    pub const PASSKEY: &str = "passkey";
    /// The authenticator verified the person during a passkey assertion. Server-set only.
    pub const USER_VERIFIED: &str = "uv";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FactorClass {
    Knowledge,
    Inbox,
    Phone,
    Federated,
    Authenticator,
    Passkey,
    UserVerification,
}

fn class_of(method: &str) -> Option<FactorClass> {
    Some(match method {
        "password" | "pwd" | "ldap" => FactorClass::Knowledge,
        "email_otp" | "magic_link" => FactorClass::Inbox,
        "sms" | "otp" => FactorClass::Phone,
        "fed" => FactorClass::Federated,
        "totp" | "backup" => FactorClass::Authenticator,
        "passkey" | "webauthn" | "hwk" => FactorClass::Passkey,
        "uv" => FactorClass::UserVerification,
        _ => return None,
    })
}

/// How many distinct factor classes `amr` records. `mfa` and unknown values count for nothing,
/// and `uv` counts only beside a passkey value (user verification of nothing proves nothing).
pub fn factor_classes(amr: &[String]) -> usize {
    let mut seen: Vec<FactorClass> = Vec::new();
    for class in amr.iter().filter_map(|m| class_of(m)) {
        if !seen.contains(&class) {
            seen.push(class);
        }
    }
    if !seen.contains(&FactorClass::Passkey) {
        seen.retain(|c| *c != FactorClass::UserVerification);
    }
    seen.len()
}

/// Whether `amr` records two verified factors of different classes.
pub fn is_multi_factor(amr: &[String]) -> bool {
    factor_classes(amr) >= 2
}

/// The methods a passkey assertion proves: `passkey`, plus `uv` when the server checked the
/// assertion's UV flag (`AuthenticationResult::user_verified()`) and it was set. The only place
/// `uv` is made; nothing a client sends reaches it.
pub fn passkey_methods(user_verified: bool) -> Vec<String> {
    let mut methods = vec![method::PASSKEY.to_string()];
    if user_verified {
        methods.push(method::USER_VERIFIED.to_string());
    }
    methods
}

/// `methods` as a token records them: the verified methods, plus [`MFA_MARKER`] only when they
/// are multi-factor. A `mfa` that came in with them is dropped first.
pub fn with_mfa_marker(methods: &[String]) -> Vec<String> {
    let mut out: Vec<String> = methods
        .iter()
        .filter(|m| m.as_str() != MFA_MARKER)
        .cloned()
        .collect();
    if is_multi_factor(&out) {
        out.push(MFA_MARKER.to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amr(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn two_classes_are_multi_factor_and_one_is_not() {
        for multi in [
            &["password", "totp"][..],
            &["password", "backup"],
            &["password", "passkey"],
            &["passkey", "totp"],
            &["passkey", "uv"],
            &["webauthn", "uv"],
            &["hwk", "uv", "mfa"],
            &["password", "passkey", "uv"],
            &["email_otp", "totp"],
            &["sms", "totp"],
            &["fed", "totp"],
        ] {
            assert!(is_multi_factor(&amr(multi)), "{multi:?}");
        }
        for single in [
            &[][..],
            &["mfa"],
            &["passkey", "mfa"],
            &["passkey"],
            &["uv"],
            &["uv", "mfa"],
            &["uv", "email_otp"],
            &["uv", "password"],
            &["uv", "totp"],
            &["uv", "sms"],
            &["uv", "fed"],
            &["email_otp", "mfa"],
            &["magic_link"],
            &["sms"],
            &["totp", "backup"],
            &["password", "ldap"],
            &["fed", "mfa"],
            &["something", "else"],
        ] {
            assert!(!is_multi_factor(&amr(single)), "{single:?}");
        }
    }

    #[test]
    fn user_verification_counts_only_beside_a_passkey() {
        assert_eq!(factor_classes(&amr(&["passkey"])), 1);
        assert_eq!(factor_classes(&amr(&["passkey", "uv"])), 2);
        assert_eq!(factor_classes(&amr(&["uv"])), 0);
        assert_eq!(factor_classes(&amr(&["uv", "email_otp"])), 1);
        assert_eq!(factor_classes(&amr(&["uv", "password", "totp"])), 2);
        assert!(!is_multi_factor(&amr(&["uv", "email_otp"])));
        assert_eq!(factor_classes(&amr(&["password", "passkey", "uv"])), 3);
        assert_eq!(
            with_mfa_marker(&amr(&["passkey", "uv"])),
            amr(&["passkey", "uv", "mfa"])
        );
        assert_eq!(with_mfa_marker(&amr(&["uv"])), amr(&["uv"]));
        assert_eq!(method::USER_VERIFIED, "uv");
        assert_eq!(passkey_methods(false), amr(&["passkey"]));
        assert_eq!(passkey_methods(true), amr(&["passkey", "uv"]));
        assert!(is_multi_factor(&passkey_methods(true)));
        assert!(!is_multi_factor(&passkey_methods(false)));
    }

    #[test]
    fn sso_and_idp_mfa_are_no_factor_class() {
        // The IdP's word that the person used more than one factor is not a factor of ours
        // (design §A.6): a session signed in by SSO is never multi-factor on it.
        assert_eq!(factor_classes(&amr(&["sso", "idp_mfa"])), 0);
        assert!(!is_multi_factor(&amr(&["sso", "idp_mfa"])));
        assert_eq!(
            with_mfa_marker(&amr(&["sso", "idp_mfa"])),
            amr(&["sso", "idp_mfa"])
        );
    }

    #[test]
    fn the_marker_is_added_only_for_two_classes_and_never_kept_from_input() {
        assert_eq!(
            with_mfa_marker(&amr(&["password", "totp"])),
            amr(&["password", "totp", "mfa"])
        );
        assert_eq!(
            with_mfa_marker(&amr(&["passkey", "mfa"])),
            amr(&["passkey"])
        );
        assert_eq!(with_mfa_marker(&amr(&["email_otp"])), amr(&["email_otp"]));
    }
}
