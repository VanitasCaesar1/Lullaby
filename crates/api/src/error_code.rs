//! The error-code list: every `error` value the API sends in the one error shape
//! (`docs/designs/flows-and-contracts.md` §3.2).
//!
//! Each code has one HTTP status, a one-line meaning, whether it carries `retry_after`, and an
//! audience: `Hosted` (the sign-in pages), `Account` (the signed-in account pages), `Admin` (the
//! console and the management API) or `Reserved` (sent only by the bare-error layer, or only in
//! an OAuth redirect). A code's audience comes from the route that sends it.
//!
//! From 1.0 a code is never renamed and never changes meaning; a minor release adds a code only
//! for a new situation.

use axum::http::StatusCode;

/// Who reads a code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Audience {
    /// The hosted sign-in pages: every code has text in each web catalogue.
    Hosted,
    /// The signed-in account pages: every code has text in each web catalogue.
    Account,
    /// The console and the management API: English only.
    Admin,
    /// Sent only by `json_for_bare_errors`, or only in an OAuth redirect.
    Reserved,
}

macro_rules! error_codes {
    ($($variant:ident = $code:literal, $status:ident, $retry:literal, $audience:ident, $meaning:literal;)*) => {
        /// One `error` value of the one error shape.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum ErrorCode {
            $(
                #[doc = $meaning]
                $variant,
            )*
        }

        // Not every accessor is used by every build of the crate.
        #[allow(dead_code)]
        impl ErrorCode {
            /// Every code, in alphabetical order.
            pub const ALL: &'static [ErrorCode] = &[$(ErrorCode::$variant),*];

            /// The code as it appears in `{"error": "<code>"}`.
            pub const fn as_str(self) -> &'static str {
                match self { $(ErrorCode::$variant => $code,)* }
            }

            /// The one status this code is sent with. Redirect-only codes answer `302 Found`,
            /// the status of the redirect that carries them.
            pub const fn status(self) -> StatusCode {
                match self { $(ErrorCode::$variant => StatusCode::$status,)* }
            }

            /// What the code means, in one line (for the generated reference).
            pub const fn meaning(self) -> &'static str {
                match self { $(ErrorCode::$variant => $meaning,)* }
            }

            /// Whether the body carries `retry_after` (and the response `Retry-After`).
            pub const fn carries_retry_after(self) -> bool {
                match self { $(ErrorCode::$variant => $retry,)* }
            }

            /// Who reads this code.
            pub const fn audience(self) -> Audience {
                match self { $(ErrorCode::$variant => Audience::$audience,)* }
            }
        }
    };
}

error_codes! {
    AccountInactive = "account_inactive", UNAUTHORIZED, false, Hosted, "The account was deleted or merged and can no longer sign in.";
    AccountLocked = "account_locked", FORBIDDEN, true, Hosted, "The account is temporarily locked after too many failed password sign-ins.";
    AccountNotActive = "account_not_active", FORBIDDEN, false, Hosted, "The account is not active (suspended, merged or deleted).";
    AccountNotLinked = "account_not_linked", FORBIDDEN, false, Hosted, "No account is linked to this upstream identity.";
    AccountSelectionRequired = "account_selection_required", FOUND, false, Reserved, "OAuth redirect error: the user must pick an account; never a JSON body.";
    AccountSuspended = "account_suspended", FORBIDDEN, false, Hosted, "The account is suspended.";
    AccountUnavailable = "account_unavailable", UNAUTHORIZED, false, Hosted, "The account behind the token is not available (suspended, merged or deleted).";
    AdminCustomRolesHeld = "admin_custom_roles_held", CONFLICT, false, Admin, "The admin still holds custom roles that must be moved first.";
    AdministrativeRoleNotAllowed = "administrative_role_not_allowed", BAD_REQUEST, false, Admin, "Auto-join cannot grant administrative roles.";
    AdministrativeRoleNotInvitable = "administrative_role_not_invitable", BAD_REQUEST, false, Admin, "Administrative roles cannot be given by invitation.";
    AlreadyLinked = "already_linked", CONFLICT, false, Hosted, "The upstream identity is already linked to another account.";
    BearerTokenRequiredForMode = "bearer_token_required_for_mode", UNAUTHORIZED, false, Hosted, "mode=link needs a bearer token.";
    CannotGrantUnheldScope = "cannot_grant_unheld_scope", FORBIDDEN, false, Admin, "A role with permissions the caller does not hold cannot be assigned.";
    CannotRemoveTheOrganizationOwner = "cannot_remove_the_organization_owner", FORBIDDEN, false, Admin, "The organization owner cannot be removed.";
    CaptchaFailed = "captcha_failed", FORBIDDEN, false, Hosted, "The captcha token was rejected or could not be verified.";
    CaptchaNotConfigured = "captcha_not_configured", BAD_REQUEST, false, Admin, "Captcha cannot be enabled without a configured provider.";
    CaptchaRequired = "captcha_required", FORBIDDEN, false, Hosted, "A captcha token is required for this request and none was sent.";
    CnameVerificationUnavailable = "cname_verification_unavailable", BAD_REQUEST, false, Admin, "CNAME domain verification is not available on this server.";
    CodeAttemptsExceeded = "code_attempts_exceeded", BAD_REQUEST, false, Hosted, "Too many wrong guesses burned the code; request a new one.";
    CodeExpired = "code_expired", BAD_REQUEST, false, Hosted, "A one-time code has expired, was never requested, or cannot be found; ask for a new one.";
    CodeSendFailed = "code_send_failed", SERVICE_UNAVAILABLE, false, Hosted, "The one-time code could not be sent right now; try again shortly.";
    ConsentNotFound = "consent_not_found", NOT_FOUND, false, Account, "There is no active consent for this purpose.";
    ConsentNoticeChanged = "consent_notice_changed", CONFLICT, false, Account, "The notice was replaced; read the current one.";
    ConsentNoticeNotFound = "consent_notice_not_found", NOT_FOUND, false, Account, "There is no notice for this purpose.";
    ConsentRequired = "consent_required", FORBIDDEN, false, Hosted, "The user must grant consent to this client before a code is issued.";
    ConsoleRoleRequired = "console_role_required", FORBIDDEN, false, Admin, "The console role is not enough.";
    ConsoleSessionRequired = "console_session_required", UNAUTHORIZED, false, Admin, "A console session is required.";
    CsrfMismatch = "csrf_mismatch", BAD_REQUEST, false, Hosted, "The sign-in was not started in this browser.";
    CustomRoleNotAllowed = "custom_role_not_allowed", BAD_REQUEST, false, Admin, "Auto-join grants template roles only.";
    DeveloperApiUnavailable = "developer_api_unavailable", SERVICE_UNAVAILABLE, false, Admin, "The developer API is temporarily unavailable.";
    DiscoveryFailed = "discovery_failed", BAD_REQUEST, false, Admin, "The provider's OpenID configuration could not be read.";
    DomainAlreadyAdded = "domain_already_added", CONFLICT, false, Admin, "The domain is already on the organization.";
    DomainAlreadyClaimed = "domain_already_claimed", CONFLICT, false, Admin, "The domain is already claimed.";
    DomainClaimedElsewhere = "domain_claimed_elsewhere", CONFLICT, false, Admin, "Another organization has already verified this domain.";
    DomainIsMailboxProvider = "domain_is_mailbox_provider", BAD_REQUEST, false, Admin, "The domain is a shared mailbox provider.";
    DomainNotAllowed = "domain_not_allowed", FORBIDDEN, false, Hosted, "The email domain is not allowed for this upstream provider.";
    DomainNotRegistrable = "domain_not_registrable", BAD_REQUEST, false, Admin, "The domain is a public suffix or a single label.";
    DomainVerificationNotFound = "domain_verification_not_found", NOT_FOUND, false, Admin, "No such domain verification.";
    EmailAlreadyRegistered = "email_already_registered", CONFLICT, false, Hosted, "An account with this email address already exists; sign in instead.";
    EmailNotConfigured = "email_not_configured", SERVICE_UNAVAILABLE, false, Hosted, "Email sending is not configured on this server.";
    EmailNotVerified = "email_not_verified", FORBIDDEN, false, Hosted, "The email address has not been verified.";
    EmailRequired = "email_required", BAD_REQUEST, false, Hosted, "The upstream provider returned no email.";
    EmailVerificationRequired = "email_verification_required", BAD_REQUEST, false, Hosted, "Verify the email address before the next signup step.";
    ExistingFactorSignInRequired = "existing_factor_sign_in_required", FORBIDDEN, false, Account, "The account already has a passkey or authenticator; sign in with it to add another.";
    Forbidden = "forbidden", FORBIDDEN, false, Reserved, "Bodiless 403 from middleware (reserved).";
    GuardianRequired = "guardian_required", UNPROCESSABLE_ENTITY, false, Account, "A parent or guardian must be linked before the account can consent.";
    HandoffOtherTab = "handoff_other_tab", CONFLICT, false, Hosted, "The sign-in handoff belongs to another browser tab.";
    IdTokenMissing = "id_token_missing", BAD_GATEWAY, false, Hosted, "The provider returned no ID token.";
    IdTokenValidationFailed = "id_token_validation_failed", BAD_REQUEST, false, Hosted, "The provider ID token failed validation.";
    IdentifierRequired = "identifier_required", BAD_REQUEST, false, Hosted, "An identifier (phone number or email address) is required.";
    IdpMfaUnproven = "idp_mfa_unproven", CONFLICT, false, Admin, "Nothing shows the organization's identity provider asks for a second factor.";
    InsufficientOrganizationScope = "insufficient_organization_scope", FORBIDDEN, false, Admin, "The caller lacks the organization permission this action needs.";
    InsufficientScope = "insufficient_scope", FORBIDDEN, false, Admin, "The developer credential lacks the scope this route needs.";
    IntentNotAllowed = "intent_not_allowed", FORBIDDEN, false, Admin, "The setup link does not allow this step.";
    InteractionRequired = "interaction_required", FOUND, false, Reserved, "OAuth redirect error: the user must interact (for example a second factor); never a JSON body.";
    InternalError = "internal_error", INTERNAL_SERVER_ERROR, false, Hosted, "An unexpected server error; the cause is only in the logs.";
    InvalidAccessToken = "invalid_access_token", UNAUTHORIZED, false, Hosted, "The bearer access token is invalid or expired.";
    InvalidApiCredential = "invalid_api_credential", UNAUTHORIZED, false, Admin, "The developer API credential is missing, invalid, expired or revoked.";
    InvalidBodyHash = "invalid_body_hash", BAD_REQUEST, false, Admin, "body_sha256 must be a 64-character hex digest.";
    InvalidBodyUrl = "invalid_body_url", BAD_REQUEST, false, Admin, "body_url must be a path starting with / or an https URL.";
    InvalidChannel = "invalid_channel", BAD_REQUEST, false, Account, "The consent channel is not web or mobile.";
    InvalidClient = "invalid_client", BAD_REQUEST, false, Hosted, "The client is unknown.";
    InvalidClientId = "invalid_client_id", BAD_REQUEST, false, Hosted, "The client_id is not a registered client.";
    InvalidCode = "invalid_code", BAD_REQUEST, false, Hosted, "A one-time code (SMS, email, authenticator app or backup code) is wrong.";
    InvalidCredential = "invalid_credential", BAD_REQUEST, false, Hosted, "The passkey (WebAuthn) credential could not be parsed or is invalid.";
    InvalidCredentials = "invalid_credentials", UNAUTHORIZED, false, Hosted, "The identifier and password do not match (or the account has no usable password).";
    InvalidCurrentCode = "invalid_current_code", UNAUTHORIZED, false, Account, "The current authenticator or backup code supplied to authorise an MFA change is wrong.";
    InvalidDomain = "invalid_domain", BAD_REQUEST, false, Admin, "The value is not a usable domain name.";
    InvalidEmail = "invalid_email", BAD_REQUEST, false, Hosted, "The value is not a valid email address.";
    InvalidExpiry = "invalid_expiry", BAD_REQUEST, false, Admin, "The invitation expiry is out of range.";
    InvalidGrant = "invalid_grant", BAD_REQUEST, false, Hosted, "An OAuth grant (code, refresh token or verifier) is invalid or expired.";
    InvalidHandoff = "invalid_handoff", BAD_REQUEST, false, Hosted, "The sign-in handoff is no longer valid.";
    InvalidIdentifier = "invalid_identifier", BAD_REQUEST, false, Hosted, "The value is not a usable phone number or email address.";
    InvalidIdentifiers = "invalid_identifiers", BAD_REQUEST, false, Admin, "The invitation list must hold 1 to 20 identifiers.";
    InvalidJson = "invalid_json", BAD_REQUEST, false, Admin, "custom_data and branding must be small JSON objects.";
    InvalidLanguage = "invalid_language", BAD_REQUEST, false, Account, "The language tag is malformed.";
    InvalidMode = "invalid_mode", BAD_REQUEST, false, Hosted, "The upstream mode is not login or link.";
    InvalidName = "invalid_name", BAD_REQUEST, false, Hosted, "The name is empty, too long or not plain text.";
    InvalidOrExpiredLink = "invalid_or_expired_link", UNAUTHORIZED, false, Hosted, "A magic link or its token is invalid, already used or expired.";
    InvalidOrExpiredRequestUri = "invalid_or_expired_request_uri", BAD_REQUEST, false, Admin, "The authorize request_uri is invalid or expired.";
    InvalidOrExpiredSession = "invalid_or_expired_session", BAD_REQUEST, false, Account, "The passkey registration session is invalid or expired.";
    InvalidOrExpiredState = "invalid_or_expired_state", BAD_REQUEST, false, Hosted, "The sign-in state is invalid or expired.";
    InvalidPasskeySession = "invalid_passkey_session", UNAUTHORIZED, false, Hosted, "The passkey ceremony state is missing, invalid or expired.";
    InvalidPhoneNumber = "invalid_phone_number", BAD_REQUEST, false, Hosted, "The value is not a valid phone number in E.164 format.";
    InvalidProof = "invalid_proof", BAD_REQUEST, false, Hosted, "The proof did not confirm the account.";
    InvalidProvider = "invalid_provider", BAD_REQUEST, false, Admin, "The upstream provider definition is invalid.";
    InvalidPurpose = "invalid_purpose", BAD_REQUEST, false, Account, "The consent purpose is malformed.";
    InvalidRedirectUri = "invalid_redirect_uri", BAD_REQUEST, false, Hosted, "The redirect_uri is not registered for this client.";
    InvalidRefreshToken = "invalid_refresh_token", UNAUTHORIZED, false, Hosted, "The refresh token is unknown or already rotated.";
    InvalidRegistration = "invalid_registration", BAD_REQUEST, false, Hosted, "The registration request failed field validation (email, password length or name length).";
    InvalidRequest = "invalid_request", BAD_REQUEST, false, Hosted, "A request parameter is malformed (too long, bad id_token, missing nonce).";
    InvalidResetToken = "invalid_reset_token", NOT_FOUND, false, Hosted, "A password-reset link token is unknown or already used.";
    InvalidScope = "invalid_scope", BAD_REQUEST, false, Hosted, "The requested scope is not allowed for this client.";
    InvalidSession = "invalid_session", UNAUTHORIZED, false, Account, "The browser session cookie is missing or no longer valid.";
    InvalidSignInExperience = "invalid_sign_in_experience", BAD_REQUEST, false, Admin, "The body is not a valid sign-in experience.";
    InvalidSlug = "invalid_slug", BAD_REQUEST, false, Admin, "The slug is not 3 to 63 lowercase letters, digits or dashes.";
    InvalidTitle = "invalid_title", BAD_REQUEST, false, Admin, "The notice title is too long.";
    InvalidToken = "invalid_token", BAD_REQUEST, false, Hosted, "A recovery link token is unknown, spent or expired.";
    InvitationAlreadyPending = "invitation_already_pending", CONFLICT, false, Admin, "The person already has a pending invitation.";
    InvitationForAnotherAccount = "invitation_for_another_account", FORBIDDEN, false, Account, "The invitation was sent to a different account.";
    InvitationNotFound = "invitation_not_found", NOT_FOUND, false, Account, "No such invitation (or it is no longer pending).";
    LastSignInMethod = "last_sign_in_method", BAD_REQUEST, false, Account, "The last remaining sign-in method cannot be removed.";
    LdapNotConfigured = "ldap_not_configured", BAD_REQUEST, false, Hosted, "LDAP sign-in is not configured or is turned off.";
    LinkStateMissingUser = "link_state_missing_user", BAD_REQUEST, false, Hosted, "The link state names no user.";
    MemberNotFound = "member_not_found", NOT_FOUND, false, Admin, "No such organization member.";
    MemberTargetRequired = "member_target_required", BAD_REQUEST, false, Admin, "Send exactly one of user_id, email or phone.";
    MembershipSuspended = "membership_suspended", FORBIDDEN, false, Account, "The membership of the organization is suspended.";
    MethodDisabled = "method_disabled", FORBIDDEN, false, Hosted, "This sign-in or sign-up method is turned off in the sign-in experience.";
    MethodNotAllowed = "method_not_allowed", METHOD_NOT_ALLOWED, false, Reserved, "Bodiless 405 (reserved).";
    MfaAttemptsExceeded = "mfa_attempts_exceeded", TOO_MANY_REQUESTS, false, Hosted, "The second-factor challenge took too many wrong answers; sign in again.";
    MfaExpired = "mfa_expired", UNAUTHORIZED, false, Hosted, "The second-factor challenge token is invalid or has expired; start the sign-in again.";
    MfaRequiredForOrganization = "mfa_required_for_organization", FORBIDDEN, false, Hosted, "The organization requires a second factor and this session has none.";
    MissingAuthorizationCode = "missing_authorization_code", BAD_REQUEST, false, Hosted, "The callback has no authorization code.";
    MissingState = "missing_state", BAD_REQUEST, false, Hosted, "The callback has no state.";
    NoAccount = "no_account", NOT_FOUND, false, Hosted, "No account matches the email address, phone number or identifier.";
    NoBackupCodes = "no_backup_codes", BAD_REQUEST, false, Account, "The account has no unused backup codes.";
    NoPasskeys = "no_passkeys", BAD_REQUEST, false, Hosted, "The account has no registered passkeys.";
    NoPassword = "no_password", BAD_REQUEST, false, Hosted, "The account has no password set; sign in another way.";
    NoVerifiedEmail = "no_verified_email", CONFLICT, false, Hosted, "The account has no verified email address that can receive a link.";
    NotAnOrganizationMember = "not_an_organization_member", FORBIDDEN, false, Admin, "The caller is not a member of this organization.";
    NotFound = "not_found", NOT_FOUND, false, Reserved, "Bodiless 404 (reserved).";
    NoticeConflict = "notice_conflict", CONFLICT, false, Admin, "A notice with these details already exists.";
    OrgPolicyUnavailable = "org_policy_unavailable", SERVICE_UNAVAILABLE, false, Hosted, "The organization's sign-in policy could not be read, so the sign-in is refused.";
    OrganizationArchived = "organization_archived", CONFLICT, false, Admin, "The organization is archived.";
    OrganizationHasChildren = "organization_has_children", CONFLICT, false, Admin, "The organization still has child organizations.";
    OrganizationNotActive = "organization_not_active", CONFLICT, false, Admin, "The organization is not active.";
    OrganizationNotFound = "organization_not_found", NOT_FOUND, false, Hosted, "No such organization.";
    OriginRefused = "origin_refused", FORBIDDEN, false, Account, "A cookie-authenticated request came from an origin that is not allowed.";
    OtpUnavailable = "otp_unavailable", SERVICE_UNAVAILABLE, false, Hosted, "The pending-code store is unavailable, so a code cannot be sent or checked right now.";
    OwnerMustKeepOwnerRole = "owner_must_keep_owner_role", CONFLICT, false, Admin, "The organization owner must keep the owner role.";
    OwnerOrAdminRequired = "owner_or_admin_required", FORBIDDEN, false, Admin, "Only an owner or admin of the organization may do this.";
    OwnerRequired = "owner_required", FORBIDDEN, false, Admin, "Only an owner of the organization may do this.";
    PasskeyAlreadyRegistered = "passkey_already_registered", CONFLICT, false, Account, "This passkey is already registered.";
    PasskeyNotFound = "passkey_not_found", NOT_FOUND, false, Account, "No such passkey on this account.";
    PasskeyVerificationFailed = "passkey_verification_failed", UNAUTHORIZED, false, Hosted, "The passkey assertion could not be verified.";
    PasswordAlreadySet = "password_already_set", CONFLICT, false, Account, "The account already has a password; use change password.";
    PasswordChangeExpired = "password_change_expired", BAD_REQUEST, false, Hosted, "The forced password-change token is unknown, spent or expired; sign in again.";
    PasswordChangeUnavailable = "password_change_unavailable", SERVICE_UNAVAILABLE, false, Hosted, "The password-change token could not be stored; try again shortly.";
    PasswordExpired = "password_expired", FORBIDDEN, false, Hosted, "The password has expired and must be reset.";
    PasswordLoginDisabled = "password_login_disabled", FORBIDDEN, false, Hosted, "The organization has turned password sign-in off.";
    PasswordPolicy = "password_policy", BAD_REQUEST, false, Hosted, "The new password breaks the password policy or is a known-breached password; the message lists the rules joined with \";\".";
    PasswordRequired = "password_required", BAD_REQUEST, false, Hosted, "A password must be set before the signup can finish.";
    PasswordReused = "password_reused", BAD_REQUEST, false, Hosted, "The new password is the same as the current one.";
    PhoneMismatch = "phone_mismatch", BAD_REQUEST, false, Hosted, "The code was requested for a different phone number.";
    PhoneNotConfigured = "phone_not_configured", SERVICE_UNAVAILABLE, false, Hosted, "Phone (SMS) sign-in is not configured on this server.";
    PhoneNumberRejected = "phone_number_rejected", BAD_REQUEST, false, Hosted, "The SMS provider rejected the phone number; check it and try again.";
    PolicyChanged = "policy_changed", CONFLICT, false, Admin, "The policy changed under this request; reload and retry.";
    ProofPendingExpired = "proof_pending_expired", GONE, false, Hosted, "The SSO link proof took too long.";
    ProtectionUnavailable = "protection_unavailable", SERVICE_UNAVAILABLE, false, Hosted, "A security check (lockout book or attempt counter) could not be read, so the request is refused.";
    ProviderAlreadyLinked = "provider_already_linked", CONFLICT, false, Hosted, "The account already has an identity for this provider.";
    ProviderError = "provider_error", BAD_REQUEST, false, Hosted, "The identity provider returned an error or the user cancelled.";
    ProviderNotConfigured = "provider_not_configured", SERVICE_UNAVAILABLE, false, Hosted, "The upstream provider is not configured.";
    ProviderUnavailable = "provider_unavailable", BAD_GATEWAY, false, Hosted, "The identity provider could not be reached.";
    PublicMailDomain = "public_mail_domain", BAD_REQUEST, false, Admin, "Public mail providers cannot be used for auto-join.";
    RateLimited = "rate_limited", TOO_MANY_REQUESTS, true, Hosted, "Too many requests; wait retry_after seconds before trying again.";
    RefreshSessionExpired = "refresh_session_expired", UNAUTHORIZED, false, Hosted, "The session behind a refresh token has expired.";
    RefreshUnavailable = "refresh_unavailable", SERVICE_UNAVAILABLE, false, Admin, "Fetching or refreshing is temporarily unavailable.";
    RegistrationDisabled = "registration_disabled", NOT_FOUND, false, Hosted, "Direct password registration is switched off; sign up with an emailed code.";
    RegistrationFailed = "registration_failed", BAD_REQUEST, false, Account, "Passkey registration could not be completed.";
    RequestNotSupported = "request_not_supported", FOUND, false, Reserved, "OAuth redirect error: the request object is not supported; never a JSON body.";
    ResetLinkExpired = "reset_link_expired", GONE, false, Hosted, "A password-reset link has expired.";
    RolesRequired = "roles_required", BAD_REQUEST, false, Admin, "At least one role is required.";
    SendFailed = "send_failed", BAD_GATEWAY, false, Hosted, "The sign-in link email could not be sent.";
    ServiceUnavailable = "service_unavailable", SERVICE_UNAVAILABLE, false, Reserved, "Bodiless 503 (reserved).";
    SessionExpired = "session_expired", BAD_REQUEST, false, Hosted, "The passkey ceremony session expired.";
    SessionRequired = "session_required", UNAUTHORIZED, false, Account, "A fresh sign-in is needed to continue.";
    SessionRevoked = "session_revoked", UNAUTHORIZED, false, Hosted, "The session behind a refresh token has been revoked.";
    SessionUserNotFound = "session_user_not_found", UNAUTHORIZED, false, Hosted, "The signed-in or in-progress session belongs to an account that no longer exists.";
    SetupDomainLimit = "setup_domain_limit", CONFLICT, false, Admin, "A setup link can add up to 10 domains.";
    SetupLinkUnavailable = "setup_link_unavailable", UNAUTHORIZED, false, Admin, "The setup link is no longer available.";
    SetupSessionRequired = "setup_session_required", UNAUTHORIZED, false, Admin, "The setup link must be opened again.";
    SignInExperienceUnavailable = "sign_in_experience_unavailable", SERVICE_UNAVAILABLE, false, Hosted, "The sign-in experience row could not be read, so the gate fails closed.";
    SignInLinkAccountInactive = "sign_in_link_account_inactive", CONFLICT, false, Hosted, "A sign-in link was requested for an account that is not active.";
    SignupSessionExpired = "signup_session_expired", BAD_REQUEST, false, Hosted, "The signup session expired; start again.";
    SlugAlreadyTaken = "slug_already_taken", CONFLICT, false, Admin, "The slug is already taken.";
    SlugLockedBySso = "slug_locked_by_sso", CONFLICT, false, Admin, "Remove single sign-on before changing the slug.";
    SocialAccountInUse = "social_account_in_use", CONFLICT, false, Hosted, "This social account is already linked to another user.";
    SocialAccountNotLinked = "social_account_not_linked", NOT_FOUND, false, Account, "The social provider is not linked to this account.";
    SocialEmailInUse = "social_email_in_use", CONFLICT, false, Account, "The provider email already belongs to another account.";
    SocialEmailMissing = "social_email_missing", BAD_REQUEST, false, Hosted, "The social provider did not return an email address.";
    SocialProviderNotConfigured = "social_provider_not_configured", BAD_REQUEST, false, Hosted, "This social sign-in provider is not configured on this server.";
    SocialTokenInvalid = "social_token_invalid", UNAUTHORIZED, false, Hosted, "The Google or Apple identity token was rejected.";
    SsoConfigNotFound = "sso_config_not_found", NOT_FOUND, false, Admin, "The organization has no SSO configuration to read.";
    SsoEnforced = "sso_enforced", CONFLICT, false, Admin, "SSO is enforced, so it cannot be removed.";
    SsoLinkNotFound = "sso_link_not_found", NOT_FOUND, false, Account, "The account is not linked to that organization's sign-in.";
    SsoNotConfigured = "sso_not_configured", BAD_REQUEST, false, Hosted, "The organization has no SSO connection configured.";
    SsoRequired = "sso_required", FORBIDDEN, false, Hosted, "The organization requires single sign-on; use the organization's SSO.";
    SsoUnavailable = "sso_unavailable", SERVICE_UNAVAILABLE, false, Hosted, "Single sign-on is not available on this server.";
    StateMissingRedirectUri = "state_missing_redirect_uri", BAD_REQUEST, false, Hosted, "The state carries no redirect_uri.";
    StateProviderMismatch = "state_provider_mismatch", BAD_REQUEST, false, Hosted, "The state belongs to a different provider.";
    TermsRequired = "terms_required", FORBIDDEN, false, Hosted, "The current terms must be accepted before this action.";
    TestAddressRequired = "test_address_required", BAD_REQUEST, false, Hosted, "This route only creates test accounts on a .invalid address.";
    TokenExchangeFailed = "token_exchange_failed", BAD_GATEWAY, false, Hosted, "The provider's token endpoint refused the code exchange.";
    TooManyDomains = "too_many_domains", BAD_REQUEST, false, Admin, "Too many auto-join domains.";
    TooManyRoles = "too_many_roles", BAD_REQUEST, false, Admin, "Too many roles.";
    TotpCodeRequired = "totp_code_required", CONFLICT, false, Account, "Authenticator setup again needs a current code.";
    TotpNotEnabled = "totp_not_enabled", BAD_REQUEST, false, Hosted, "The authenticator app (TOTP) is not enabled on this account.";
    TotpNotSetUp = "totp_not_set_up", BAD_REQUEST, false, Account, "TOTP setup was not started.";
    TotpSetupChanged = "totp_setup_changed", CONFLICT, false, Account, "The authenticator setup changed under this request; start again.";
    TotpSetupExpired = "totp_setup_expired", BAD_REQUEST, false, Account, "The authenticator setup expired; start again.";
    TwoFactorNotEnabled = "two_factor_not_enabled", BAD_REQUEST, false, Account, "No second factor is enabled on this account.";
    Unauthorized = "unauthorized", UNAUTHORIZED, false, Reserved, "Bodiless 401 from middleware (reserved: never sent by a handler).";
    UnknownProvider = "unknown_provider", NOT_FOUND, false, Hosted, "No such upstream provider.";
    UnknownRole = "unknown_role", BAD_REQUEST, false, Admin, "No such role.";
    UnsupportedMfaMethod = "unsupported_mfa_method", BAD_REQUEST, false, Hosted, "The second-factor method is not one the server supports.";
    UnsupportedProvider = "unsupported_provider", BAD_REQUEST, false, Hosted, "The social provider is not google or apple.";
    UnsupportedResponseType = "unsupported_response_type", BAD_REQUEST, false, Admin, "The response_type is not supported.";
    UseCustomRoleIds = "use_custom_role_ids", BAD_REQUEST, false, Admin, "Custom roles are given by custom_role_ids, not by name.";
    UseTransferOwnership = "use_transfer_ownership", BAD_REQUEST, false, Admin, "Ownership moves with transfer-ownership.";
    UserIsAlreadyAMember = "user_is_already_a_member", CONFLICT, false, Admin, "The user is already a member of the organization.";
    UserMismatch = "user_mismatch", FORBIDDEN, false, Hosted, "The passkey ceremony belongs to a different user.";
    UserNotFound = "user_not_found", NOT_FOUND, false, Hosted, "No user matches the id or token holder (account routes).";
    VerificationUnavailable = "verification_unavailable", SERVICE_UNAVAILABLE, false, Admin, "Domain verification is temporarily unavailable.";
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn all_has_no_duplicates_and_codes_are_snake_case() {
        let mut seen = HashSet::new();
        for code in ErrorCode::ALL {
            assert!(
                seen.insert(code.as_str()),
                "{} is listed twice",
                code.as_str()
            );
            assert!(
                code.as_str()
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_'),
                "{} is not snake case",
                code.as_str()
            );
        }
    }

    #[test]
    fn retry_after_codes_and_reserved_codes_are_the_ones_the_contract_names() {
        assert!(ErrorCode::RateLimited.carries_retry_after());
        assert!(ErrorCode::AccountLocked.carries_retry_after());
        assert_eq!(
            ErrorCode::RateLimited.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(ErrorCode::AccountLocked.status(), StatusCode::FORBIDDEN);
        assert_eq!(ErrorCode::Unauthorized.audience(), Audience::Reserved);
        assert_eq!(ErrorCode::Unauthorized.status(), StatusCode::UNAUTHORIZED);
    }

    /// `unauthorized` is the code of bodiless refusals only (`json_for_bare_errors`). A handler
    /// that sends a 401 with its own reason uses that reason's code.
    #[test]
    fn handlers_and_middleware_never_send_unauthorized() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = vec![root.join("middleware.rs")];
        for entry in std::fs::read_dir(root.join("handlers")).expect("handlers dir") {
            let path = entry.expect("entry").path();
            if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
        let needle = ["ErrorCode", "::Unauthorized"].concat();
        let offenders: Vec<_> = files
            .iter()
            .filter(|p| std::fs::read_to_string(p).expect("read").contains(&needle))
            .collect();
        assert!(offenders.is_empty(), "{needle} used in {offenders:?}");
    }
}
