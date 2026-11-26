use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Organization for SSO
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Organization {
    pub id: Uuid,
    pub name: String,
    pub slug: String,         // URL-safe identifier
    pub domains: Vec<String>, // Verified email domains
    pub sso_config: Option<SsoConfig>,
    pub settings: OrganizationSettings,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub owner_id: Uuid, // User who created the org
    /// Members of this organization must use a second factor (migration 025).
    #[serde(default)]
    pub is_mfa_required: bool,
    /// What kind of organization this is (migration 026).
    #[serde(default)]
    pub kind: OrganizationKind,
    /// Parent organization, `None` for a root.
    #[serde(default)]
    pub parent_id: Option<Uuid>,
    /// Ancestor ids, root first, each followed by `/` ("" for a root). Maintained by the store.
    #[serde(default)]
    pub path: String,
    #[serde(default = "empty_object")]
    pub custom_data: serde_json::Value,
    #[serde(default = "empty_object")]
    pub branding: serde_json::Value,
    #[serde(default)]
    pub status: OrganizationStatus,
}

fn empty_object() -> serde_json::Value {
    serde_json::json!({})
}

/// Kind of organization (`organizations.kind`, migration 118): a label for how an operator
/// structures its tenants. Every kind shares the one role template (`roles.org_type =
/// 'organization'`), so the kind never changes what a role grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrganizationKind {
    /// A tenant: a company, a customer, a workspace. The default for a root.
    #[default]
    Organization,
    /// A part of an organization. The default for a child.
    Department,
    /// A group of people inside an organization or a department.
    Team,
}

impl OrganizationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Organization => "organization",
            Self::Department => "department",
            Self::Team => "team",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "organization" => Some(Self::Organization),
            "department" => Some(Self::Department),
            "team" => Some(Self::Team),
            _ => None,
        }
    }
}

/// Lifecycle state of an organization (`organizations.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrganizationStatus {
    #[default]
    Active,
    Suspended,
    Archived,
}

impl OrganizationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Archived => "archived",
        }
    }

    /// Unknown values read as `Archived` so a value this build does not know never looks active.
    pub fn from_db(s: &str) -> Self {
        match s {
            "active" => Self::Active,
            "suspended" => Self::Suspended,
            _ => Self::Archived,
        }
    }
}

/// `#[serde(default)]`: rows written by an older build read with defaults for fields added later.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OrganizationSettings {
    pub enforce_sso: bool,          // Require SSO for all members
    pub allow_password_login: bool, // Allow password as fallback
    pub auto_provision_users: bool, // Create users on first SSO login
    pub default_role: MemberRole,
    /// The longest a session in this organization lasts from sign-in, in hours (enterprise SSO
    /// design, Phase B, B7, QB6): 1 to 720, 0 for none. It only shortens a session.
    pub session_cap_hours: u32,
    /// The longest a session in this organization may sit unused, in minutes (B7): 5 to 1440, 0
    /// for none. It only shortens a session.
    pub session_idle_minutes: u32,
}

impl OrganizationSettings {
    /// The session cap as a duration, `None` for none.
    pub fn session_cap(&self) -> Option<chrono::Duration> {
        (self.session_cap_hours > 0).then(|| chrono::Duration::hours(self.session_cap_hours.into()))
    }

    /// The idle limit in seconds, `None` for none.
    pub fn session_idle_secs(&self) -> Option<i32> {
        (self.session_idle_minutes > 0).then(|| {
            i32::try_from(self.session_idle_minutes.saturating_mul(60)).unwrap_or(i32::MAX)
        })
    }
}

impl Default for OrganizationSettings {
    fn default() -> Self {
        Self {
            enforce_sso: false,
            allow_password_login: true,
            auto_provision_users: true,
            default_role: MemberRole::Member,
            session_cap_hours: 0,
            session_idle_minutes: 0,
        }
    }
}

/// SSO Configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SsoConfig {
    Saml(SamlConfig),
    Oidc(OidcConfig),
}

/// SAML 2.0 Configuration
///
/// Rows written before the samael port lack the fields marked "additive"; `#[serde(default)]`
/// keeps them readable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlConfig {
    /// SP entity ID: `{issuer}/sso/saml/{slug}/metadata`, computed when SAML is configured.
    pub entity_id: String,
    pub idp_entity_id: String,       // IdP entity ID
    pub idp_sso_url: String,         // IdP SSO endpoint (HTTP-Redirect binding)
    pub idp_slo_url: Option<String>, // IdP logout endpoint
    /// First IdP signing certificate (PEM). Older rows hold only this one; see
    /// [`SamlConfig::signing_certificates`].
    pub idp_certificate: String,
    pub name_id_format: NameIdFormat,
    pub attribute_mapping: SamlAttributeMapping,
    /// Signed AuthnRequests are not supported yet; `true` is refused when the SP is built.
    pub sign_requests: bool,
    /// Kept for stored rows. A response or assertion without a valid signature is always
    /// refused, whatever this says.
    pub want_assertions_signed: bool,
    /// Every IdP signing certificate (PEM), for certificate rollover (additive).
    #[serde(default)]
    pub idp_certificates: Vec<String>,
    /// Where the IdP metadata was fetched from, when it was (additive).
    #[serde(default)]
    pub metadata_url: Option<String>,
    /// Accept an unsolicited (IdP-initiated) response (additive, off by default).
    #[serde(default)]
    pub allow_idp_initiated: bool,
    /// Client whose first registered redirect URI an IdP-initiated sign-in lands on (additive).
    #[serde(default)]
    pub idp_initiated_client_id: Option<String>,
    /// When the metadata was last fetched (additive).
    #[serde(default)]
    pub metadata_fetched_at: Option<DateTime<Utc>>,
    /// The owner attests that the IdP requires more than one factor for every sign-in through
    /// this connection (enterprise SSO design, Phase B, B6; approval-class). It satisfies the
    /// organization's MFA requirement for sessions bound to it; it is never written into a
    /// session's `amr`.
    #[serde(default)]
    pub idp_enforces_mfa: bool,
    /// `AuthnContextClassRef` values that mean the IdP used more than one factor (B6;
    /// approval-class). An assertion with any of them counts as `idp_mfa`.
    #[serde(default)]
    pub mfa_context_classes: Vec<String>,
}

impl SamlConfig {
    /// Every IdP signing certificate: `idp_certificate` first (older rows only have that one),
    /// then `idp_certificates`, without duplicates (compared ignoring surrounding whitespace).
    pub fn signing_certificates(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for pem in std::iter::once(self.idp_certificate.as_str())
            .chain(self.idp_certificates.iter().map(String::as_str))
        {
            let pem = pem.trim();
            if !pem.is_empty() && !out.contains(&pem) {
                out.push(pem);
            }
        }
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum NameIdFormat {
    #[default]
    EmailAddress,
    Persistent,
    Transient,
    Unspecified,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlAttributeMapping {
    pub email: String,        // Attribute name for email
    pub name: Option<String>, // Attribute name for display name
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub groups: Option<String>, // Attribute name for group membership
    /// Attribute holding the stable user id; the NameID is the id when absent (additive).
    #[serde(default)]
    pub id: Option<String>,
    /// Attribute holding an avatar URL (additive).
    #[serde(default)]
    pub avatar: Option<String>,
}

impl Default for SamlAttributeMapping {
    fn default() -> Self {
        Self {
            email: "email".to_string(),
            name: Some("displayName".to_string()),
            first_name: Some("firstName".to_string()),
            last_name: Some("lastName".to_string()),
            groups: Some("groups".to_string()),
            id: None,
            avatar: None,
        }
    }
}

/// OIDC Federation Configuration
#[derive(Clone, Serialize, Deserialize)]
pub struct OidcConfig {
    pub issuer: String,                         // IdP issuer URL
    pub client_id: String,                      // Client ID at IdP
    pub client_secret: String,                  // Client secret (encrypted)
    pub authorization_endpoint: Option<String>, // Override discovery
    pub token_endpoint: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub scopes: Vec<String>, // Scopes to request
    pub claim_mapping: OidcClaimMapping,
    /// The owner attests that the IdP requires more than one factor for every sign-in through
    /// this connection (B6; approval-class); see [`SamlConfig::idp_enforces_mfa`].
    #[serde(default)]
    pub idp_enforces_mfa: bool,
}

impl std::fmt::Debug for OidcConfig {
    /// Everything but the client secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("authorization_endpoint", &self.authorization_endpoint)
            .field("token_endpoint", &self.token_endpoint)
            .field("userinfo_endpoint", &self.userinfo_endpoint)
            .field("jwks_uri", &self.jwks_uri)
            .field("scopes", &self.scopes)
            .field("claim_mapping", &self.claim_mapping)
            .field("idp_enforces_mfa", &self.idp_enforces_mfa)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcClaimMapping {
    pub email: String,
    pub name: Option<String>,
    pub picture: Option<String>,
    pub groups: Option<String>,
}

impl Default for OidcClaimMapping {
    fn default() -> Self {
        Self {
            email: "email".to_string(),
            name: Some("name".to_string()),
            picture: Some("picture".to_string()),
            groups: Some("groups".to_string()),
        }
    }
}

/// Organization membership
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrganizationMember {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub user_id: Uuid,
    pub role: MemberRole,
    pub sso_identity: Option<SsoIdentity>, // External IdP identity
    pub joined_at: DateTime<Utc>,
    pub last_sso_login: Option<DateTime<Utc>>,
    /// `active`, `invited` or `suspended` (migration 026).
    #[serde(default)]
    pub status: MemberStatus,
    #[serde(default)]
    pub invited_by: Option<Uuid>,
    /// Names of the member's organization roles. Filled by the store when members are read;
    /// from `organization_member_roles`, falling back to the legacy `roles` array.
    #[serde(default)]
    pub roles: Vec<String>,
    /// The member's custom roles (migration 095), by slug. Never part of `roles`: a custom role
    /// is only scopes, so it is shown beside the role names and is not one.
    #[serde(default)]
    pub custom_roles: Vec<MemberCustomRole>,
}

/// A custom role as a member's role list shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberCustomRole {
    pub id: Uuid,
    pub slug: String,
    pub display_name: String,
}

/// Membership state (`organization_members.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberStatus {
    #[default]
    Active,
    Invited,
    Suspended,
}

impl MemberStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Invited => "invited",
            Self::Suspended => "suspended",
        }
    }

    /// Unknown values read as `Suspended`: a membership this build cannot classify gets no
    /// access.
    pub fn from_db(s: &str) -> Self {
        match s {
            "active" => Self::Active,
            "invited" => Self::Invited,
            _ => Self::Suspended,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemberRole {
    Owner,
    Admin,
    Member,
}

/// External identity from SSO
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoIdentity {
    pub provider_type: SsoProviderType,
    pub external_id: String, // Subject/NameID from IdP
    pub email: String,
    pub name: Option<String>,
    pub groups: Vec<String>,
    pub raw_attributes: serde_json::Value, // All attributes from IdP
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SsoProviderType {
    Saml,
    Oidc,
}

/// Domain verification
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainVerification {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub domain: String,
    pub verification_method: VerificationMethod,
    pub verification_token: String,
    pub verified: bool,
    pub verified_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMethod {
    DnsText,  // TXT record
    DnsCname, // CNAME record
    HttpFile, // .well-known file
}

/// SSO login state (for SAML/OIDC flows)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoLoginState {
    pub id: String, // State parameter
    pub organization_id: Uuid,
    pub redirect_uri: Option<String>, // Where to redirect after SSO
    pub client_id: Option<String>,    // OAuth client if part of OAuth flow
    pub pkce_verifier: Option<String>,
    pub nonce: Option<String>, // For OIDC
    /// ID of the SAML AuthnRequest sent for this state; the response must answer it.
    #[serde(default)]
    pub request_id: Option<String>,
    /// SHA-256 (hex) of the `lullaby_sso_bind` cookie set when the sign-in started; the callback
    /// requires the browser to present the cookie. `None` for rows older than migration 040.
    #[serde(default)]
    pub browser_token_hash: Option<String>,
    /// The hosted page's id of the sign-in it started (`POST /sso/:slug/start`, migration 066);
    /// the finished sign-in's handoff carries it back.
    #[serde(default)]
    pub flow_id: Option<String>,
    /// The bound session that asked to re-authenticate at the IdP for a step-up (migration 069):
    /// a state with this set signs nobody in.
    #[serde(default)]
    pub reauth_session_id: Option<Uuid>,
    /// The step-up purpose of that re-authentication.
    #[serde(default)]
    pub reauth_purpose: Option<String>,
    /// What a test sign-in tests (`draft` or `live`, migration 072): a state with this set signs
    /// nobody in. Whatever drops it must fail closed, so the callbacks read it first.
    #[serde(default)]
    pub test_target: Option<String>,
    /// The version under test: the draft's, or `organizations.sso_config_version`.
    #[serde(default)]
    pub test_version: Option<i64>,
    /// The administrator who started the test.
    #[serde(default)]
    pub test_actor_id: Option<Uuid>,
    /// The setup link that started the test (migration 086), with `test_actor_id` `None`.
    #[serde(default)]
    pub test_setup_link_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl Organization {
    pub fn new(name: String, slug: String, owner_id: Uuid) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            name,
            slug,
            domains: Vec::new(),
            sso_config: None,
            settings: OrganizationSettings::default(),
            created_at: now,
            updated_at: now,
            owner_id,
            is_mfa_required: false,
            kind: OrganizationKind::Organization,
            parent_id: None,
            path: String::new(),
            custom_data: empty_object(),
            branding: empty_object(),
            status: OrganizationStatus::Active,
        }
    }

    pub fn has_sso(&self) -> bool {
        self.sso_config.is_some()
    }

    pub fn is_domain_verified(&self, domain: &str) -> bool {
        self.domains.iter().any(|d| d == domain)
    }
}

impl OrganizationMember {
    pub fn new(organization_id: Uuid, user_id: Uuid, role: MemberRole) -> Self {
        Self {
            id: Uuid::new_v4(),
            organization_id,
            user_id,
            role,
            sso_identity: None,
            joined_at: Utc::now(),
            last_sso_login: None,
            status: MemberStatus::Active,
            invited_by: None,
            roles: Vec::new(),
            custom_roles: Vec::new(),
        }
    }
}

/// How an invitee is identified (`organization_invitations.invitee_kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteeKind {
    Email,
    Phone,
}

impl InviteeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Phone => "phone",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "phone" => Self::Phone,
            _ => Self::Email,
        }
    }
}

/// Invitation lifecycle (`organization_invitations.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationStatus {
    Pending,
    Accepted,
    Expired,
    Revoked,
}

impl InvitationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }

    /// Unknown values read as `Revoked`: never acceptable.
    pub fn from_db(s: &str) -> Self {
        match s {
            "pending" => Self::Pending,
            "accepted" => Self::Accepted,
            "expired" => Self::Expired,
            _ => Self::Revoked,
        }
    }
}

/// An invitation to join an organization. The token (and its hash) is never part of this
/// struct: the plaintext is returned once by `create_invitation`, only the hash is stored.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrganizationInvitation {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub inviter_id: Uuid,
    pub invitee_identifier: String,
    pub invitee_kind: InviteeKind,
    pub role_ids: Vec<Uuid>,
    /// Custom roles of the organization the invitee gets on accepting (migration 096), where
    /// they still exist and hold no administrative scope by then.
    #[serde(default)]
    pub custom_role_ids: Vec<Uuid>,
    /// `pending` rows past `expires_at` read as `expired`.
    pub status: InvitationStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub accepted_user_id: Option<Uuid>,
    /// Set when the inviter named an account (`user_id`) instead of an address: responses
    /// show this id, never `invitee_identifier` (migration 062).
    pub invitee_user_id: Option<Uuid>,
}

/// A permission in the organization vocabulary (`org:members:write`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrganizationScope {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub created_at: DateTime<Utc>,
}

/// An organization template role (a `roles` row with `org_type` set).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrganizationRole {
    pub id: Uuid,
    pub name: String,
    pub display_name: String,
    pub org_type: String,
}

/// A new random invitation token: 256 bits from the OS CSPRNG, hex encoded.
pub fn generate_invitation_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_tokens_are_long_hex_and_distinct() {
        let a = generate_invitation_token();
        let b = generate_invitation_token();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn enums_round_trip_and_unknown_values_fail_closed() {
        for k in ["organization", "department", "team"] {
            assert_eq!(OrganizationKind::parse(k).map(|k| k.as_str()), Some(k));
        }
        assert_eq!(OrganizationKind::parse("bank"), None);
        assert_eq!(OrganizationKind::parse("clinic"), None);
        assert_eq!(
            OrganizationStatus::from_db("mystery"),
            OrganizationStatus::Archived
        );
        assert_eq!(MemberStatus::from_db("mystery"), MemberStatus::Suspended);
        assert_eq!(
            InvitationStatus::from_db("mystery"),
            InvitationStatus::Revoked
        );
        assert_eq!(
            serde_json::to_string(&OrganizationKind::Department).unwrap_or_default(),
            "\"department\""
        );
    }
}

#[cfg(test)]
mod saml_config_tests {
    use super::*;

    /// A row written before the samael port: none of the additive fields.
    const OLD_ROW: &str = r#"{
        "type": "saml",
        "entity_id": "https://auth.example.test/saml/acme",
        "idp_entity_id": "https://idp.example.test/entity",
        "idp_sso_url": "https://idp.example.test/sso",
        "idp_slo_url": null,
        "idp_certificate": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        "name_id_format": "email_address",
        "attribute_mapping": {
            "email": "email", "name": "displayName", "first_name": "firstName",
            "last_name": "lastName", "groups": "groups"
        },
        "sign_requests": false,
        "want_assertions_signed": true
    }"#;

    #[test]
    fn a_stored_row_without_the_new_fields_still_deserializes() {
        let SsoConfig::Saml(cfg) = serde_json::from_str(OLD_ROW).unwrap() else {
            panic!("not a SAML config");
        };
        assert!(cfg.idp_certificates.is_empty());
        assert_eq!(cfg.metadata_url, None);
        assert!(!cfg.allow_idp_initiated);
        assert_eq!(cfg.idp_initiated_client_id, None);
        assert_eq!(cfg.metadata_fetched_at, None);
        assert_eq!(cfg.attribute_mapping.id, None);
        assert_eq!(cfg.attribute_mapping.avatar, None);
        assert_eq!(cfg.signing_certificates().len(), 1);
    }

    #[test]
    fn signing_certificates_merge_both_fields_without_duplicates() {
        let SsoConfig::Saml(mut cfg) = serde_json::from_str(OLD_ROW).unwrap() else {
            panic!("not a SAML config");
        };
        let first = cfg.idp_certificate.clone();
        cfg.idp_certificates = vec![
            format!("{first}\n"), // the same certificate, with trailing whitespace
            "second".to_string(),
            "second".to_string(),
            "  ".to_string(),
        ];
        assert_eq!(cfg.signing_certificates(), vec![first.trim(), "second"]);
        cfg.idp_certificate = String::new();
        assert_eq!(cfg.signing_certificates().len(), 2);
    }
}
