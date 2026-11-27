//! Identifier-first login flow (Google pattern)
//!
//! POST /identify — Takes a phone or email, returns available auth methods.
//! This is the foundation of the Universal Login flow.
//!
//! Security:
//! - Rate limited: 10 req/min per IP
//! - Does NOT reveal account existence for unknown identifiers
//!   (returns `new_user` with `["otp"]` methods)
//!
//! Home-realm discovery: a caller that sends `"supports": ["sso"]`
//! and an email on a verified domain of an organization with a live SSO connection gets
//! `status: "sso"`, and the same body whether or not the address has an account. Callers that
//! do not send it (the native apps) see nothing change.

use axum::{extract::State, http::HeaderMap, http::StatusCode, Json};
use lullaby_common::SignInExperience;
use serde::{Deserialize, Serialize};

use super::register::ErrorResponse;
use crate::protection::{self, Ctx};
use crate::AppState;

// ============================================================================
// Request / Response types
// ============================================================================

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct IdentifyRequest {
    /// Phone number (E.164) or email address
    pub identifier: String,
    /// What the caller can show. `"sso"`: it can start `POST /sso/:slug/start`, so an address on
    /// an SSO domain may answer `status: "sso"`. Callers that omit it see the answers they
    /// always had; unknown values are ignored.
    #[serde(default)]
    pub supports: Vec<String>,
    /// Turnstile token, asked for only when this client has asked about many identifiers
    /// (`protection` S6) and can show the widget: a `403 captcha_required` answers a request
    /// without one. Callers that omit it see no change below that level.
    #[serde(default)]
    pub captcha_token: Option<String>,
    /// OAuth `client_id`: a registered native first-party client is never asked for a token.
    #[serde(default)]
    pub client_id: Option<String>,
}

/// The organization an address on an SSO domain belongs to: what the hosted page needs to start
/// `POST /sso/:org_slug/start`. It depends on the address's domain alone, never on an account.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct IdentifySso {
    pub org_slug: String,
    pub org_name: String,
    /// The organization requires SSO (`enforce_sso`).
    pub required: bool,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct IdentifyResponse {
    /// "new_user" or "existing_user", or "sso" (only for a caller that sent `supports: ["sso"]`)
    pub status: String,
    /// Only with `status: "sso"`: the organization to sign in through.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sso: Option<IdentifySso>,
    /// Never set: identify is unauthenticated, so returning a name let anyone look one up by phone
    /// number or email. Kept (always omitted) so older clients that read it see "absent", not an error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    /// Available auth methods: "otp", "email_otp", "password", "passkey"
    pub methods: Vec<String>,
    /// Available OTP channels
    pub otp_channels: Vec<String>,
    /// Default OTP channel
    pub default_channel: String,
    /// Whether the identifier is an email (used by Universal Login to route OTP calls)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_email: Option<bool>,
    /// Whether user has a passkey registered
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passkey_available: Option<bool>,
    /// Whether user has a password set
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_set: Option<bool>,
    /// Never set, for the same reason as `first_name`: device names often carry the owner's name
    /// ("Rohan's iPhone"). Kept (always omitted) for older clients.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passkey_hint: Option<String>,
    /// With `new_user` for an email address: `true` when the request's `client_id` has
    /// `passwordless_sign_up`, so an email code (`/email/otp/send` and `/email/otp/verify` with
    /// that `client_id`) creates the account. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passwordless_sign_up: Option<bool>,
}

// ============================================================================
// Method selection
// ============================================================================

/// Methods the sign-in experience lets this identifier use, best first.
///
/// `otp_enabled` is false when verification codes are off for this kind of identifier (or the
/// kind is not a sign-in method at all); the caller then also drops the OTP channel.
/// Order is passkey, then the code and the password (password first when the method is
/// password-primary). A method that is off simply does not appear.
fn offered_methods(
    exp: &SignInExperience,
    is_email: bool,
    has_password: bool,
    has_passkey: bool,
) -> (Vec<String>, bool) {
    let method = exp.method_for(if is_email { "email" } else { "phone" });
    let otp_enabled = method.is_some_and(|m| m.verification_code);
    let password_enabled = has_password && method.is_some_and(|m| m.password);
    let password_primary = method.is_some_and(|m| m.is_password_primary);

    let mut methods = Vec::new();
    if otp_enabled {
        methods.push(if is_email { "email_otp" } else { "otp" }.to_string());
    }
    if password_enabled {
        if password_primary {
            methods.insert(0, "password".to_string());
        } else {
            methods.push("password".to_string());
        }
    }
    if has_passkey && exp.passkey_sign_in {
        // Passkey goes first — it's the fastest method
        methods.insert(0, "passkey".to_string());
    }
    (methods, otp_enabled)
}

/// The answer for an address on an SSO domain, to a caller that supports it. It is built from the
/// organization and the sign-in experience alone, so an address with an account and one without
/// get the same body.
///
/// - Not enforced: `sso` and every email method the sign-in experience enables.
/// - Enforced: `["sso"]`; with `allow_password_login` also the password and the passkey (those the
///   sign-in experience enables).
fn sso_answer(
    exp: &SignInExperience,
    governing: &super::org_sign_in::Governing,
) -> IdentifyResponse {
    let org = &governing.org;
    // `enforce_sso` applies to the domains marked enforced only.
    let enforced = org.settings.enforce_sso && governing.enforced;
    let mut methods = vec!["sso".to_string()];
    let (email_methods, _) = offered_methods(exp, true, true, true);
    if !enforced {
        methods.extend(email_methods);
    } else if org.settings.allow_password_login {
        for fallback in ["password", "passkey"] {
            if email_methods.iter().any(|m| m == fallback) {
                methods.push(fallback.to_string());
            }
        }
    }
    IdentifyResponse {
        status: "sso".to_string(),
        sso: Some(IdentifySso {
            org_slug: org.slug.clone(),
            org_name: org.name.clone(),
            required: enforced,
        }),
        first_name: None,
        methods,
        otp_channels: Vec::new(),
        default_channel: "email".to_string(),
        is_email: Some(true),
        passkey_available: None,
        password_set: None,
        passkey_hint: None,
        passwordless_sign_up: None,
    }
}

// ============================================================================
// Handler
// ============================================================================

/// Identify a user by phone or email and return available auth methods.
///
/// POST /identify
///
/// # Security
/// - For unknown identifiers, returns `new_user` with OTP methods only.
///   This prevents account enumeration attacks.
/// - Rate limited to 10 req/min per IP (applied at route level).
#[utoipa::path(
    post,
    path = "/identify",
    tag = "Sign in",
    operation_id = "identify",
    request_body = IdentifyRequest,
    responses(
        (status = 200, description = "Success", body = IdentifyResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn identify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<IdentifyRequest>,
) -> Result<Json<IdentifyResponse>, (StatusCode, Json<ErrorResponse>)> {
    let identifier = req.identifier.trim();

    if identifier.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Identifier is required".to_string(),
            }),
        ));
    }

    // S6: many distinct identifiers from one client make a widget-capable caller show a captcha
    // token and anyone else wait. This route never answers 429, and below the level it asks for
    // nothing. It is no less an oracle than before (see the design); it costs more to scan.
    let ctx = Ctx::new(&state, &headers, None);
    let capable = super::sign_in_experience::widget_capable(&state, req.client_id.as_deref()).await;
    let pre = protection::precheck_identify(&state, &ctx, identifier, capable).await;
    super::sign_in_experience::require_captcha_if_risky(
        &state,
        &headers,
        req.client_id.as_deref(),
        req.captcha_token.as_deref(),
        pre.decision(),
    )
    .await
    .map_err(super::sign_in_experience::plain_error)?;

    // Determine if identifier is phone or email
    let is_email = identifier.contains('@') && !identifier.starts_with('+');

    // Home-realm discovery, before any account lookup so both answers cost the same: only for a
    // caller that asked, only for an email, and phone numbers are never routed.
    if is_email && req.supports.iter().any(|s| s == "sso") {
        let governing = super::org_sign_in::sso_org_for_address(&state, identifier)
            .await
            .map_err(super::sign_in_experience::plain_error)?;
        if let Some(governing) = governing {
            let experience = state
                .storage
                .sign_in_experience()
                .get()
                .await
                .map_err(|e| {
                    tracing::error!("Sign-in experience unavailable during identify: {}", e);
                    super::sign_in_experience::plain_error(crate::error::ApiError::internal())
                })?;
            return Ok(Json(sso_answer(&experience, &governing)));
        }
    }

    let user = if identifier.starts_with('+') {
        // Phone lookup
        state
            .storage
            .users()
            .get_by_phone(identifier)
            .await
            .map_err(|e| {
                tracing::error!("Database error during identify: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Internal error".to_string(),
                    }),
                )
            })?
    } else if identifier.contains('@') {
        // Email lookup
        state
            .storage
            .users()
            .get_by_email(identifier)
            .await
            .map_err(|e| {
                tracing::error!("Database error during identify: {}", e);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "Internal error".to_string(),
                    }),
                )
            })?
    } else {
        // Invalid identifier format
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "Identifier must be a phone number (+...) or email address".to_string(),
            }),
        ));
    };

    let experience = state
        .storage
        .sign_in_experience()
        .get()
        .await
        .map_err(|e| {
            tracing::error!("Sign-in experience unavailable during identify: {}", e);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    error: "Internal error".to_string(),
                }),
            )
        })?;

    let channel = if is_email { "email" } else { "sms" };

    match user {
        Some(user) => {
            let has_password = user.has_password();
            let has_passkey = user.has_passkeys() && experience.passkey_sign_in;
            let (methods, otp_enabled) =
                offered_methods(&experience, is_email, has_password, has_passkey);

            // No name and no passkey device name here: both identify a person, and this call needs no
            // proof of who is asking. Clients greet by name only after sign-in.
            Ok(Json(IdentifyResponse {
                status: "existing_user".to_string(),
                sso: None,
                first_name: None,
                methods,
                otp_channels: if otp_enabled {
                    vec![channel.to_string()]
                } else {
                    Vec::new()
                },
                default_channel: channel.to_string(),
                is_email: Some(is_email),
                passkey_available: Some(has_passkey),
                password_set: Some(has_password),
                passkey_hint: None,
                passwordless_sign_up: None,
            }))
        }
        None => {
            // Unknown identifier — don't reveal non-existence
            // Return same shape as new user would get after OTP
            let (methods, otp_enabled) = offered_methods(&experience, is_email, false, false);
            let code_sign_up = is_email
                && methods.iter().any(|m| m == "email_otp")
                && super::email_otp::passwordless_sign_up(&state, req.client_id.as_deref()).await;
            Ok(Json(IdentifyResponse {
                status: "new_user".to_string(),
                sso: None,
                first_name: None,
                methods,
                otp_channels: if otp_enabled {
                    vec![channel.to_string()]
                } else {
                    Vec::new()
                },
                default_channel: channel.to_string(),
                is_email: Some(is_email),
                passkey_available: None,
                password_set: None,
                passkey_hint: None,
                passwordless_sign_up: code_sign_up.then_some(true),
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::http::{Method, StatusCode};
    use lullaby_common::{SignInExperience, User};
    use serde_json::json;
    use uuid::Uuid;

    use super::offered_methods;
    use crate::handlers::sign_in_experience::tests::ROW_LOCK;
    use crate::test_support::{app_for, request_json, test_database_url, test_state};

    fn names(v: Vec<String>) -> Vec<&'static str> {
        v.into_iter()
            .map(|s| match s.as_str() {
                "passkey" => "passkey",
                "otp" => "otp",
                "email_otp" => "email_otp",
                "password" => "password",
                _ => "other",
            })
            .collect()
    }

    #[test]
    fn defaults_keep_todays_methods() {
        let exp = SignInExperience::default();
        let (m, otp) = offered_methods(&exp, false, false, false);
        assert_eq!((names(m), otp), (vec!["otp"], true));
        let (m, _) = offered_methods(&exp, true, true, true);
        assert_eq!(names(m), vec!["passkey", "email_otp", "password"]);
        let (m, _) = offered_methods(&exp, false, true, false);
        assert_eq!(names(m), vec!["otp", "password"]);
    }

    #[test]
    fn disabled_methods_disappear() {
        let mut exp = SignInExperience::default();
        exp.sign_in[0].verification_code = false; // phone: password only
        let (m, otp) = offered_methods(&exp, false, true, true);
        assert_eq!((names(m), otp), (vec!["passkey", "password"], false));
        // Unknown phone: no password to offer, no code either.
        let (m, otp) = offered_methods(&exp, false, false, false);
        assert_eq!((names(m), otp), (vec![], false));

        exp.passkey_sign_in = false;
        let (m, _) = offered_methods(&exp, false, true, true);
        assert_eq!(names(m), vec!["password"]);

        // Email is not a sign-in method at all.
        exp.sign_in.retain(|m| m.identifier != "email");
        let (m, otp) = offered_methods(&exp, true, true, true);
        assert_eq!((names(m), otp), (vec![], false));
    }

    #[test]
    fn password_primary_goes_before_code() {
        let mut exp = SignInExperience::default();
        exp.sign_in[1].is_password_primary = true;
        let (m, _) = offered_methods(&exp, true, true, true);
        assert_eq!(names(m), vec!["passkey", "password", "email_otp"]);
    }

    /// DB-backed: `/identify` follows the stored row.
    #[tokio::test(flavor = "multi_thread")]
    async fn identify_hides_a_disabled_method() {
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();

        let suffix = Uuid::new_v4().as_u128() % 10_000_000_000;
        let phone = format!("+1555{suffix:010}");
        let mut user = User::new_with_phone(phone.clone());
        user.password_hash = "not-a-real-hash".to_string();
        state.storage.users().create(&user).await.unwrap();

        let body = json!({ "identifier": phone });
        let res = request_json(&app, Method::POST, "/identify", &body).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_eq!(res.json()["methods"], json!(["otp", "password"]));
        assert_eq!(res.json()["otp_channels"], json!(["sms"]));

        // Turn phone codes off: only the password is left, response shape unchanged.
        let mut changed = original.clone();
        changed.sign_in[0].verification_code = false;
        state
            .storage
            .sign_in_experience()
            .update(&changed, None)
            .await
            .unwrap();
        let res = request_json(&app, Method::POST, "/identify", &body).await;
        assert_eq!(res.status, StatusCode::OK);
        let json = res.json();
        assert_eq!(json["methods"], json!(["password"]));
        assert_eq!(json["otp_channels"], json!([]));
        assert_eq!(json["default_channel"], json!("sms"));
        assert_eq!(json["status"], json!("existing_user"));
        assert_eq!(json["password_set"], json!(true));

        // An unknown phone number gets no code method either (and still looks like a new user).
        let unknown = json!({ "identifier": "+15550000000" });
        let res = request_json(&app, Method::POST, "/identify", &unknown).await;
        assert_eq!(res.json()["methods"], json!([]));

        // Email codes are still on.
        let res = request_json(
            &app,
            Method::POST,
            "/identify",
            &json!({ "identifier": format!("nobody-{}@example.invalid", Uuid::new_v4()) }),
        )
        .await;
        assert_eq!(res.json()["methods"], json!(["email_otp"]));

        state
            .storage
            .sign_in_experience()
            .update(&original, None)
            .await
            .unwrap();
        state.storage.users().delete(user.id).await.unwrap();
    }

    // ── Home-realm discovery ──────────────────────────────────────
    //
    // DB-backed, like the test above: each returns at once without `LULLABY_TEST_DATABASE_URL`.

    use lullaby_common::{DomainVerification, Organization, VerificationMethod};

    /// An organization with an SSO connection on a fresh domain, verified or not.
    async fn sso_org(
        state: &crate::AppState,
        verified: bool,
        enforce: bool,
        fallback: bool,
    ) -> (Organization, String, Uuid) {
        let tag = Uuid::new_v4().simple().to_string();
        let owner = User::new(format!("own-{tag}@example.invalid"), String::new());
        state.storage.users().create(&owner).await.unwrap();
        let mut org = Organization::new(format!("HRD {tag}"), format!("hrd-{tag}"), owner.id);
        org.settings.enforce_sso = enforce;
        org.settings.allow_password_login = fallback;
        org.sso_config = Some(lullaby_common::SsoConfig::Oidc(
            lullaby_common::OidcConfig {
                issuer: "https://idp.example.invalid".to_string(),
                client_id: "x".to_string(),
                client_secret: "not-a-secret".to_string(),
                authorization_endpoint: None,
                token_endpoint: None,
                userinfo_endpoint: None,
                jwks_uri: None,
                scopes: vec!["openid".to_string()],
                claim_mapping: Default::default(),
                idp_enforces_mfa: false,
            },
        ));
        let store = state.storage.organizations();
        store.create_organization(&org).await.unwrap();
        let domain = format!("hrd-{tag}.example.invalid");
        let row = DomainVerification {
            id: Uuid::new_v4(),
            organization_id: org.id,
            domain: domain.clone(),
            verification_method: VerificationMethod::DnsText,
            verification_token: "t".to_string(),
            verified: false,
            verified_at: None,
            created_at: chrono::Utc::now(),
        };
        store.create_domain_verification(&row).await.unwrap();
        if verified {
            store.mark_domain_verified(row.id).await.unwrap();
            crate::test_support::govern_domain(state, org.id, row.id, org.owner_id).await;
        }
        (org, domain, owner.id)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_sso_domain_answers_the_same_for_an_account_and_for_nobody() {
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let (org, domain, owner_id) = sso_org(&state, true, false, true).await;

        let mut user = User::new(
            format!("dr-{}@{domain}", Uuid::new_v4().simple()),
            String::new(),
        );
        user.password_hash = "not-a-real-hash".to_string();
        state.storage.users().create(&user).await.unwrap();
        let unknown = format!("nobody-{}@{domain}", Uuid::new_v4().simple());

        let ask = |identifier: String, supports: Option<serde_json::Value>| {
            let app = app.clone();
            async move {
                let mut body = json!({ "identifier": identifier });
                if let Some(supports) = supports {
                    body["supports"] = supports;
                }
                let res = request_json(&app, Method::POST, "/identify", &body).await;
                assert_eq!(res.status, StatusCode::OK, "{}", res.text());
                res.json()
            }
        };
        let sso = Some(json!(["sso"]));

        // Not enforced: SSO first, then the email methods the sign-in experience has on.
        let existing = ask(user.email.clone(), sso.clone()).await;
        let nobody = ask(unknown.clone(), sso.clone()).await;
        assert_eq!(existing, nobody, "an account must not change the answer");
        assert_eq!(existing["status"], "sso");
        assert_eq!(
            existing["methods"],
            json!(["sso", "passkey", "email_otp", "password"])
        );
        // The organization to sign in through: its domain's, never the account's.
        assert_eq!(
            existing["sso"],
            json!({ "org_slug": org.slug, "org_name": org.name, "required": false })
        );
        assert_eq!(existing["otp_channels"], json!([]));
        assert_eq!(existing["default_channel"], "email");
        assert_eq!(existing["is_email"], true);
        assert!(
            existing.get("password_set").is_none() && existing.get("passkey_available").is_none()
        );
        assert!(existing.get("first_name").is_none() && existing.get("passkey_hint").is_none());

        // Other values in `supports` are ignored; an empty list is no support.
        let other = ask(unknown.clone(), Some(json!(["future", "sso"]))).await;
        assert_eq!(other, nobody);

        // Enforced: SSO alone, or with the password and passkey fallback.
        let store = state.storage.organizations();
        let mut stored = store.get_organization(org.id).await.unwrap().unwrap();
        stored.settings.enforce_sso = true;
        store.update_organization(&stored).await.unwrap();
        let existing = ask(user.email.clone(), sso.clone()).await;
        assert_eq!(existing, ask(unknown.clone(), sso.clone()).await);
        assert_eq!(existing["methods"], json!(["sso", "password", "passkey"]));
        assert_eq!(existing["sso"]["required"], true);
        stored.settings.allow_password_login = false;
        store.update_organization(&stored).await.unwrap();
        let existing = ask(user.email.clone(), sso.clone()).await;
        assert_eq!(existing, ask(unknown.clone(), sso.clone()).await);
        assert_eq!(existing["methods"], json!(["sso"]));

        // Without `supports` the answers are what they always were, enforced or not.
        let existing = ask(user.email.clone(), None).await;
        assert_eq!(existing["status"], "existing_user");
        assert_eq!(existing["password_set"], true);
        assert!(existing.get("sso").is_none());
        let nobody = ask(unknown.clone(), None).await;
        assert_eq!(nobody["status"], "new_user");
        assert!(nobody.get("sso").is_none());
        assert_eq!(nobody["methods"], json!(["email_otp"]));
        let none = ask(unknown.clone(), Some(json!([]))).await;
        assert_eq!(none, nobody);

        // A phone number is not routed, even for a caller that supports SSO.
        let phone = ask("+15550000001".to_string(), sso.clone()).await;
        assert_eq!(phone["status"], "new_user");

        let _ = store.delete_organization(org.id).await;
        for id in [user.id, owner_id] {
            let _ = state.storage.users().delete(id).await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_a_verified_domain_with_a_live_connection_is_routed() {
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let sso = json!(["sso"]);

        // An organization that has not proven it owns the domain routes nothing.
        let (org, domain, owner_id) = sso_org(&state, false, true, false).await;
        let res = request_json(
            &app,
            Method::POST,
            "/identify",
            &json!({ "identifier": format!("a@{domain}"), "supports": sso }),
        )
        .await;
        assert_eq!(res.json()["status"], "new_user", "{}", res.text());

        // Verified, but no connection (removed): nothing to send them to.
        let (org2, domain2, owner2) = sso_org(&state, true, true, false).await;
        let store = state.storage.organizations();
        let mut stored = store.get_organization(org2.id).await.unwrap().unwrap();
        stored.sso_config = None;
        store.update_organization(&stored).await.unwrap();
        let res = request_json(
            &app,
            Method::POST,
            "/identify",
            &json!({ "identifier": format!("a@{domain2}"), "supports": sso }),
        )
        .await;
        assert_eq!(res.json()["status"], "new_user", "{}", res.text());

        // An address on no organization's domain.
        let res = request_json(
            &app,
            Method::POST,
            "/identify",
            &json!({ "identifier": "someone@gmail.com", "supports": sso }),
        )
        .await;
        assert_eq!(res.json()["status"], "new_user", "{}", res.text());

        for o in [org.id, org2.id] {
            let _ = store.delete_organization(o).await;
        }
        for id in [owner_id, owner2] {
            let _ = state.storage.users().delete(id).await;
        }
    }
}
