use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{Html, Redirect},
    Extension,
};
use chrono::{Duration, Utc};
use lullaby_common::{AuthorizationCode, OAuthClient, SessionAssurance, UserConsent};
use serde::Deserialize;
use uuid::Uuid;

use crate::error::ApiError;
use crate::AppState;

/// Shared light-theme CSS for server-rendered OAuth pages (login, consent).
/// Matches the Lullaby web app's aurora-bg + glass-card design.
const LIGHT_THEME_CSS: &str = r#"
        :root { --surface: #f8f9fb; --surface-raised: #ffffff; --border: #e8ecf1; --text-primary: #1a1d26; --text-secondary: #5a6170; --text-muted: #8b93a1; }
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: var(--surface); color: var(--text-primary); display: flex; justify-content: center; align-items: center; min-height: 100vh; padding: 20px; -webkit-font-smoothing: antialiased; }
        .aurora-bg { position: fixed; inset: 0; background: linear-gradient(135deg, #e8f5e9 0%, #f1f8e9 25%, #e0f2f1 50%, #e8eaf6 75%, #f3e5f5 100%); z-index: 0; }
        .aurora-bg::before { content: ''; position: absolute; inset: 0; background: radial-gradient(ellipse at 30% 20%, rgba(74, 222, 128, 0.12) 0%, transparent 50%), radial-gradient(ellipse at 70% 80%, rgba(59, 130, 246, 0.08) 0%, transparent 50%); }
        .container { position: relative; z-index: 1; background: #ffffff; padding: 40px; border-radius: 20px; width: 100%; max-width: 440px; box-shadow: 0 1px 3px rgba(0,0,0,0.04), 0 1px 2px rgba(0,0,0,0.02); border: 1px solid var(--border); }
        .header { text-align: center; margin-bottom: 28px; }
        h1 { font-size: 21px; font-weight: 600; color: var(--text-primary); margin-bottom: 4px; }
        .lullaby-logo { display: flex; align-items: center; justify-content: center; gap: 8px; margin-bottom: 20px; }
        .lullaby-logo svg { width: 28px; height: 28px; }
        .lullaby-logo span { font-size: 18px; font-weight: 600; color: var(--text-primary); }
"#;

#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuthorizeRequest {
    pub response_type: String,
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub scope: String,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    pub prompt: Option<String>,
    /// PAR request_uri (RFC 9126)
    pub request_uri: Option<String>,
    /// An organization (id or slug) the sign-in is for: the hosted pages wear its branding.
    #[serde(default)]
    pub organization: Option<String>,
    /// OpenID Connect `ui_locales`: the languages the hosted pages should use, best first.
    #[serde(default)]
    pub ui_locales: Option<String>,
}

/// OIDC `prompt` is a space-separated list. `login` means the person must sign in again, even
/// when the browser already has a session (a shared desk computer, a desktop app).
fn must_show_login(prompt: Option<&str>) -> bool {
    prompt.is_some_and(|p| p.split_whitespace().any(|v| v == "login"))
}

/// GET /authorize — Authorization endpoint
#[utoipa::path(
    get,
    path = "/authorize",
    tag = "OAuth",
    operation_id = "authorize",
    params(AuthorizeRequest),
    responses(
        (status = 200, description = "The consent screen (HTML)", content_type = "text/html", body = String),
        (status = 303, description = "Redirect to the client with a code, to the hosted sign-in page, or back to the client with an error"),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 500, description = "Server error", body = crate::openapi::ApiErrorPlain),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn authorize(
    State(state): State<AppState>,
    Query(mut params): Query<AuthorizeRequest>,
    user_id: Option<Extension<Uuid>>,
    claims: Option<Extension<lullaby_core::Claims>>,
) -> Result<AuthorizeResponse, ApiError> {
    let claims = claims.map(|Extension(c)| c);
    // RFC 9126: If request_uri is present, resolve PAR data
    if let Some(ref request_uri) = params.request_uri {
        if let Some(par_data) = super::par::resolve_par(&state.storage, request_uri).await {
            // Override params with PAR data
            if let Some(v) = par_data["client_id"].as_str() {
                params.client_id = v.to_string();
            }
            if let Some(v) = par_data["response_type"].as_str() {
                params.response_type = v.to_string();
            }
            if let Some(v) = par_data["redirect_uri"].as_str() {
                params.redirect_uri = v.to_string();
            }
            if let Some(v) = par_data["scope"].as_str() {
                params.scope = v.to_string();
            }
            if let Some(v) = par_data["state"].as_str() {
                params.state = Some(v.to_string());
            }
            if let Some(v) = par_data["nonce"].as_str() {
                params.nonce = Some(v.to_string());
            }
            if let Some(v) = par_data["code_challenge"].as_str() {
                params.code_challenge = Some(v.to_string());
            }
            if let Some(v) = par_data["code_challenge_method"].as_str() {
                params.code_challenge_method = Some(v.to_string());
            }
        } else {
            return Err(ApiError::bad_request(
                "invalid_or_expired_request_uri",
                "Invalid or expired request_uri",
            ));
        }
    }

    if params.response_type != "code" {
        return Err(ApiError::bad_request(
            "unsupported_response_type",
            format!("Unsupported response_type: {}", params.response_type),
        ));
    }

    let client = state
        .storage
        .clients()
        .get(&params.client_id)
        .await?
        .ok_or_else(|| ApiError::bad_request("invalid_client_id", "Invalid client_id"))?;

    if !client.is_redirect_uri_valid(&params.redirect_uri) {
        return Err(ApiError::bad_request(
            "invalid_redirect_uri",
            "Invalid redirect_uri",
        ));
    }

    let scopes: Vec<String> = params.scope.split_whitespace().map(String::from).collect();

    if !client.are_scopes_valid(&scopes) {
        return redirect_error(
            &params.redirect_uri,
            "invalid_scope",
            "Requested scope is not allowed",
            params.state.as_deref(),
        );
    }

    // PKCE enforcement (RFC 7636): public clients MUST use PKCE
    if client.client_type == lullaby_common::ClientType::Public && params.code_challenge.is_none() {
        return redirect_error(
            &params.redirect_uri,
            "invalid_request",
            "Public clients must use PKCE (code_challenge required)",
            params.state.as_deref(),
        );
    }

    if let Some(ref method) = params.code_challenge_method {
        // NM2 FIX: Only accept S256. The 'plain' method provides no security benefit
        // and is rejected at the token endpoint anyway (pkce.rs). Reject early to avoid
        // a confusing round-trip where the client gets a code but can't exchange it.
        if method != "S256" {
            return redirect_error(
                &params.redirect_uri,
                "invalid_request",
                "Only S256 code_challenge_method is supported",
                params.state.as_deref(),
            );
        }
        if params.code_challenge.is_none() {
            return redirect_error(
                &params.redirect_uri,
                "invalid_request",
                "code_challenge required when code_challenge_method is provided",
                params.state.as_deref(),
            );
        }
    }

    // If prompt=consent, force consent screen even if already granted
    let force_consent = params.prompt.as_deref() == Some("consent");

    // prompt=login: ignore the browser's existing session and show the sign-in page.
    let force_login = must_show_login(params.prompt.as_deref());

    match user_id.filter(|_| !force_login) {
        Some(Extension(uid)) => {
            // User is logged in — check consent
            if client.first_party && !force_consent {
                // First-party apps skip consent
                return generate_auth_code(&state, uid, claims.as_ref(), &params).await;
            }

            // Check existing consent
            if !force_consent {
                if let Ok(Some(existing)) = state.storage.consent().get(uid, &client.id).await {
                    // Check if all requested scopes are already consented
                    let all_covered = scopes.iter().all(|s| existing.scopes.contains(s));
                    if all_covered {
                        return generate_auth_code(&state, uid, claims.as_ref(), &params).await;
                    }
                }
            }

            // Show consent screen
            let user = state.storage.users().get(uid).await?.ok_or_else(|| {
                tracing::error!(user_id = %uid, "Authenticated user has no row");
                ApiError::internal()
            })?;

            // The consent page carries the app's branding over the deployment's.
            let brand = crate::branding_runtime::resolve(&state, Some(&client.id), &[])
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(error = %e, "Branding: the app's brand could not be read; the deployment's is used");
                    crate::branding_runtime::resolve_with(&state, &state.brand.deployment(), None, &[])
                });
            let Html(html) = render_consent_screen(
                &client,
                &scopes,
                &params,
                &user.email,
                user.name.as_deref().unwrap_or(""),
                &brand,
                &state.config.email.base_url,
            );
            let csp =
                crate::brand_page::page_csp(&html, crate::brand_page::PageKind::Hosted, &brand);
            Ok(AuthorizeResponse::Page(Html(html), csp))
        }
        None => {
            // Redirect to SolidJS Universal Login page — it handles all login methods
            // (phone OTP, password, passkey, SSO) via the identifier-first flow.
            let mut login_url = String::from("/universal-login?");
            login_url.push_str(&format!(
                "client_id={}",
                urlencoding::encode(&params.client_id)
            ));
            login_url.push_str(&format!(
                "&redirect_uri={}",
                urlencoding::encode(&params.redirect_uri)
            ));
            login_url.push_str(&format!("&scope={}", urlencoding::encode(&params.scope)));
            login_url.push_str(&format!(
                "&response_type={}",
                urlencoding::encode(&params.response_type)
            ));
            if let Some(ref state) = params.state {
                login_url.push_str(&format!("&state={}", urlencoding::encode(state)));
            }
            if let Some(ref cc) = params.code_challenge {
                login_url.push_str(&format!("&code_challenge={}", urlencoding::encode(cc)));
            }
            if let Some(ref ccm) = params.code_challenge_method {
                login_url.push_str(&format!(
                    "&code_challenge_method={}",
                    urlencoding::encode(ccm)
                ));
            }
            if let Some(ref nonce) = params.nonce {
                login_url.push_str(&format!("&nonce={}", urlencoding::encode(nonce)));
            }
            if force_login {
                login_url.push_str("&prompt=login");
            }
            if let Some(org) = params
                .organization
                .as_deref()
                .map(str::trim)
                .filter(|o| !o.is_empty() && o.len() <= 64)
            {
                login_url.push_str(&format!("&organization={}", urlencoding::encode(org)));
            }
            if let Some(ui) = params
                .ui_locales
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty() && v.len() <= 128)
            {
                login_url.push_str(&format!("&ui_locales={}", urlencoding::encode(ui)));
            }
            Ok(AuthorizeResponse::Redirect(Redirect::to(&login_url)))
        }
    }
}

/// POST /authorize — Complete OAuth flow after Universal Login authentication
///
/// The Universal Login page (SolidJS) authenticates the user via OTP/password/passkey,
/// receives an access_token, then POSTs here with:
///   - Authorization: Bearer <access_token>
///   - Body: OAuth params (client_id, redirect_uri, scope, state, code_challenge, etc.)
///
/// This handler validates the token, extracts the user, generates an auth code,
/// and returns a JSON response with the redirect_uri (since the SPA uses fetch with
/// redirect: 'manual', it cannot follow HTTP redirects).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AuthorizeLoginRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    /// Deserialized for forward-compatibility but not validated here —
    /// the GET /authorize handler already validates response_type before
    /// redirecting to Universal Login.
    #[allow(dead_code)]
    pub response_type: Option<String>,
}

#[utoipa::path(
    post,
    path = "/authorize",
    tag = "OAuth",
    operation_id = "authorize_login",
    request_body(content = AuthorizeLoginRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "The code is issued: where to send the browser", body = crate::openapi::RedirectUriResponse),
        (status = 400, description = "Bad request", body = crate::openapi::ApiErrorPlain),
        (status = 401, description = "Invalid or expired token", body = crate::openapi::ApiErrorPlain),
        (status = 403, description = "Consent is required (`consent_required`)", body = crate::openapi::ApiErrorCoded),
        (status = 503, description = "Unavailable", body = crate::openapi::ApiErrorPlain),
        (status = 429, response = crate::openapi::EmptyRefusal)
    )
)]
pub async fn authorize_login(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    axum::Form(form): axum::Form<AuthorizeLoginRequest>,
) -> Result<axum::response::Response, (StatusCode, axum::response::Response)> {
    // Check for Bearer token (Universal Login flow)
    let bearer_token = headers
        .get("Authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "));

    if let Some(token) = bearer_token {
        return authorize_with_token(&state, token, &form).await;
    }

    // The old server-rendered email-and-password form posted here without a token. It checked
    // the password only (no MFA, lockout, captcha, suspension or organization policy), and no
    // client uses it: the hosted sign-in always sends the bearer, and the apps reach the hosted
    // sign-in through `GET /authorize`. A request without a bearer is refused.
    use axum::response::IntoResponse;
    let body = serde_json::json!({ "error": "Invalid or expired token" });
    Err((StatusCode::UNAUTHORIZED, axum::Json(body).into_response()))
}

/// New flow: validate Bearer token from Universal Login and issue auth code
async fn authorize_with_token(
    state: &AppState,
    token: &str,
    form: &AuthorizeLoginRequest,
) -> Result<axum::response::Response, (StatusCode, axum::response::Response)> {
    use axum::response::IntoResponse;

    // Validate the access token
    let claims = state.verify_bearer(token).await.map_err(|_| {
        let body = serde_json::json!({ "error": "Invalid or expired token" });
        (StatusCode::UNAUTHORIZED, axum::Json(body).into_response())
    })?;

    // The signature only proves we minted the token. A machine token (nil `sub`), a token with no
    // live session or a token of a suspended or deleted account must not get an authorization
    // code. The code carries the binding of the session (below), so a bound session's code is
    // bound.
    let (user, _binding) = super::require_user_subject(state, &claims)
        .await
        .map_err(|e| (e.status(), e.into_response()))?;
    let user_id = user.id;
    // The code carries how the caller's session was signed in, and its binding.
    let (assurance, sso_org_id) = minting_assurance(state, Some(&claims), user_id)
        .await
        .map_err(login_server_error)?;

    // Validate client
    let client = state
        .storage
        .clients()
        .get(&form.client_id)
        .await
        .map_err(login_server_error)?
        .ok_or_else(|| {
            let body = serde_json::json!({ "error": "Invalid client_id" });
            (StatusCode::BAD_REQUEST, axum::Json(body).into_response())
        })?;

    if !client.is_redirect_uri_valid(&form.redirect_uri) {
        let body = serde_json::json!({ "error": "Invalid redirect_uri" });
        return Err((StatusCode::BAD_REQUEST, axum::Json(body).into_response()));
    }

    let scopes: Vec<String> = form.scope.split_whitespace().map(String::from).collect();
    if !client.are_scopes_valid(&scopes) {
        let body = serde_json::json!({ "error": "invalid_scope" });
        return Err((StatusCode::BAD_REQUEST, axum::Json(body).into_response()));
    }

    // First-party apps skip consent
    if client.first_party {
        let code = generate_code();
        let now = Utc::now();
        let auth_code = AuthorizationCode {
            code: code.clone(),
            client_id: form.client_id.clone(),
            user_id,
            redirect_uri: form.redirect_uri.clone(),
            scopes,
            code_challenge: form.code_challenge.clone(),
            code_challenge_method: form.code_challenge_method.clone(),
            nonce: form.nonce.clone(),
            created_at: now,
            expires_at: now + Duration::minutes(5),
            used: false,
            amr: Vec::new(),
            acr: None,
            auth_time: None,
            sso_org_id: None,
        }
        .with_session_assurance(&assurance, sso_org_id);
        state
            .storage
            .codes()
            .create(&auth_code)
            .await
            .map_err(login_server_error)?;
        tracing::info!(user_id = %user_id, client_id = %form.client_id, "Authorization code issued via Universal Login");

        // Return redirect URL as JSON (SPA uses fetch with redirect: 'manual')
        let mut redirect_url = form.redirect_uri.clone();
        redirect_url.push(if redirect_url.contains('?') { '&' } else { '?' });
        redirect_url.push_str(&format!("code={}", code));
        if let Some(ref s) = form.state {
            redirect_url.push_str(&format!("&state={}", s));
        }

        let body = serde_json::json!({ "redirect_uri": redirect_url });
        return Ok(axum::Json(body).into_response());
    }

    // Third-party apps: check existing consent
    if let Ok(Some(existing)) = state.storage.consent().get(user_id, &client.id).await {
        let all_covered = scopes.iter().all(|s| existing.scopes.contains(s));
        if all_covered {
            let code = generate_code();
            let now = Utc::now();
            let auth_code = AuthorizationCode {
                code: code.clone(),
                client_id: form.client_id.clone(),
                user_id,
                redirect_uri: form.redirect_uri.clone(),
                scopes,
                code_challenge: form.code_challenge.clone(),
                code_challenge_method: form.code_challenge_method.clone(),
                nonce: form.nonce.clone(),
                created_at: now,
                expires_at: now + Duration::minutes(5),
                used: false,
                amr: Vec::new(),
                acr: None,
                auth_time: None,
                sso_org_id: None,
            }
            .with_session_assurance(&assurance, sso_org_id);
            state
                .storage
                .codes()
                .create(&auth_code)
                .await
                .map_err(login_server_error)?;

            tracing::info!(user_id = %user_id, client_id = %form.client_id, "Authorization code issued (existing consent)");

            let mut redirect_url = form.redirect_uri.clone();
            redirect_url.push(if redirect_url.contains('?') { '&' } else { '?' });
            redirect_url.push_str(&format!("code={}", code));
            if let Some(ref s) = form.state {
                redirect_url.push_str(&format!("&state={}", s));
            }

            let body = serde_json::json!({ "redirect_uri": redirect_url });
            return Ok(axum::Json(body).into_response());
        }
    }

    // Consent needed — return error so SPA can handle
    let body =
        serde_json::json!({ "error": "consent_required", "message": "User consent is required" });
    Err((StatusCode::FORBIDDEN, axum::Json(body).into_response()))
}

/// POST /authorize/consent request body (the SPA sends JSON; a form-encoded
/// body is accepted too). The user is never read from the body: the route sits
/// behind `auth_middleware`, which injects the authenticated user id.
#[derive(Debug, Deserialize)]
pub struct ConsentRequest {
    /// "allow" or "deny" (`action` is accepted as an alias).
    #[serde(alias = "action")]
    pub consent: String,
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub scope: Option<String>,
    pub state: Option<String>,
    pub response_type: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
}

type ConsentError = (StatusCode, axum::Json<serde_json::Value>);

/// The assurance and SSO binding a code minted for this caller carries: those of the session
/// its token or cookie names (`sid`, the same live session of the same user). A session that
/// recorded no methods (created before session assurance) falls back to the token's own
/// claims; no claims or no session gives none.
pub(super) async fn minting_assurance(
    state: &AppState,
    claims: Option<&lullaby_core::Claims>,
    user_id: Uuid,
) -> lullaby_common::Result<(SessionAssurance, Option<Uuid>)> {
    let Some(claims) = claims else {
        return Ok((SessionAssurance::default(), None));
    };
    let from_claims = SessionAssurance {
        amr: claims.amr.clone(),
        acr: claims.acr.clone(),
        auth_time: claims
            .auth_time
            .and_then(|t| chrono::DateTime::<Utc>::from_timestamp(t, 0)),
    };
    let session_id = claims.sid.as_deref().and_then(|s| Uuid::parse_str(s).ok());
    let session = match session_id {
        Some(id) => state.storage.sessions().get(id).await?,
        None => None,
    };
    Ok(match session {
        Some(session) if session.user_id == user_id && !session.is_revoked => {
            let assurance = if session.assurance.amr.is_empty() {
                from_claims
            } else {
                session.assurance
            };
            (assurance, session.sso_org_id)
        }
        _ => (from_claims, None),
    })
}

/// Log the real error and answer with the shared `{"error": "Internal error"}`.
fn login_server_error<E: std::fmt::Display>(err: E) -> (StatusCode, axum::response::Response) {
    use axum::response::IntoResponse;
    let err = ApiError::internal_from(err);
    (err.status(), err.into_response())
}

fn consent_error(status: StatusCode, error: &str, description: Option<&str>) -> ConsentError {
    let body = match description {
        Some(d) => serde_json::json!({ "error": error, "error_description": d }),
        None => serde_json::json!({ "error": error }),
    };
    (status, axum::Json(body))
}

fn consent_server_error() -> ConsentError {
    consent_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", None)
}

/// Treat empty strings (HTML forms submit empty hidden inputs) as absent.
fn non_empty(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.is_empty())
}

/// Parse the consent body as JSON or form-encoded, by content type.
async fn parse_consent_request(
    req: axum::extract::Request,
) -> Result<ConsentRequest, ConsentError> {
    use axum::extract::FromRequest;

    let is_form = req
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.trim()
                .to_ascii_lowercase()
                .starts_with("application/x-www-form-urlencoded")
        });

    let parsed = if is_form {
        axum::Form::<ConsentRequest>::from_request(req, &())
            .await
            .map(|axum::Form(v)| v)
            .map_err(|_| ())
    } else {
        axum::Json::<ConsentRequest>::from_request(req, &())
            .await
            .map(|axum::Json(v)| v)
            .map_err(|_| ())
    };

    let mut parsed = parsed.map_err(|_| {
        consent_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("Malformed consent request"),
        )
    })?;
    parsed.scope = non_empty(parsed.scope);
    parsed.state = non_empty(parsed.state);
    parsed.response_type = non_empty(parsed.response_type);
    parsed.code_challenge = non_empty(parsed.code_challenge);
    parsed.code_challenge_method = non_empty(parsed.code_challenge_method);
    parsed.nonce = non_empty(parsed.nonce);
    Ok(parsed)
}

/// Append query parameters to a (registered) redirect URI.
fn append_query(redirect_uri: &str, params: &[(&str, &str)]) -> String {
    let mut url = redirect_uri.to_string();
    url.push(if url.contains('?') { '&' } else { '?' });
    let pairs: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{}={}", k, urlencoding::encode(v)))
        .collect();
    url.push_str(&pairs.join("&"));
    url
}

/// POST /authorize/consent — record the signed-in user's allow/deny decision.
///
/// Authenticated by `auth_middleware` (bearer access token); the user id comes
/// only from the `Extension<Uuid>` it injects. Responds with JSON
/// `{"redirect_uri": "..."}` (the SPA follows it), never an HTTP redirect, and
/// never to a redirect URI that is not registered for the client.
#[utoipa::path(
    post,
    path = "/authorize/consent",
    tag = "OAuth",
    operation_id = "authorize_consent",
    responses(
        (status = 200, description = "The code is issued: where to send the browser", body = crate::openapi::RedirectUriResponse),
        (status = 400, description = "Bad request", body = crate::openapi::OAuthError),
        (status = 403, description = "Forbidden", body = crate::openapi::OAuthError),
        (status = 500, description = "Server error", body = crate::openapi::OAuthError),
        (status = 401, response = crate::openapi::EmptyRefusal),
        (status = 429, response = crate::openapi::EmptyRefusal)
    ),
    security(("bearer" = []))
)]
pub async fn authorize_consent(
    State(state): State<AppState>,
    Extension(user_id): Extension<Uuid>,
    claims: Option<Extension<lullaby_core::Claims>>,
    req: axum::extract::Request,
) -> Result<axum::Json<serde_json::Value>, ConsentError> {
    let claims = claims.map(|Extension(c)| c);
    let form = parse_consent_request(req).await?;

    // Client and redirect_uri are validated before anything else (including
    // deny) so this endpoint can never be used as an open redirect.
    let client = state
        .storage
        .clients()
        .get(&form.client_id)
        .await
        .map_err(|_| consent_server_error())?
        .ok_or_else(|| consent_error(StatusCode::BAD_REQUEST, "invalid_client", None))?;

    if !client.is_redirect_uri_valid(&form.redirect_uri) {
        return Err(consent_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("redirect_uri is not registered for this client"),
        ));
    }

    if form.response_type.as_deref().is_some_and(|rt| rt != "code") {
        return Err(consent_error(
            StatusCode::BAD_REQUEST,
            "unsupported_response_type",
            Some("Only response_type=code is supported"),
        ));
    }

    let allow = match form.consent.as_str() {
        "allow" => true,
        "deny" => false,
        _ => {
            return Err(consent_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("consent must be \"allow\" or \"deny\""),
            ))
        }
    };

    // First-party clients skip consent entirely (the authorize flow issues their
    // codes); never mint one from here.
    if client.first_party {
        return Err(consent_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("Consent is not applicable to this client"),
        ));
    }

    let scopes: Vec<String> = form
        .scope
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .map(String::from)
        .collect();
    if !client.are_scopes_valid(&scopes) {
        return Err(consent_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            Some("Requested scope is not allowed for this client"),
        ));
    }

    // PKCE (mirrors GET /authorize): public clients must use S256, and S256 is
    // the only method accepted at all.
    let is_public = client.secret_hash.is_none();
    if (is_public || client.require_pkce) && form.code_challenge.is_none() {
        return Err(consent_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("code_challenge is required for this client"),
        ));
    }
    if form.code_challenge.is_some() || form.code_challenge_method.is_some() {
        if form.code_challenge.is_none() {
            return Err(consent_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("code_challenge required when code_challenge_method is provided"),
            ));
        }
        if form.code_challenge_method.as_deref() != Some("S256") {
            return Err(consent_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("Only S256 code_challenge_method is supported"),
            ));
        }
    }

    if !allow {
        let mut params = vec![
            ("error", "access_denied"),
            ("error_description", "The user denied the request"),
        ];
        if let Some(s) = form.state.as_deref() {
            params.push(("state", s));
        }
        let redirect = append_query(&form.redirect_uri, &params);
        return Ok(axum::Json(serde_json::json!({ "redirect_uri": redirect })));
    }

    // Store consent (merge with existing — incremental consent like Google)
    let existing_scopes = state
        .storage
        .consent()
        .get(user_id, &client.id)
        .await
        .ok()
        .flatten()
        .map(|c| c.scopes)
        .unwrap_or_default();
    let mut merged_scopes = existing_scopes;
    for s in &scopes {
        if !merged_scopes.contains(s) {
            merged_scopes.push(s.clone());
        }
    }

    let consent = UserConsent {
        user_id,
        client_id: client.id.clone(),
        scopes: merged_scopes,
        granted_at: Utc::now(),
    };
    state
        .storage
        .consent()
        .grant(&consent)
        .await
        .map_err(|_| consent_server_error())?;

    // Audit: consent granted (user and client only)
    let audit = lullaby_common::AuditLog::new(user_id, lullaby_common::AuditAction::ConsentGranted)
        .with_details(&format!(
            "client_id={}, scopes={}",
            client.id,
            scopes.join(" ")
        ));
    let _ = state.storage.audit().record_audit(&audit).await;

    // Generate authorization code
    let code = generate_code();
    let now = Utc::now();

    let (assurance, sso_org_id) = minting_assurance(&state, claims.as_ref(), user_id)
        .await
        .map_err(|_| consent_server_error())?;
    let auth_code = AuthorizationCode {
        code: code.clone(),
        client_id: client.id.clone(),
        user_id,
        redirect_uri: form.redirect_uri.clone(),
        scopes,
        code_challenge: form.code_challenge.clone(),
        code_challenge_method: form.code_challenge_method.clone(),
        nonce: form.nonce.clone(),
        created_at: now,
        expires_at: now + Duration::minutes(5),
        used: false,
        amr: Vec::new(),
        acr: None,
        auth_time: None,
        sso_org_id: None,
    }
    .with_session_assurance(&assurance, sso_org_id);

    state
        .storage
        .codes()
        .create(&auth_code)
        .await
        .map_err(|_| consent_server_error())?;

    tracing::info!(
        user_id = %user_id,
        client_id = %client.id,
        "Authorization code issued after consent"
    );

    let mut params = vec![("code", code.as_str())];
    if let Some(s) = form.state.as_deref() {
        params.push(("state", s));
    }
    let redirect = append_query(&form.redirect_uri, &params);
    Ok(axum::Json(serde_json::json!({ "redirect_uri": redirect })))
}

// ==================== Response type ====================

pub enum AuthorizeResponse {
    Redirect(Redirect),
    /// A page and its Content-Security-Policy (the brand's image origins allowed).
    Page(Html<String>, String),
}

impl axum::response::IntoResponse for AuthorizeResponse {
    fn into_response(self) -> axum::response::Response {
        match self {
            AuthorizeResponse::Redirect(r) => r.into_response(),
            AuthorizeResponse::Page(h, csp) => {
                let mut resp = h.into_response();
                if let Ok(v) = axum::http::HeaderValue::from_str(&csp) {
                    resp.headers_mut()
                        .insert(axum::http::header::CONTENT_SECURITY_POLICY, v);
                }
                resp
            }
        }
    }
}

// ==================== Helpers ====================

fn build_redirect(redirect_uri: &str, code: &str, state: Option<&str>) -> Redirect {
    let mut url = redirect_uri.to_string();
    url.push_str(if url.contains('?') { "&" } else { "?" });
    url.push_str(&format!("code={}", code));
    if let Some(s) = state {
        url.push_str(&format!("&state={}", s));
    }
    Redirect::to(&url)
}

async fn generate_auth_code(
    state: &AppState,
    user_id: Uuid,
    claims: Option<&lullaby_core::Claims>,
    params: &AuthorizeRequest,
) -> Result<AuthorizeResponse, ApiError> {
    let code = generate_code();
    let now = Utc::now();
    let scopes: Vec<String> = params.scope.split_whitespace().map(String::from).collect();
    let (assurance, sso_org_id) = minting_assurance(state, claims, user_id).await?;

    let auth_code = AuthorizationCode {
        code: code.clone(),
        client_id: params.client_id.clone(),
        user_id,
        redirect_uri: params.redirect_uri.clone(),
        scopes,
        code_challenge: params.code_challenge.clone(),
        code_challenge_method: params.code_challenge_method.clone(),
        nonce: params.nonce.clone(),
        created_at: now,
        expires_at: now + Duration::minutes(5),
        used: false,
        amr: Vec::new(),
        acr: None,
        auth_time: None,
        sso_org_id: None,
    }
    .with_session_assurance(&assurance, sso_org_id);

    state.storage.codes().create(&auth_code).await?;

    tracing::info!(user_id = %user_id, client_id = %params.client_id, "Authorization code issued");

    Ok(AuthorizeResponse::Redirect(build_redirect(
        &params.redirect_uri,
        &code,
        params.state.as_deref(),
    )))
}

fn redirect_error(
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
) -> Result<AuthorizeResponse, ApiError> {
    let mut url = redirect_uri.to_string();
    url.push_str(if url.contains('?') { "&" } else { "?" });
    url.push_str(&format!(
        "error={}&error_description={}",
        error,
        urlencoding::encode(description)
    ));
    if let Some(s) = state {
        url.push_str(&format!("&state={}", s));
    }
    Ok(AuthorizeResponse::Redirect(Redirect::to(&url)))
}

fn generate_code() -> String {
    use rand::rngs::OsRng;
    let bytes: [u8; 32] = rand::Rng::gen(&mut OsRng);
    hex::encode(bytes)
}

fn scope_description(scope: &str) -> &str {
    match scope {
        "openid" => "Verify your identity",
        "profile" => "View your name and profile picture",
        "email" => "View your email address",
        "offline_access" => "Maintain access when you're not using the app",
        _ => scope,
    }
}

fn scope_icon(scope: &str) -> &str {
    match scope {
        "openid" => "🔑",
        "profile" => "👤",
        "email" => "📧",
        "offline_access" => "🔄",
        _ => "📋",
    }
}

mod urlencoding {
    pub fn encode(s: &str) -> String {
        let mut result = String::new();
        for c in s.chars() {
            match c {
                'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => result.push(c),
                ' ' => result.push_str("%20"),
                _ => {
                    for b in c.to_string().as_bytes() {
                        result.push_str(&format!("%{:02X}", b));
                    }
                }
            }
        }
        result
    }
}

// ==================== HTML Rendering ====================

fn render_consent_screen(
    client: &OAuthClient,
    scopes: &[String],
    params: &AuthorizeRequest,
    user_email: &str,
    user_name: &str,
    brand: &lullaby_common::branding::ResolvedBrand,
    own_origin: &str,
) -> Html<String> {
    let product = html_escape(&brand.product_name);
    // Colours go into the page's CSS: `#rrggbb` only (a resolved brand's always are).
    let hex = |v: &str, fallback: &str| {
        lullaby_common::branding::color::normalize_hex(v).unwrap_or_else(|| fallback.to_string())
    };
    let primary = hex(
        &brand.colors.primary,
        lullaby_common::branding::DEFAULT_PRIMARY,
    );
    let on_primary = hex(
        &brand.colors.on_primary,
        lullaby_common::branding::color::WHITE,
    );
    let page_bg = hex(brand.colors.background.as_deref().unwrap_or(""), "#f7f7f9");
    // Links take the primary colour when it reads on the white card, else dark ink.
    let link = match lullaby_common::branding::color::Rgb::parse(&primary) {
        Some(rgb)
            if lullaby_common::branding::color::contrast(
                rgb,
                lullaby_common::branding::color::Rgb(255, 255, 255),
            ) >= 4.5 =>
        {
            primary.clone()
        }
        _ => lullaby_common::branding::color::DARK_INK.to_string(),
    };
    let allow = html_escape(&brand.text("consent.allow", "Allow"));
    let deny = html_escape(&brand.text("consent.deny", "Deny"));
    let display_name = if user_name.is_empty() {
        user_email
    } else {
        user_name
    };

    // The app's registration addresses are shown only when they are https (or on this
    // deployment): never a `javascript:` or `data:` link.
    let page_url = |u: &Option<String>| {
        u.as_deref()
            .and_then(|u| lullaby_common::html::safe_page_url(u.trim(), own_origin))
    };
    let logo_html = if let Some(url) = page_url(&client.logo_url) {
        format!(
            r#"<img src="{url}" alt="{}" class="app-logo">"#,
            html_escape(&client.name)
        )
    } else {
        let initial = client
            .name
            .chars()
            .next()
            .unwrap_or('?')
            .to_uppercase()
            .to_string();
        format!(
            r#"<div class="app-logo-placeholder">{}</div>"#,
            html_escape(&initial)
        )
    };

    let description_html = if let Some(ref desc) = client.description {
        format!(r#"<p class="app-desc">{}</p>"#, html_escape(desc))
    } else {
        String::new()
    };

    let mut scope_items = String::new();
    for scope in scopes {
        scope_items.push_str(&format!(
            r#"<li><span class="scope-icon">{}</span><span>{}</span></li>"#,
            scope_icon(scope),
            html_escape(scope_description(scope)),
        ));
    }

    let mut policy_links = String::new();
    if let Some(url) = page_url(&client.privacy_policy_url) {
        policy_links.push_str(&format!(
            r#"<a href="{url}" target="_blank" rel="noopener">Privacy Policy</a>"#
        ));
    }
    if let Some(url) = page_url(&client.terms_url) {
        if !policy_links.is_empty() {
            policy_links.push_str(" · ");
        }
        policy_links.push_str(&format!(
            r#"<a href="{url}" target="_blank" rel="noopener">Terms of Service</a>"#
        ));
    }

    let policy_section = if policy_links.is_empty() {
        String::new()
    } else {
        format!(r#"<div class="policy-links">{}</div>"#, policy_links)
    };

    Html(format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Allow access · {display}</title>
    <style>{LIGHT_THEME_CSS}
        .aurora-bg {{ background: {page_bg}; background-image: radial-gradient(120% 60% at 50% 0%, color-mix(in srgb, {primary} 9%, transparent), transparent 70%); }}
        .app-logo {{ width: 56px; height: 56px; border-radius: 14px; margin-bottom: 16px; object-fit: cover; }}
        .app-logo-placeholder {{ width: 56px; height: 56px; border-radius: 14px; background: {primary}; display: inline-flex; align-items: center; justify-content: center; font-size: 24px; font-weight: 700; color: {on_primary}; margin-bottom: 16px; }}
        .app-desc {{ color: var(--text-secondary); font-size: 14px; margin-top: 8px; }}
        .user-info {{ color: var(--text-secondary); font-size: 14px; margin-top: 8px; }}
        .user-info strong {{ color: var(--text-primary); }}
        .scopes {{ margin: 24px 0; }}
        .scopes h2 {{ font-size: 13px; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 12px; font-weight: 600; }}
        .scopes ul {{ list-style: none; }}
        .scopes li {{ display: flex; align-items: center; gap: 12px; padding: 12px 16px; background: var(--surface); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 8px; font-size: 14px; color: var(--text-primary); }}
        .scope-icon {{ font-size: 18px; flex-shrink: 0; }}
        .actions {{ display: flex; gap: 12px; margin-top: 28px; }}
        .btn {{ flex: 1; padding: 13px; border: none; border-radius: 10px; font-size: 15px; font-weight: 600; cursor: pointer; transition: all 0.15s; }}
        .btn-deny {{ background: var(--surface); color: var(--text-primary); border: 1px solid var(--border); }}
        .btn-deny:hover {{ background: #f0f2f5; }}
        .btn-allow {{ background: {primary}; color: {on_primary}; }}
        .btn-allow:hover {{ filter: brightness(0.92); }}
        .policy-links {{ text-align: center; margin-top: 20px; font-size: 13px; }}
        .policy-links a {{ color: {link}; text-decoration: none; }}
        .policy-links a:hover {{ text-decoration: underline; }}
        .footer {{ text-align: center; margin-top: 20px; font-size: 12px; color: var(--text-muted); }}
    </style>
</head>
<body>
    <div class="aurora-bg"></div>
    <div class="container">
        <div class="header">
            {logo_html}
            <h1>{app_name} wants access</h1>
            {description_html}
            <p class="user-info">Signed in as <strong>{display_name}</strong></p>
        </div>

        <div class="scopes">
            <h2>This will allow {app_name} to:</h2>
            <ul>{scope_items}</ul>
        </div>

        <form method="POST" action="{consent_action}">
            <input type="hidden" name="client_id" value="{client_id}">
            <input type="hidden" name="redirect_uri" value="{redirect_uri}">
            <input type="hidden" name="scope" value="{scope}">
            <input type="hidden" name="state" value="{state}">
            <input type="hidden" name="code_challenge" value="{code_challenge}">
            <input type="hidden" name="code_challenge_method" value="{code_challenge_method}">
            <input type="hidden" name="nonce" value="{nonce}">
            <div class="actions">
                <button type="submit" name="action" value="deny" class="btn btn-deny">{deny}</button>
                <button type="submit" name="action" value="allow" class="btn btn-allow">{allow}</button>
            </div>
        </form>

        {policy_section}
        <p class="footer">Powered by {product} · You can revoke access anytime in your account settings</p>
    </div>
</body>
</html>"#,
        LIGHT_THEME_CSS = LIGHT_THEME_CSS,
        display = html_escape(&brand.display_name),
        consent_action = "/authorize/consent",
        app_name = html_escape(&client.name),
        logo_html = logo_html,
        description_html = description_html,
        display_name = html_escape(display_name),
        scope_items = scope_items,
        client_id = html_escape(&params.client_id),
        redirect_uri = html_escape(&params.redirect_uri),
        scope = html_escape(&params.scope),
        state = html_escape(params.state.as_deref().unwrap_or("")),
        code_challenge = html_escape(params.code_challenge.as_deref().unwrap_or("")),
        code_challenge_method = html_escape(params.code_challenge_method.as_deref().unwrap_or("")),
        nonce = html_escape(params.nonce.as_deref().unwrap_or("")),
        policy_section = policy_section,
    ))
}

use lullaby_common::html::escape as html_escape;

#[cfg(test)]
mod consent_page_html_tests {
    use super::{render_consent_screen, AuthorizeRequest};
    use lullaby_common::branding::{BrandingConfig, ResolvedBrand};
    use lullaby_common::OAuthClient;

    const EVIL: &str = "<script>alert(1)</script>\"><img src=x onerror=1>'";

    /// Every value on the consent page is escaped, whoever chose it (the app's registration, the
    /// person, the request), and the app's links and logo are shown only when they are https.
    #[test]
    fn no_hostile_value_survives_on_the_consent_page() {
        let mut client = OAuthClient::new(
            "app".to_string(),
            format!("<{EVIL}"),
            vec!["https://app.example/cb".to_string()],
            vec!["openid".to_string()],
        );
        client.logo_url = Some("javascript:alert(1)".to_string());
        client.privacy_policy_url = Some("data:text/html,<script>alert(1)</script>".to_string());
        client.terms_url = Some("\"><img src=x onerror=1>".to_string());
        client.description = Some(EVIL.to_string());
        let params = AuthorizeRequest {
            response_type: "code".to_string(),
            client_id: EVIL.to_string(),
            redirect_uri: EVIL.to_string(),
            scope: EVIL.to_string(),
            state: Some(EVIL.to_string()),
            code_challenge: Some(EVIL.to_string()),
            code_challenge_method: Some(EVIL.to_string()),
            nonce: Some(EVIL.to_string()),
            prompt: None,
            request_uri: None,
            organization: None,
            ui_locales: None,
        };
        let config = BrandingConfig {
            product_name: EVIL.to_string(),
            ..BrandingConfig::default()
        };
        let brand = ResolvedBrand::resolve(&config, None, None, Default::default());
        let html = render_consent_screen(
            &client,
            &[EVIL.to_string(), "openid".to_string()],
            &params,
            EVIL,
            EVIL,
            &brand,
            "https://id.example",
        )
        .0;
        for raw in [
            "<script",
            "<img src=x",
            "onerror=1>",
            "javascript:",
            "data:text",
        ] {
            assert!(!html.contains(raw), "{raw:?} in:\n{html}");
        }
        assert!(html.contains("&lt;script&gt;"));
        // The initial of a name that starts with `<` is escaped too.
        assert!(html.contains(r#"<div class="app-logo-placeholder">&lt;</div>"#));

        // An https logo and links stay.
        client.logo_url = Some("https://app.example/logo.png".to_string());
        client.privacy_policy_url = Some("https://app.example/privacy".to_string());
        let html = render_consent_screen(
            &client,
            &[],
            &params,
            "a@b.example",
            "",
            &brand,
            "https://id.example",
        )
        .0;
        assert!(html.contains(r#"<img src="https://app.example/logo.png""#));
        assert!(html.contains(r#"href="https://app.example/privacy""#));
    }
}

#[cfg(test)]
mod prompt_tests {
    use super::must_show_login;

    #[test]
    fn must_show_login_is_true_for_login() {
        assert!(must_show_login(Some("login")));
    }

    #[test]
    fn must_show_login_finds_login_in_a_space_separated_list() {
        assert!(must_show_login(Some("consent login")));
        assert!(must_show_login(Some("login  consent")));
    }

    #[test]
    fn must_show_login_is_false_otherwise() {
        assert!(!must_show_login(None));
        assert!(!must_show_login(Some("")));
        assert!(!must_show_login(Some("consent")));
        assert!(!must_show_login(Some("none")));
        assert!(!must_show_login(Some("select_account")));
        assert!(!must_show_login(Some("relogin")));
        assert!(!must_show_login(Some("Login")));
    }
}

#[cfg(test)]
mod consent_tests {
    use std::sync::Arc;

    use axum::{
        body::Body,
        http::{header, Method, Request, StatusCode},
    };
    use lullaby_common::{OAuthClient, User};
    use lullaby_storage::Storage;
    use uuid::Uuid;

    use crate::test_support::{app_for, request_json, send, test_database_url, test_state};
    use crate::AppState;

    const REDIRECT: &str = "https://consent-test.example.invalid/callback";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    /// Rows created by a test, removed on drop.
    struct Fixture {
        storage: Arc<Storage>,
        users: Vec<Uuid>,
        client_id: String,
    }

    impl Fixture {
        /// Remove the rows this test created. Called at the end of each test;
        /// if a test panics first, the rows carry unique markers and are harmless.
        async fn cleanup(&self) {
            for user_id in &self.users {
                let _ = self
                    .storage
                    .consent()
                    .revoke(*user_id, &self.client_id)
                    .await;
                let _ = self.storage.users().delete(*user_id).await;
            }
            let _ = self.storage.clients().delete(&self.client_id).await;
        }
    }

    async fn make_user(state: &AppState, fx: &mut Fixture) -> User {
        let user = User::new(
            format!("consent-{}@example.invalid", Uuid::new_v4()),
            "not-a-real-hash".to_string(),
        );
        state
            .storage
            .users()
            .create(&user)
            .await
            .expect("create user");
        fx.users.push(user.id);
        user
    }

    fn bearer(state: &AppState, user: &User) -> String {
        let token = state
            .jwt_service
            .create_access_token(user.id, &user.email, None)
            .expect("mint token");
        format!("Bearer {token}")
    }

    async fn setup(state: &AppState, first_party: bool) -> Fixture {
        let client_id = format!("consent-test-{}", Uuid::new_v4());
        let mut client = OAuthClient::new(
            client_id.clone(),
            "Consent Test".to_string(),
            vec![REDIRECT.to_string()],
            vec!["openid".to_string(), "profile".to_string()],
        );
        client.first_party = first_party;
        state
            .storage
            .clients()
            .upsert(&client)
            .await
            .expect("upsert client");
        Fixture {
            storage: Arc::clone(&state.storage),
            users: Vec::new(),
            client_id,
        }
    }

    fn body(client_id: &str, consent: &str, redirect_uri: &str) -> serde_json::Value {
        serde_json::json!({
            "client_id": client_id,
            "scope": "openid profile",
            "redirect_uri": redirect_uri,
            "state": "xyz-123",
            "response_type": "code",
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "consent": consent,
        })
    }

    async fn post(
        app: &axum::Router,
        bearer: Option<&str>,
        body: &serde_json::Value,
    ) -> crate::test_support::TestResponse {
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri("/authorize/consent")
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(b) = bearer {
            builder = builder.header(header::AUTHORIZATION, b);
        }
        send(
            app,
            builder
                .body(Body::from(body.to_string()))
                .expect("valid request"),
        )
        .await
    }

    fn code_from(redirect: &str) -> String {
        redirect
            .split(['?', '&'])
            .find_map(|p| p.strip_prefix("code="))
            .unwrap_or("")
            .to_string()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn consent_without_authorization_is_401() {
        let app = app_for(test_state().await).await;
        let resp = request_json(
            &app,
            Method::POST,
            "/authorize/consent",
            &body("whatever", "allow", REDIRECT),
        )
        .await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
        assert!(!resp.text().contains("redirect_uri"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn consent_with_bad_bearer_is_401() {
        let app = app_for(test_state().await).await;
        let resp = post(
            &app,
            Some("Bearer not-a-jwt"),
            &body("whatever", "allow", REDIRECT),
        )
        .await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn forged_user_email_is_ignored_and_no_bearer_is_401() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user_a = make_user(&state, &mut fx).await;
        let user_b = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;

        let mut forged = body(&fx.client_id, "allow", REDIRECT);
        forged["user_email"] = serde_json::json!(user_b.email);

        // Same forged body, no bearer: rejected.
        let resp = post(&app, None, &forged).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED);

        // With A's bearer the code belongs to A, whatever user_email says.
        let resp = post(&app, Some(&bearer(&state, &user_a)), &forged).await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
        let redirect = resp.json()["redirect_uri"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let code = code_from(&redirect);
        assert!(!code.is_empty(), "redirect {redirect}");
        let stored = state
            .storage
            .codes()
            .get(&code)
            .await
            .expect("read code")
            .expect("code exists");
        assert_eq!(stored.user_id, user_a.id);
        assert_ne!(stored.user_id, user_b.id);
        assert_eq!(stored.client_id, fx.client_id);
        assert!(state
            .storage
            .consent()
            .get(user_b.id, &fx.client_id)
            .await
            .expect("read consent")
            .is_none());
        let _ = state.storage.codes().delete(&code).await;
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn allow_happy_path_returns_json_redirect() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;

        let resp = post(
            &app,
            Some(&bearer(&state, &user)),
            &body(&fx.client_id, "allow", REDIRECT),
        )
        .await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
        assert!(resp.content_type().starts_with("application/json"));
        let redirect = resp.json()["redirect_uri"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(redirect.starts_with(REDIRECT), "{redirect}");
        assert!(redirect.contains("code="), "{redirect}");
        assert!(redirect.contains("state=xyz-123"), "{redirect}");
        let code = code_from(&redirect);
        let stored = state
            .storage
            .codes()
            .get(&code)
            .await
            .expect("read code")
            .expect("code exists");
        assert_eq!(stored.redirect_uri, REDIRECT);
        assert_eq!(stored.scopes, vec!["openid", "profile"]);
        let _ = state.storage.codes().delete(&code).await;
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn form_encoded_body_with_action_alias_is_accepted() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;

        let form = format!(
            "client_id={}&redirect_uri=https%3A%2F%2Fconsent-test.example.invalid%2Fcallback\
             &scope=openid&state=&code_challenge={}&code_challenge_method=S256&action=allow",
            fx.client_id, CHALLENGE
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri("/authorize/consent")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::AUTHORIZATION, bearer(&state, &user))
            .body(Body::from(form))
            .expect("valid request");
        let resp = send(&app, req).await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
        let redirect = resp.json()["redirect_uri"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(redirect.starts_with(REDIRECT));
        assert!(!redirect.contains("state="));
        let _ = state.storage.codes().delete(&code_from(&redirect)).await;
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn deny_redirects_with_access_denied_and_state() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;

        let resp = post(
            &app,
            Some(&bearer(&state, &user)),
            &body(&fx.client_id, "deny", REDIRECT),
        )
        .await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
        let redirect = resp.json()["redirect_uri"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(redirect.starts_with(REDIRECT), "{redirect}");
        assert!(redirect.contains("error=access_denied"), "{redirect}");
        assert!(redirect.contains("state=xyz-123"), "{redirect}");
        assert!(!redirect.contains("code="), "{redirect}");
        assert!(state
            .storage
            .consent()
            .get(user.id, &fx.client_id)
            .await
            .expect("read consent")
            .is_none());
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unregistered_redirect_uri_is_400_without_redirect() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;
        let auth = bearer(&state, &user);

        for consent in ["allow", "deny"] {
            let resp = post(
                &app,
                Some(&auth),
                &body(&fx.client_id, consent, "https://evil.example.invalid/steal"),
            )
            .await;
            assert_eq!(resp.status, StatusCode::BAD_REQUEST, "{consent}");
            let json = resp.json();
            assert_eq!(json["error"], "invalid_request");
            assert_eq!(
                json["error_description"],
                "redirect_uri is not registered for this client"
            );
            assert!(json.get("redirect_uri").is_none());
            assert!(!resp.headers.contains_key(header::LOCATION));
            assert!(!resp.text().contains("evil.example"));
        }
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unknown_client_is_400_invalid_client() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;

        let resp = post(
            &app,
            Some(&bearer(&state, &user)),
            &body(
                &format!("no-such-client-{}", Uuid::new_v4()),
                "allow",
                REDIRECT,
            ),
        )
        .await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);
        assert_eq!(resp.json()["error"], "invalid_client");
        assert!(resp.json().get("redirect_uri").is_none());
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scope_pkce_and_client_kind_are_enforced() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, false).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;
        let auth = bearer(&state, &user);

        let mut b = body(&fx.client_id, "allow", REDIRECT);
        b["scope"] = serde_json::json!("openid admin");
        let resp = post(&app, Some(&auth), &b).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);
        assert_eq!(resp.json()["error"], "invalid_scope");

        // Public client without PKCE.
        let mut b = body(&fx.client_id, "allow", REDIRECT);
        b["code_challenge"] = serde_json::Value::Null;
        b["code_challenge_method"] = serde_json::Value::Null;
        let resp = post(&app, Some(&auth), &b).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);
        assert_eq!(resp.json()["error"], "invalid_request");

        // Method other than S256.
        let mut b = body(&fx.client_id, "allow", REDIRECT);
        b["code_challenge_method"] = serde_json::json!("plain");
        let resp = post(&app, Some(&auth), &b).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);

        // response_type other than code.
        let mut b = body(&fx.client_id, "allow", REDIRECT);
        b["response_type"] = serde_json::json!("token");
        let resp = post(&app, Some(&auth), &b).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);

        // Unknown decision.
        let resp = post(&app, Some(&auth), &body(&fx.client_id, "maybe", REDIRECT)).await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);

        // None of the above may have recorded consent.
        assert!(state
            .storage
            .consent()
            .get(user.id, &fx.client_id)
            .await
            .expect("read consent")
            .is_none());
        fx.cleanup().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn first_party_client_cannot_mint_codes_via_consent() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut fx = setup(&state, true).await;
        let user = make_user(&state, &mut fx).await;
        let app = app_for(state.clone()).await;

        let resp = post(
            &app,
            Some(&bearer(&state, &user)),
            &body(&fx.client_id, "allow", REDIRECT),
        )
        .await;
        assert_eq!(resp.status, StatusCode::BAD_REQUEST);
        assert!(resp.json().get("redirect_uri").is_none());
        fx.cleanup().await;
    }

    /// The old email-and-password form (no bearer) no longer signs anyone in: it checked the
    /// password only, skipping MFA, lockout, captcha, suspension and organization policy.
    #[tokio::test(flavor = "multi_thread")]
    async fn legacy_password_form_is_refused_and_issues_no_code() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let fx_client = setup(&state, true).await;
        let hash =
            lullaby_core::PasswordService::hash("Sup3r-secret-pass!").expect("hash password");
        let mut user = User::new(format!("legacy-{}@example.invalid", Uuid::new_v4()), hash);
        user.email_verified = true;
        state
            .storage
            .users()
            .create(&user)
            .await
            .expect("create user");
        let mut fx = fx_client;
        fx.users.push(user.id);
        let app = app_for(state.clone()).await;

        let form = format!(
            "client_id={}&redirect_uri=https%3A%2F%2Fconsent-test.example.invalid%2Fcallback\
             &scope=openid&email={}&password=Sup3r-secret-pass%21",
            fx.client_id,
            user.email.replace('@', "%40"),
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri("/authorize")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .expect("valid request");
        let resp = send(&app, req).await;
        assert_eq!(resp.status, StatusCode::UNAUTHORIZED, "{}", resp.text());
        assert!(resp.json().get("redirect_uri").is_none());
        assert!(!resp.text().contains("code="));
        fx.cleanup().await;
    }
}
