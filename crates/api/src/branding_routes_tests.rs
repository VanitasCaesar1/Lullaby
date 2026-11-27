//! The branding routes end to end: who may change a brand (Admin, a step-up proof to save or
//! reset), what a brand may hold, that a saved brand reaches the served HTML (title, icon,
//! colours, CSP) on this instance at once and on another after its poll, that an app's branding
//! applies to its sign-in pages only, the files (types, sizes, SVG checks, headers, deletion of a
//! file in use), the custom stylesheet, and that emails, SMS and the passkey prompt follow the
//! product name.
//!
//! DB-backed: each test returns at once without `LULLABY_TEST_DATABASE_URL`. The deployment row is
//! one for the whole database, so every test here holds `LOCK` and leaves it empty.

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use lullaby_common::audit::{key, StoredAuditEvent};
use lullaby_common::{OAuthClient, User, UserRole, UserStatus};
use lullaby_core::JwtService;
use lullaby_storage::audit::AuditEventFilter;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::branding_runtime::{apply, apply_if_changed};
use crate::handlers::console_guard::{ConsolePurpose, STEP_UP_HEADER};
use crate::middleware::suspension_tests::{make_user, session_token};
use crate::test_support::{app_for, send, test_database_url, test_state_with, TestResponse};
use crate::AppState;

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A 1x1 PNG.
const PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x60, 0x00, 0x02, 0x00,
    0x00, 0x05, 0x00, 0x01, 0xe9, 0xfa, 0xdc, 0xd8, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44,
    0xae, 0x42, 0x60, 0x82,
];

struct Fx {
    state: AppState,
    app: Router,
    admin: User,
    token: String,
    session: Uuid,
}

async fn wipe(state: &AppState) {
    let pool = sqlx::PgPool::connect(&test_database_url().unwrap())
        .await
        .unwrap();
    sqlx::query("UPDATE branding_settings SET settings = '{}', texts = '{}', scales = NULL, contract_version = 1, version = nextval('branding_version_seq')")
        .execute(&pool)
        .await
        .unwrap();
    let _ = state.storage.branding().ensure_deployment_row().await;
}

async fn fx() -> Option<Fx> {
    test_database_url()?;
    let state = test_state_with(|c| {
        c.security.console_step_up_required = true;
        c.email.base_url = "https://id.acme.example".into();
        c.branding.product_name = "Lullaby".into();
    })
    .await;
    wipe(&state).await;
    apply(&state).await.unwrap();
    let app = app_for(state.clone()).await;
    let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
    let (token, session) = session_token(&state, &admin).await;
    Some(Fx {
        state,
        app,
        admin,
        token,
        session,
    })
}

async fn mint(state: &AppState, user: &User, session: Uuid) -> String {
    let proof = format!("spt_{}", Uuid::new_v4());
    state
        .storage
        .step_up_proofs()
        .insert_step_up_proof(
            &JwtService::hash_refresh_token(&proof),
            user.id,
            session,
            ConsolePurpose::BrandingChange.as_str(),
            Utc::now() + Duration::seconds(300),
        )
        .await
        .unwrap();
    proof
}

enum Payload {
    None,
    Json(Value),
    Bytes(Vec<u8>),
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    proof: Option<&str>,
    body: Payload,
) -> TestResponse {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(
            "x-real-ip",
            format!("10.62.{}.{}", (n / 250) % 250, n % 250 + 1),
        )
        .header(header::ACCEPT, "text/html,application/json");
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    if let Some(p) = proof {
        b = b.header(STEP_UP_HEADER, p);
    }
    let body = match body {
        Payload::None => Body::empty(),
        Payload::Json(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        Payload::Bytes(bytes) => {
            b = b.header(header::CONTENT_TYPE, "application/octet-stream");
            Body::from(bytes)
        }
    };
    send(app, b.body(body).unwrap()).await
}

impl Fx {
    async fn admin(&self, method: Method, uri: &str, body: Payload) -> TestResponse {
        call(&self.app, method, uri, Some(&self.token), None, body).await
    }

    async fn proven(&self, method: Method, uri: &str, body: Payload) -> TestResponse {
        let proof = mint(&self.state, &self.admin, self.session).await;
        call(
            &self.app,
            method,
            uri,
            Some(&self.token),
            Some(&proof),
            body,
        )
        .await
    }

    async fn page(&self, uri: &str) -> TestResponse {
        call(&self.app, Method::GET, uri, None, None, Payload::None).await
    }

    async fn upload(&self, bytes: &[u8]) -> TestResponse {
        self.admin(
            Method::POST,
            "/admin/branding/assets",
            Payload::Bytes(bytes.to_vec()),
        )
        .await
    }

    async fn events(&self, key: &str) -> Vec<StoredAuditEvent> {
        let filter = AuditEventFilter {
            key_prefix: Some(key.to_string()),
            actor_id: Some(self.admin.id.to_string()),
            limit: 20,
            ..AuditEventFilter::default()
        };
        self.state
            .storage
            .audit()
            .list_events(&filter)
            .await
            .unwrap()
            .events
    }

    async fn done(&self) {
        wipe(&self.state).await;
    }
}

fn title_of(html: &str) -> String {
    let a = html.find("<title>").unwrap() + "<title>".len();
    let b = html.find("</title>").unwrap();
    html[a..b].to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_admin_with_a_proof_changes_the_brand() {
    let _g = LOCK.lock().await;
    let Some(f) = fx().await else { return };
    let member = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    let (member_token, _) = session_token(&f.state, &member).await;
    let res = call(
        &f.app,
        Method::GET,
        "/admin/branding",
        Some(&member_token),
        None,
        Payload::None,
    )
    .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    let res = f.admin(Method::GET, "/admin/branding", Payload::None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let view = res.json();
    assert_eq!(view["resolved"]["product_name"], "Lullaby");
    assert!(view["text_keys"].as_array().unwrap().len() > 20);
    assert!(view["fonts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["id"] == "serif"));

    let body = json!({ "settings": { "product_name": "Acme" } });
    let res = f
        .admin(Method::PUT, "/admin/branding", Payload::Json(body.clone()))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.json()["error"], "step_up_required");
    let res = f
        .admin(Method::DELETE, "/admin/branding", Payload::None)
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    let res = f
        .proven(Method::PUT, "/admin/branding", Payload::Json(body))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["resolved"]["product_name"], "Acme");
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_values_are_refused_field_by_field() {
    let _g = LOCK.lock().await;
    let Some(f) = fx().await else { return };
    let missing = format!("/branding/assets/{}.png", "a".repeat(64));
    for (body, field) in [
        (
            json!({ "settings": { "primary_color": "navy" } }),
            "primary_color",
        ),
        (json!({ "settings": { "layout": "diagonal" } }), "layout"),
        (json!({ "settings": { "nope": 1 } }), "nope"),
        (
            json!({ "settings": { "logo_url": "http://acme.example/l.png" } }),
            "logo_url",
        ),
        (
            json!({ "settings": { "product_name": "Acme: ID" } }),
            "product_name",
        ),
        (
            json!({ "settings": { "custom_css": "@import url(https://evil.example/x.css);" } }),
            "custom_css",
        ),
        (json!({ "settings": { "logo_url": missing } }), "settings"),
        (
            json!({ "texts": { "en": { "sign_in.title": "Hi {user}" } } }),
            "texts.en.sign_in.title",
        ),
        (
            json!({ "texts": { "en": { "sign_in.nope": "x" } } }),
            "texts.en.sign_in.nope",
        ),
        (json!({ "colour": "x" }), "colour"),
    ] {
        let res = f
            .proven(Method::PUT, "/admin/branding", Payload::Json(body.clone()))
            .await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{body}: {}",
            res.text()
        );
        let json = res.json();
        assert_eq!(json["error"], "invalid_branding", "{body}");
        assert_eq!(json["problems"][0]["field"], field, "{body}: {json}");
    }
    let res = f.page("/universal-login").await;
    assert_eq!(
        title_of(&res.text()),
        "Sign in · Lullaby",
        "nothing was saved"
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_saved_brand_is_in_the_html_emails_sms_and_passkey_prompt() {
    let _g = LOCK.lock().await;
    let Some(f) = fx().await else { return };
    let before = f.page("/universal-login").await;
    assert_eq!(title_of(&before.text()), "Sign in · Lullaby");

    let res = f.upload(PNG).await;
    assert!(
        matches!(res.status, StatusCode::CREATED | StatusCode::OK),
        "{}",
        res.text()
    );
    let icon = res.json()["url"].as_str().unwrap().to_string();
    let icon_id = res.json()["id"].as_str().unwrap().to_string();
    let body = json!({
        "settings": {
            "product_name": "Acme",
            "primary_color": "#0B1F4D",
            "icon_url": icon,
            "logo_url": icon,
            "layout": "split",
            "privacy_url": "https://acme.example/privacy",
            "custom_css": ".sf__card { outline: 1px solid var(--primary-fill); }"
        },
        "texts": { "en": { "sign_in.title": "Welcome to {product}", "email.email_code.subject": "Your Acme code" } }
    });
    let res = f
        .proven(Method::PUT, "/admin/branding", Payload::Json(body))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let saved = res.json();
    assert_eq!(saved["settings"]["primary_color"], "#0b1f4d", "normalised");
    assert_eq!(
        saved["resolved"]["texts"]["sign_in.title"],
        "Welcome to {product}"
    );

    // The served page, before any script runs.
    let page = f.page("/universal-login").await;
    let html = page.text();
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(title_of(&html), "Sign in · Acme");
    assert!(!html.contains("<title>Lullaby"));
    assert!(
        html.contains(&format!(
            r#"<link rel="icon" type="image/png" href="{icon}" />"#
        )),
        "{html}"
    );
    // The brand's scales on the hosted frame (step 9 is the primary colour).
    assert!(html.contains(".sf{--b-accent-1:"), "{html}");
    assert!(html.contains("--b-accent-9:#0b1f4d;"), "{html}");
    assert!(html.contains(
        r#"<meta property="og:image" content="https://id.acme.example/branding/assets/"#
    ));
    assert!(
        html.contains("/branding/custom.css?v="),
        "custom CSS on the sign-in page"
    );
    let csp = page
        .headers
        .get(header::CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        csp.contains("'sha256-"),
        "the theme script is allowed by hash: {csp}"
    );
    assert!(!csp.contains("'unsafe-inline' https://challenges"), "{csp}");
    // GET / and /index.html are branded too; so is a GET on a POST-only path.
    assert_eq!(title_of(&f.page("/").await.text()), "Acme");
    assert_eq!(title_of(&f.page("/index.html").await.text()), "Acme");
    assert_eq!(title_of(&f.page("/login").await.text()), "Sign in · Acme");
    // The console keeps the brand's name, without the custom CSS.
    let console = f.page("/dashboard/users").await.text();
    assert_eq!(title_of(&console), "Admin console · Acme");
    assert!(
        !console.contains("data-brand-css"),
        "no custom stylesheet on the console"
    );

    // The stylesheet itself.
    let v = saved["resolved"]["custom_css_urls"][0]
        .as_str()
        .unwrap()
        .to_string();
    let css = f.page(&v).await;
    assert_eq!(css.status, StatusCode::OK);
    assert!(css.content_type().starts_with("text/css"));
    assert!(css.headers[header::CACHE_CONTROL]
        .to_str()
        .unwrap()
        .contains("immutable"));
    assert!(css.text().contains(".sf__card"));

    // Emails, SMS and the passkey prompt.
    assert_eq!(f.state.email_service.product_name(), "Acme");
    assert_eq!(f.state.sms_service.product_name(), "Acme");
    if f.state.config.webauthn.rp_name_follows_brand {
        assert_eq!(f.state.webauthn.rp_name(), "Acme");
    }
    let public = f.page("/sign-in-experience").await;
    assert_eq!(public.json()["product_name"], "Acme");

    // Audit: field names and text keys, never values.
    let events = f.events(key::BRANDING_UPDATED).await;
    let meta = events
        .first()
        .expect("an audit event")
        .metadata
        .clone()
        .unwrap_or_default();
    let changed: Vec<String> = serde_json::from_value(meta["changed"].clone()).unwrap();
    assert!(changed.contains(&"product_name".to_string()));
    assert!(changed.contains(&"custom_css".to_string()));
    assert!(
        !meta.to_string().contains("outline"),
        "no CSS in the audit log"
    );
    assert!(meta["texts_changed"]
        .to_string()
        .contains("en.sign_in.title"));

    // Reset: back to config.
    let res = f
        .proven(Method::DELETE, "/admin/branding", Payload::None)
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(
        title_of(&f.page("/universal-login").await.text()),
        "Sign in · Lullaby"
    );
    assert_eq!(f.state.email_service.product_name(), "Lullaby");
    assert_eq!(f.events(key::BRANDING_RESET).await.len(), 1);
    let res = f
        .admin(
            Method::DELETE,
            &format!("/admin/branding/assets/{icon_id}"),
            Payload::None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "unused once reset");
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn another_instance_picks_the_change_up_on_its_poll() {
    let _g = LOCK.lock().await;
    let Some(f) = fx().await else { return };
    let other = test_state_with(|c| c.branding.product_name = "Lullaby".into()).await;
    apply(&other).await.unwrap();
    let other_app = app_for(other.clone()).await;
    let res = f
        .proven(
            Method::PUT,
            "/admin/branding",
            Payload::Json(json!({ "settings": { "product_name": "Acme" } })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    let page = |app: Router| async move {
        call(
            &app,
            Method::GET,
            "/universal-login",
            None,
            None,
            Payload::None,
        )
        .await
        .text()
    };
    assert_eq!(
        title_of(&page(other_app.clone()).await),
        "Sign in · Lullaby",
        "not yet polled"
    );
    apply_if_changed(&other).await;
    assert_eq!(title_of(&page(other_app).await), "Sign in · Acme");
    assert_eq!(other.email_service.product_name(), "Acme");
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_apps_branding_applies_to_its_sign_in_pages_only() {
    let _g = LOCK.lock().await;
    let Some(f) = fx().await else { return };
    let id = format!("brand-app-{}", Uuid::new_v4());
    let client = OAuthClient::new(
        id.clone(),
        "Acme Notes".into(),
        vec!["https://notes.example.invalid/cb".into()],
        vec!["openid".into()],
    );
    f.state.storage.clients().upsert(&client).await.unwrap();

    let res = f
        .admin(
            Method::GET,
            &format!("/admin/clients/{id}/branding"),
            Payload::None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["inherited"]["display_name"], "Acme Notes");

    let body = json!({ "settings": { "primary_color": "#0f766e", "login_message": "Notes for teams", "layout": "full_bleed" } });
    let res = f
        .admin(
            Method::PUT,
            &format!("/admin/clients/{id}/branding"),
            Payload::Json(body.clone()),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "a proof is needed");
    let res = f
        .proven(
            Method::PUT,
            &format!("/admin/clients/{id}/branding"),
            Payload::Json(body),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["resolved"]["colors"]["primary"], "#0f766e");

    let html = f
        .page(&format!("/universal-login?client_id={id}&redirect_uri=x"))
        .await
        .text();
    assert_eq!(title_of(&html), "Sign in · Acme Notes");
    assert!(html.contains(r#""login_message":"Notes for teams""#));
    assert!(html.contains(r#""layout":"full_bleed""#));
    // The app's scales go on the sign-in frame; nothing goes on `:root`.
    assert!(html.contains("--b-accent-9:#0f766e;"), "{html}");
    assert!(!html.contains("html:root{"), "{html}");
    let console = f.page(&format!("/dashboard?client_id={id}")).await.text();
    assert!(
        !console.contains("id=\"lullaby-brand\""),
        "the console wears Lullaby's own tokens: {console}"
    );
    assert_eq!(
        title_of(&console),
        "Admin console · Lullaby",
        "the console never takes an app's brand"
    );

    let res = f
        .proven(
            Method::PUT,
            "/admin/clients/no-such-app/branding",
            Payload::Json(json!({ "settings": {} })),
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(f.events(key::BRANDING_APP_UPDATED).await.len(), 1);

    let res = f
        .proven(
            Method::DELETE,
            &format!("/admin/clients/{id}/branding"),
            Payload::None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.json()["resolved"]["colors"]["primary"], "#2b3fd0");
    f.state.storage.clients().delete(&id).await.unwrap();
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn files_are_checked_served_safely_and_kept_while_used() {
    let _g = LOCK.lock().await;
    let Some(f) = fx().await else { return };
    // Refused: not an accepted type, script in an SVG, too large.
    let res = f.upload(b"<html><script>alert(1)</script></html>").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert_eq!(res.json()["error"], "invalid_asset");
    let res = f
        .upload(br#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect/></svg>"#)
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    let mut big = PNG.to_vec();
    big.resize(crate::brand_assets::MAX_IMAGE_BYTES + 1, 0);
    let res = f.upload(&big).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(res.json()["message"].as_str().unwrap().contains("512 KB"));
    assert!(f.events(key::BRANDING_ASSET_UPLOADED).await.is_empty());

    // An SVG logo: stored, served with its type, cached for good, sandboxed.
    let svg = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><circle cx="4" cy="4" r="4" fill="#0b1f4d"/><desc>{}</desc></svg>"##,
        Uuid::new_v4()
    );
    let res = f.upload(svg.as_bytes()).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    let asset = res.json();
    let url = asset["url"].as_str().unwrap().to_string();
    assert!(url.ends_with(".svg"));
    let again = f.upload(svg.as_bytes()).await;
    assert_eq!(
        again.status,
        StatusCode::OK,
        "the same bytes are the same file"
    );
    let served = f.page(&url).await;
    assert_eq!(served.status, StatusCode::OK);
    assert_eq!(served.content_type(), "image/svg+xml");
    assert_eq!(served.body, svg.as_bytes());
    assert_eq!(
        served.headers[header::CACHE_CONTROL],
        "public, max-age=31536000, immutable"
    );
    let csp = served.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(
        csp.contains("default-src 'none'") && csp.contains("sandbox"),
        "{csp}"
    );
    assert_eq!(served.headers["x-content-type-options"], "nosniff");
    assert_eq!(
        f.page(&url.replace(".svg", ".png")).await.status,
        StatusCode::NOT_FOUND
    );

    // In use: listed so, and not deletable until the branding stops naming it.
    let res = f
        .proven(
            Method::PUT,
            "/admin/branding",
            Payload::Json(json!({ "settings": { "logo_url": url } })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let list = f
        .admin(Method::GET, "/admin/branding/assets", Payload::None)
        .await
        .json();
    let row = list["assets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["url"] == url.as_str())
        .unwrap()
        .clone();
    assert_eq!(row["in_use"], true);
    let id = asset["id"].as_str().unwrap();
    let res = f
        .admin(
            Method::DELETE,
            &format!("/admin/branding/assets/{id}"),
            Payload::None,
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.json()["error"], "asset_in_use");
    f.proven(Method::DELETE, "/admin/branding", Payload::None)
        .await;
    let res = f
        .admin(
            Method::DELETE,
            &format!("/admin/branding/assets/{id}"),
            Payload::None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    assert_eq!(f.page(&url).await.status, StatusCode::NOT_FOUND);
    assert_eq!(f.events(key::BRANDING_ASSET_DELETED).await.len(), 1);
    f.done().await;
}

/// An organization made through the API by `owner` (who then holds `org:settings:write`).
async fn org_of(f: &Fx, owner_token: &str) -> (Uuid, String) {
    let slug = format!("brand-org-{}", &Uuid::new_v4().simple().to_string()[..12]);
    let res = call(
        &f.app,
        Method::POST,
        "/organizations",
        Some(owner_token),
        None,
        Payload::Json(json!({ "name": "Globex Clinics", "slug": slug })),
    )
    .await;
    assert!(res.status.is_success(), "{}", res.text());
    let body = res.json();
    let id = body["id"]
        .as_str()
        .or_else(|| body["organization"]["id"].as_str())
        .map(|s| Uuid::parse_str(s).unwrap())
        .expect("organization id");
    (id, slug)
}

fn brand_data(html: &str) -> Value {
    let a = html.find("id=\"lullaby-brand-data\">").unwrap() + "id=\"lullaby-brand-data\">".len();
    let b = a + html[a..].find("</script>").unwrap();
    serde_json::from_str(&html[a..b].replace("\\u003c", "<")).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_organizations_branding_goes_over_the_apps_on_its_sign_ins() {
    let _g = LOCK.lock().await;
    let Some(f) = fx().await else { return };
    let owner = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    let (owner_token, _) = session_token(&f.state, &owner).await;
    let (org_id, slug) = org_of(&f, &owner_token).await;

    // An app with its own colour and message.
    let client_id = format!("brand-app-{}", Uuid::new_v4());
    let client = OAuthClient::new(
        client_id.clone(),
        "Acme Notes".into(),
        vec!["https://notes.example.invalid/cb".into()],
        vec!["openid".into()],
    );
    f.state.storage.clients().upsert(&client).await.unwrap();
    let res = f
        .proven(
            Method::PUT,
            &format!("/admin/clients/{client_id}/branding"),
            Payload::Json(json!({ "settings": { "primary_color": "#0f766e", "login_message": "Notes for teams" } })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    // The owner sets the organization's branding from the account center (no proof needed).
    let uri = format!("/organizations/{org_id}/branding");
    let body = json!({ "settings": {
        "product_name": "Globex",
        "primary_color": "#7c2d12",
        "logo_url": "https://cdn.globex.example/logo.svg",
        "login_message": "Globex staff sign-in",
    } });
    let res = call(
        &f.app,
        Method::PUT,
        &uri,
        Some(&owner_token),
        None,
        Payload::Json(body),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["resolved"]["colors"]["primary"], "#7c2d12");
    assert_eq!(res.json()["resolved"]["display_name"], "Globex");

    // It may not restyle the pages: no stylesheet, layout, font or legal links.
    for (field, value) in [
        ("custom_css", json!(".card{display:none}")),
        ("layout", json!("split")),
        ("privacy_url", json!("https://globex.example/privacy")),
        ("font", json!("system")),
    ] {
        let mut settings = serde_json::Map::new();
        settings.insert(field.into(), value);
        let res = call(
            &f.app,
            Method::PUT,
            &uri,
            Some(&owner_token),
            None,
            Payload::Json(json!({ "settings": settings })),
        )
        .await;
        assert_eq!(
            res.status,
            StatusCode::BAD_REQUEST,
            "{field}: {}",
            res.text()
        );
    }
    // A member without org:settings:write may not.
    let stranger = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    let (stranger_token, _) = session_token(&f.state, &stranger).await;
    let res = call(
        &f.app,
        Method::GET,
        &uri,
        Some(&stranger_token),
        None,
        Payload::None,
    )
    .await;
    assert!(
        matches!(res.status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
        "{}",
        res.status
    );

    // Precedence on a sign-in for the organization through the app: organization over app over
    // deployment; the page names the app; fields the organization left alone come from the app.
    for org_key in [org_id.to_string(), slug.clone()] {
        let res = f
            .page(&format!(
                "/branding?client_id={client_id}&organization={org_key}"
            ))
            .await;
        let b = res.json();
        assert_eq!(b["colors"]["primary"], "#7c2d12", "{b}");
        assert_eq!(b["login_message"], "Globex staff sign-in");
        assert_eq!(b["display_name"], "Acme Notes");
        assert_eq!(b["organization_name"], "Globex");
        assert_eq!(b["organization_id"], org_id.to_string());
    }
    let b = f
        .page(&format!("/branding?client_id={client_id}"))
        .await
        .json();
    assert_eq!(b["colors"]["primary"], "#0f766e", "the app alone: {b}");
    assert!(b.get("organization_id").is_none());
    let b = f.page("/branding?organization=no-such-org").await.json();
    assert!(
        b.get("organization_id").is_none(),
        "an unknown organization is ignored"
    );

    // The hosted page carries it before any script runs.
    let html = f
        .page(&format!(
            "/universal-login?client_id={client_id}&organization={slug}"
        ))
        .await
        .text();
    assert!(html.contains("--b-accent-9:#7c2d12;"), "{html}");
    let data = brand_data(&html);
    assert_eq!(data["app"]["organization_id"], org_id.to_string());
    assert_eq!(data["app"]["colors"]["primary"], "#7c2d12");

    // /authorize carries the organization to the sign-in page.
    let res = f
        .page(&format!(
            "/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fnotes.example.invalid%2Fcb&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&organization={slug}&ui_locales=hi%20en"
        ))
        .await;
    let location = res
        .headers
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        location.contains(&format!("organization={slug}"))
            && location.contains("ui_locales=hi%20en"),
        "{} {location}",
        res.status
    );

    // The console sees and resets it (a proof is needed).
    let admin_uri = format!("/admin/organizations/{org_id}/branding");
    let res = f.admin(Method::GET, &admin_uri, Payload::None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["settings"]["primary_color"], "#7c2d12");
    let res = f.admin(Method::DELETE, &admin_uri, Payload::None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let res = f.proven(Method::DELETE, &admin_uri, Payload::None).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let b = f
        .page(&format!(
            "/branding?client_id={client_id}&organization={slug}"
        ))
        .await
        .json();
    assert_eq!(b["colors"]["primary"], "#0f766e", "back to the app's: {b}");
    assert_eq!(f.events(key::BRANDING_ORGANIZATION_RESET).await.len(), 1);

    let _ = f.state.storage.clients().delete(&client_id).await;
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_page_wears_the_inviting_organizations_brand() {
    let _g = LOCK.lock().await;
    let Some(f) = fx().await else { return };
    let owner = make_user(&f.state, UserStatus::Active, UserRole::User).await;
    let (owner_token, _) = session_token(&f.state, &owner).await;
    let (org_id, _) = org_of(&f, &owner_token).await;
    f.state
        .storage
        .organizations()
        .set_branding(
            org_id,
            &json!({ "primary_color": "#1d4ed8", "product_name": "Initech" }),
        )
        .await
        .unwrap();
    let roles = f
        .state
        .storage
        .organizations()
        .resolve_role_names(org_id, &["member".to_string()])
        .await
        .unwrap();
    let made = f
        .state
        .storage
        .organizations()
        .create_invitation(&lullaby_storage::organizations::NewInvitation {
            organization_id: org_id,
            inviter_id: owner.id,
            identifier: format!("invitee-{}@example.invalid", Uuid::new_v4().simple()),
            kind: lullaby_common::InviteeKind::Email,
            role_ids: roles.iter().map(|r| r.id).collect(),
            ttl: Duration::days(7),
            invitee_user_id: None,
        })
        .await
        .unwrap();
    let lullaby_storage::organizations::InvitationCreate::Created(made) = made else {
        panic!("an invitation was made");
    };
    let html = f.page(&format!("/invite/{}", made.token)).await.text();
    let data = brand_data(&html);
    assert_eq!(data["app"]["organization_id"], org_id.to_string(), "{data}");
    assert_eq!(data["app"]["display_name"], "Initech");
    assert_eq!(data["app"]["colors"]["primary"], "#1d4ed8");
    let html = f.page("/invite/not-a-token").await.text();
    assert!(brand_data(&html)["app"].is_null());
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_page_language_comes_from_ui_locales_then_the_browser_and_words_never_cross_languages()
{
    let _g = LOCK.lock().await;
    let Some(f) = fx().await else { return };
    let res = f
        .proven(
            Method::PUT,
            "/admin/branding",
            Payload::Json(json!({ "settings": {}, "texts": {
                "en": { "sign_in.title": "Welcome to Acme" },
                "hi": { "sign_in.title": "Acme में स्वागत है" },
            } })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let page = |uri: &'static str, accept: Option<&'static str>| {
        let app = f.app.clone();
        async move {
            let mut b = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .header("x-real-ip", crate::test_http::own_ip());
            if let Some(a) = accept {
                b = b.header(header::ACCEPT_LANGUAGE, a);
            }
            send(&app, b.body(Body::empty()).unwrap()).await
        }
    };
    // Accept-Language picks Hindi: Hindi words only.
    let d = brand_data(
        &page("/universal-login", Some("hi-IN,en;q=0.5"))
            .await
            .text(),
    );
    assert_eq!(d["deployment"]["locale"], "hi");
    assert_eq!(d["deployment"]["texts"]["sign_in.title"], "Acme में स्वागत है");
    // ui_locales wins over the browser.
    let d = brand_data(
        &page("/universal-login?ui_locales=en", Some("hi"))
            .await
            .text(),
    );
    assert_eq!(d["deployment"]["locale"], "en");
    // Spanish is not offered: words an operator stored for it are never shown, and the page is English.
    let d = brand_data(
        &page("/universal-login?ui_locales=es", Some("es-MX"))
            .await
            .text(),
    );
    assert_eq!(d["deployment"]["locale"], "en");
    // A language Lullaby lacks in ui_locales falls through to the browser's.
    let d = brand_data(
        &page("/universal-login?ui_locales=fr", Some("hi"))
            .await
            .text(),
    );
    assert_eq!(d["deployment"]["locale"], "hi");
    // Nothing asked: the deployment default (English here).
    let d = brand_data(&page("/universal-login", None).await.text());
    assert_eq!(d["deployment"]["locale"], "en");
    assert_eq!(d["deployment"]["texts"]["sign_in.title"], "Welcome to Acme");
    // /branding answers the same way.
    let b = f.page("/branding?ui_locales=hi").await.json();
    assert_eq!(b["locale"], "hi");
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_contrast_gate_scales_and_css_contract_hold_on_save() {
    let _g = LOCK.lock().await;
    let Some(f) = fx().await else { return };

    // A page colour links can't be read on is refused, with the measured ratio and a colour that passes.
    let muddy = json!({ "settings": { "primary_color_dark": "#8fa2ff", "primary_color": "#8fa2ff", "background_color": "#9aa0b0" } });
    let res = f
        .admin(
            Method::POST,
            "/admin/branding/preview",
            Payload::Json(muddy.clone()),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let gate = res.json()["gate"].clone();
    let page = gate
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["field"] == "background_color")
        .cloned()
        .unwrap_or_else(|| panic!("{gate}"));
    let suggestion = page["suggestion"].as_str().unwrap().to_string();
    assert_eq!(
        f.page("/branding").await.json()["colors"]["primary"],
        "#2b3fd0",
        "a preview saves nothing"
    );
    let res = f
        .proven(Method::PUT, "/admin/branding", Payload::Json(muddy))
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert_eq!(res.json()["error"], "contrast_too_low", "{}", res.text());

    // The suggestion passes; the saved layer keeps its scales, and the CSS of today is kept under contract 1.
    let fixed = json!({ "settings": {
        "primary_color": "#8fa2ff",
        "background_color": suggestion,
        "custom_css": ".sf__card { border-radius: 4px; }"
    } });
    let res = f
        .proven(Method::PUT, "/admin/branding", Payload::Json(fixed))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let view = res.json();
    assert_eq!(
        view["resolved"]["scales"]["light"]["accent"]["solid"][8],
        "#8fa2ff"
    );
    assert_eq!(
        view["css_warnings"][0]["replacement"], r#"[data-lx-part="card"]"#,
        "{view}"
    );
    let stored = f.state.storage.branding().deployment().await.unwrap();
    assert!(
        stored.settings.scales.is_some(),
        "the scales are kept with the layer"
    );
    assert_eq!(stored.settings.contract_version, Some(1));
    let css = f.page("/branding/custom.css").await.text();
    assert!(css.starts_with("@layer lullaby-tenant {"), "{css}");

    // CSS that keeps to the parts moves the layer to contract 2, which then refuses the old selectors.
    let parts =
        json!({ "settings": { "custom_css": "[data-lx-part=\"card\"] { border-radius: 4px; }" } });
    let res = f
        .proven(Method::PUT, "/admin/branding", Payload::Json(parts))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let stored = f.state.storage.branding().deployment().await.unwrap();
    assert_eq!(stored.settings.contract_version, Some(2));
    let old = json!({ "settings": { "custom_css": ".sf__card { border-radius: 4px; }" } });
    let res = f
        .proven(Method::PUT, "/admin/branding", Payload::Json(old))
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.text());
    assert!(
        res.json()["css_issues"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "{}",
        res.text()
    );
    f.done().await;
}
