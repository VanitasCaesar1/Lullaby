//! The static files the router serves: `/fonts/*` is cached for a year as immutable (the font files carry their
//! content hash in the name), a missing font is a 404 that is never cached, and every other path keeps the
//! `no-store` that `security_headers` gives every response without a `public` `Cache-Control`. No database is needed.

use axum::http::{header, Method, StatusCode};

use crate::test_support::{request, test_state};

/// A throwaway static directory: an `index.html`, one font, one script. Removed when dropped.
struct StaticDir(std::path::PathBuf);

impl StaticDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("lullaby-static-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("fonts")).unwrap();
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        std::fs::write(dir.join("index.html"), "<!doctype html><title>x</title>").unwrap();
        std::fs::write(dir.join("fonts/face.0123abcd.woff2"), b"wOF2").unwrap();
        std::fs::write(dir.join("assets/app.js"), "export {}").unwrap();
        Self(dir)
    }
}

impl Drop for StaticDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn header_of(res: &crate::test_support::TestResponse, name: header::HeaderName) -> String {
    res.headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

#[tokio::test]
async fn fonts_are_cached_for_a_year_and_nothing_else_is() {
    let dir = StaticDir::new();
    let app = crate::routes::build_app(test_state().await, &dir.0).await;

    let font = request(&app, Method::GET, "/fonts/face.0123abcd.woff2").await;
    assert_eq!(font.status, StatusCode::OK);
    assert_eq!(font.body, b"wOF2");
    assert_eq!(
        header_of(&font, header::CACHE_CONTROL),
        "public, max-age=31536000, immutable"
    );
    // The other security headers are still there.
    assert_eq!(header_of(&font, header::X_CONTENT_TYPE_OPTIONS), "nosniff");

    // A missing font is a 404 (not the app's index page) and is not cached.
    let missing = request(&app, Method::GET, "/fonts/nope.woff2").await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert!(
        header_of(&missing, header::CACHE_CONTROL).contains("no-store"),
        "{:?}",
        missing.headers
    );
    let folder = request(&app, Method::GET, "/fonts/").await;
    assert_eq!(folder.status, StatusCode::NOT_FOUND);

    // Another static file, and the app's page, keep `no-store`.
    for path in ["/assets/app.js", "/universal-login"] {
        let res = request(&app, Method::GET, path).await;
        assert_eq!(res.status, StatusCode::OK, "{path}");
        assert!(
            header_of(&res, header::CACHE_CONTROL).contains("no-store"),
            "{path}: {:?}",
            res.headers
        );
    }
}
