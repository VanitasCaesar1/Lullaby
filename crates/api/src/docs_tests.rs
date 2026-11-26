//! The developer documents: the developer guide's sections and the links between the documents.
//! Reads the files in `docs/`; needs no database.

use std::path::{Path, PathBuf};

fn docs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs")
}

fn read(name: &str) -> String {
    std::fs::read_to_string(docs_dir().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The relative targets of the markdown links `[text](target)` in `text`, without any `#anchor`.
fn relative_links(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("](") {
        let after = &rest[i + 2..];
        let Some(end) = after.find(')') else { break };
        let target = after[..end].trim();
        let path = target.split('#').next().unwrap_or("");
        let external = path.contains("://") || path.starts_with("mailto:");
        if !path.is_empty() && !external && !path.contains(' ') {
            out.push(path.to_string());
        }
        rest = &after[end..];
    }
    out
}

/// Every relative link of the developer documents points at a file that exists.
#[test]
fn developer_docs_links_resolve() {
    for name in ["DEVELOPER_GUIDE.md", "USER_METADATA.md"] {
        let base = docs_dir().join(name);
        for link in relative_links(&read(name)) {
            let target = base.parent().unwrap().join(&link);
            assert!(
                target.exists(),
                "{name} links to {link}, which does not exist"
            );
        }
    }
}

#[test]
fn the_developer_guide_covers_the_wave4_surface() {
    let guide = read("DEVELOPER_GUIDE.md");
    for heading in [
        "## API keys and machine apps",
        "## Events API",
        "## Log streams",
        "## TypeScript client and OpenAPI",
    ] {
        assert!(
            guide.contains(heading),
            "DEVELOPER_GUIDE.md has no section {heading:?}"
        );
    }
    // The design is the long form; the guide points at it.
    assert!(guide.contains("](designs/tokens-developers-wave4.md)"));
    // The facts a caller needs from each section.
    for needle in [
        "tsk_",
        "tsm_",
        "/developer/v1/events",
        "/internal/events",
        "cursor_expired",
        "/openapi.json",
        "@treato-private-limited/auth-client",
        "X-Treato-Client",
        "token_stale",
        "UPDATE_OPENAPI=1",
    ] {
        assert!(
            guide.contains(needle),
            "DEVELOPER_GUIDE.md never mentions {needle}"
        );
    }
}

#[test]
fn user_metadata_points_at_the_templates() {
    assert!(
        read("USER_METADATA.md").contains("](DEVELOPER_GUIDE.md"),
        "USER_METADATA.md does not link to the JWT templates in the developer guide"
    );
}
