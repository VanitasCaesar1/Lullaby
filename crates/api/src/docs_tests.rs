//! The Wave 4 documents (D1): the plan's status lines, the developer guide's sections and the
//! links between them. Reads the files in `docs/`; needs no database.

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

/// Every relative link of the three documents Wave 4 touches points at a file that exists.
#[test]
fn wave4_docs_links_resolve() {
    for name in ["PARITY_PLAN.md", "DEVELOPER_GUIDE.md", "USER_METADATA.md"] {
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
fn user_metadata_points_at_the_templates_and_the_plan_gives_each_item_a_status() {
    assert!(
        read("USER_METADATA.md").contains("](DEVELOPER_GUIDE.md"),
        "USER_METADATA.md does not link to the JWT templates in the developer guide"
    );
    let plan = read("PARITY_PLAN.md");
    let wave4 = plan
        .split("## Wave 4: tokens and developers")
        .nth(1)
        .and_then(|s| s.split("\n## ").next())
        .expect("PARITY_PLAN.md has a Wave 4 section");
    assert!(
        wave4.contains("**Status"),
        "the Wave 4 section has no status line"
    );
    for item in 1..=6 {
        assert!(
            wave4.contains(&format!("\n{item}. ")),
            "Wave 4 item {item} is missing"
        );
    }
    assert!(wave4.contains("](designs/tokens-developers-wave4.md)"));
    assert!(
        wave4.contains("checked live"),
        "the Wave 4 status must say whether anything was checked live"
    );
}
