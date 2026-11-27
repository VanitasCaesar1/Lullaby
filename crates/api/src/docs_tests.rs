//! The book in `docs/src`: every page is in `SUMMARY.md`, every relative link resolves, and the
//! developer guide keeps the sections callers depend on. Reads the files; needs no database.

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

/// Every page under `docs/src`, as paths relative to it.
fn book_pages() -> Vec<String> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                walk(&path, base, out);
            } else if path.extension().is_some_and(|e| e == "md") {
                let rel = path.strip_prefix(base).expect("under base");
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let base = docs_dir().join("src");
    let mut out = Vec::new();
    walk(&base, &base, &mut out);
    out.sort();
    out
}

/// Every relative link in the book points at a file that exists.
#[test]
fn book_links_resolve() {
    let base = docs_dir().join("src");
    for page in book_pages() {
        let path = base.join(&page);
        let text = read(&format!("src/{page}"));
        for link in relative_links(&text) {
            let target = path.parent().expect("parent").join(&link);
            assert!(
                target.exists(),
                "{page} links to {link}, which does not exist"
            );
        }
    }
}

/// `SUMMARY.md` lists every page, so none is left out of the built book.
#[test]
fn the_summary_lists_every_page() {
    let summary = read("src/SUMMARY.md");
    for page in book_pages() {
        if page == "SUMMARY.md" {
            continue;
        }
        assert!(
            summary.contains(&format!("](./{page})")),
            "SUMMARY.md does not list {page}"
        );
    }
}

/// The book reads as Lullaby's own product documentation: no history of the service it was
/// copied from, and no design documents left behind.
#[test]
fn the_docs_carry_no_history_of_another_product() {
    // The book, and the approved design docs in docs/designs (current behaviour lives in docs/src; a design doc says
    // what is being built and why).
    let designs = std::fs::read_dir(docs_dir().join("designs"))
        .map(|dir| {
            dir.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|name| name.ends_with(".md"))
                .map(|name| format!("designs/{name}"))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let pages = book_pages()
        .into_iter()
        .map(|page| format!("src/{page}"))
        .chain(designs);
    for page in pages {
        let text = read(&page).to_lowercase();
        // The names are split so that a search of the repository for them finds nothing.
        for word in [
            concat!("tre", "ato"),
            concat!("backend", "go"),
            concat!("dok", "ploy"),
        ] {
            assert!(!text.contains(word), "{page} mentions {word}");
        }
    }
}

#[test]
fn the_developer_guide_covers_the_developer_surface() {
    let guide = read("src/guides/developer-guide.md");
    for heading in [
        "## API keys and machine apps",
        "## Events API",
        "## Log streams",
        "## TypeScript client and OpenAPI",
    ] {
        assert!(
            guide.contains(heading),
            "developer-guide.md has no section {heading:?}"
        );
    }
    // The facts a caller needs from each section.
    for needle in [
        "lsk_",
        "lsm_",
        "/developer/v1/events",
        "/internal/events",
        "cursor_expired",
        "/openapi.json",
        "@lullaby/auth-client",
        "X-Lullaby-Client",
        "token_stale",
        "UPDATE_OPENAPI=1",
    ] {
        assert!(
            guide.contains(needle),
            "developer-guide.md never mentions {needle}"
        );
    }
}

#[test]
fn user_metadata_points_at_the_templates() {
    assert!(
        read("src/concepts/user-metadata.md").contains("](../guides/developer-guide.md"),
        "user-metadata.md does not link to the JWT templates in the developer guide"
    );
}

/// One version for the release: the workspace's (`CARGO_PKG_VERSION`) is also `web/package.json`'s
/// and its lockfile's, and `CHANGELOG.md` has a heading for it (`scripts/set-version.sh` moves
/// all of them).
#[test]
fn the_release_version_is_the_same_everywhere() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let version = env!("CARGO_PKG_VERSION");
    for file in ["web/package.json", "web/package-lock.json"] {
        let text =
            std::fs::read_to_string(root.join(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["version"], version, "{file}");
        if file.ends_with("lock.json") {
            assert_eq!(
                json["packages"][""]["version"], version,
                "{file} root package"
            );
        }
    }
    let changelog = std::fs::read_to_string(root.join("CHANGELOG.md")).unwrap();
    assert!(
        changelog
            .lines()
            .any(|l| l.starts_with(&format!("## {version} ")) || l == format!("## {version}")),
        "CHANGELOG.md has no '## {version}' heading"
    );
}
