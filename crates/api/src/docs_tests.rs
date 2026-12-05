//! The documentation in `site/content/docs` (the website's MDX pages): every page is in its folder's
//! `meta.json`, every relative link resolves, and the developer guide keeps the sections callers depend
//! on. Reads the files; needs no database. Whether each page compiles as MDX is the site build's check
//! (`cd site && npm run build`).

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn docs_dir() -> PathBuf {
    repo_root().join("site/content/docs")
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

/// Every page under `site/content/docs`, as paths relative to it.
fn book_pages() -> Vec<String> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                walk(&path, base, out);
            } else if path.extension().is_some_and(|e| e == "mdx" || e == "md") {
                let rel = path.strip_prefix(base).expect("under base");
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let base = docs_dir();
    let mut out = Vec::new();
    walk(&base, &base, &mut out);
    out.sort();
    out
}

/// The `pages` list of a folder's `meta.json`.
fn meta_pages(folder: &Path) -> Vec<String> {
    let path = folder.join("meta.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let json: serde_json::Value = serde_json::from_str(&text).expect("meta.json parses");
    json["pages"]
        .as_array()
        .unwrap_or_else(|| panic!("{} has no pages list", path.display()))
        .iter()
        .map(|p| p.as_str().expect("a page is a string").to_string())
        .collect()
}

/// Every relative link in the book points at a file that exists.
#[test]
fn book_links_resolve() {
    let base = docs_dir();
    for page in book_pages() {
        let path = base.join(&page);
        let text = read(&page);
        for link in relative_links(&text) {
            let target = path.parent().expect("parent").join(&link);
            assert!(
                target.exists(),
                "{page} links to {link}, which does not exist"
            );
        }
    }
}

/// Every page is a `.mdx` file listed in its folder's `meta.json`, and the root `meta.json` takes in
/// every folder (`...folder`), so none is left out of the sidebar, llms.txt or the search index.
#[test]
fn every_page_is_in_the_sidebar() {
    let base = docs_dir();
    let root = meta_pages(&base);
    for page in book_pages() {
        assert!(page.ends_with(".mdx"), "{page}: pages are .mdx files");
        let path = Path::new(&page);
        let stem = path.file_stem().expect("a file name").to_string_lossy();
        let folder = path
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let listed = meta_pages(&base.join(&folder));
        assert!(
            listed.iter().any(|p| *p == stem),
            "{folder}/meta.json does not list {stem}"
        );
        if !folder.is_empty() {
            assert!(
                root.iter()
                    .any(|p| *p == format!("...{folder}") || *p == folder),
                "the root meta.json does not take in {folder}/"
            );
        }
    }
}

/// The OpenFGA page shows the model operators load, and it is the file in `deploy/openfga/`.
#[test]
fn the_openfga_page_shows_the_model_file() {
    let model = std::fs::read_to_string(repo_root().join("deploy/openfga/model.fga"))
        .expect("deploy/openfga/model.fga");
    let page = read("operations/openfga.mdx");
    assert!(
        page.contains(&format!("```text\n{}\n```", model.trim_end())),
        "operations/openfga.mdx does not show deploy/openfga/model.fga as it is"
    )
}

/// The book reads as Lullaby's own product documentation: no history of the service it was
/// copied from, and no design documents left behind.
#[test]
fn the_docs_carry_no_history_of_another_product() {
    // The documentation, and the approved design docs in docs/designs (current behaviour lives in the documentation;
    // a design doc says what is being built and why).
    let designs_dir = repo_root().join("docs/designs");
    let designs = std::fs::read_dir(&designs_dir)
        .map(|dir| {
            dir.filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|name| name.ends_with(".md"))
                .map(|name| designs_dir.join(name))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let pages = book_pages()
        .into_iter()
        .map(|page| docs_dir().join(page))
        .chain(designs);
    for path in pages {
        let page = path.display().to_string();
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{page}: {e}"))
            .to_lowercase();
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
    let guide = read("guides/developer-guide.mdx");
    for heading in [
        "## API keys and machine apps",
        "## Events API",
        "## Log streams",
        "## TypeScript client and OpenAPI",
    ] {
        assert!(
            guide.contains(heading),
            "developer-guide.mdx has no section {heading:?}"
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
            "developer-guide.mdx never mentions {needle}"
        );
    }
}

#[test]
fn user_metadata_points_at_the_templates() {
    assert!(
        read("concepts/user-metadata.mdx").contains("](../guides/developer-guide.mdx"),
        "user-metadata.mdx does not link to the JWT templates in the developer guide"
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

// ── The error reference ─────────────────────────────────────────────────────────

use crate::error_code::{Audience, ErrorCode};

fn audience_name(audience: Audience) -> &'static str {
    match audience {
        Audience::Hosted => "hosted",
        Audience::Account => "account",
        Audience::Admin => "admin",
        Audience::Reserved => "reserved",
    }
}

/// Text for an MDX table cell: a pipe is escaped for the table, and `<`, `{` and `}` outside code are
/// escaped so MDX reads them as text.
fn table_cell(text: &str) -> String {
    let mut out = String::new();
    for (i, part) in text.split('`').enumerate() {
        if i > 0 {
            out.push('`');
        }
        if i % 2 == 1 {
            out.push_str(part);
        } else {
            out.push_str(
                &part
                    .replace('<', "&lt;")
                    .replace('{', "\\{")
                    .replace('}', "\\}"),
            );
        }
    }
    out.replace('|', "\\|")
}

/// The codes in code order.
fn sorted_codes() -> Vec<ErrorCode> {
    let mut codes = ErrorCode::ALL.to_vec();
    codes.sort_by_key(|c| c.as_str());
    codes
}

/// `site/content/docs/reference/errors.mdx`, rendered from `ErrorCode::ALL` (`error_code.rs`): the shape,
/// `retry_after`, the exceptions, then one row per code, with the reserved codes listed apart.
fn render_errors_md() -> String {
    let codes = sorted_codes();
    let mut out = String::new();
    out.push_str(
        "---\n\
         title: \"Error codes\"\n\
         description: \"Every error code Lullaby answers with: its HTTP status, who reads it and what \
         it means.\"\n\
         ---\n\n\
         {/* Generated from `ErrorCode` in crates/api/src/error_code.rs by the test \
         `the_error_reference_is_generated` in crates/api/src/docs_tests.rs. Do not edit by \
         hand: change the code list, then run `UPDATE_DOCS=1 cargo test -p lullaby-api \
         the_error_reference_is_generated`. */}\n\n",
    );
    out.push_str(
        "## The shape\n\n\
         Every route answers every error in one shape:\n\n\
         ```json\n\
         { \"error\": \"account_locked\", \"message\": \"This account is locked for 120 seconds.\", \"retry_after\": 120 }\n\
         ```\n\n\
         - `error` is a stable code from the table below. Its meaning never changes, and its HTTP status is fixed by \
         the code. Branch on it.\n\
         - `message` is English, for logs and developers. Never branch on it, and don't show it to people.\n\
         - `retry_after` appears only on the codes listed next.\n\n\
         See [Response formats](./responses.mdx) for what the shape covers.\n\n",
    );
    out.push_str(
        "## `retry_after`\n\n\
         These codes carry `retry_after` (seconds) in the body, together with the `Retry-After` header:\n\n",
    );
    for code in codes.iter().filter(|c| c.carries_retry_after()) {
        out.push_str(&format!("- `{}`\n", code.as_str()));
    }
    out.push_str(
        "\nThe throttles are described in [Rate limiting](../operations/rate-limiting.mdx).\n\n\
         ## Exceptions\n\n\
         Three surfaces keep their own shape:\n\n\
         - OAuth endpoints (`/token`, `/par`, introspection, revocation, dynamic registration) answer RFC 6749's \
         `{\"error\": \"...\", \"error_description\": \"...\"}`.\n\
         - SCIM (`/scim/v2/*`) answers RFC 7644's error shape.\n\
         - `/v1/security/*` answers a nested `{\"error\": {\"code\": \"...\", \"message\": \"...\"}}`.\n\n\
         ## Codes\n\n\
         The audience says who reads the code: `hosted` is the sign-in pages and `account` the signed-in account \
         pages (both have text in every language the web app ships), `admin` the console and the management API \
         (English only).\n\n\
         | Code | Status | Audience | Meaning |\n\
         |---|---|---|---|\n",
    );
    for code in codes.iter().filter(|c| c.audience() != Audience::Reserved) {
        out.push_str(&format!(
            "| `{}` | {} | {} | {} |\n",
            code.as_str(),
            code.status().as_u16(),
            audience_name(code.audience()),
            table_cell(code.meaning()),
        ));
    }
    out.push_str(
        "\n## Reserved codes\n\n\
         These are sent only by the layer that answers a request no handler took (a bodiless refusal), or only in \
         an OAuth redirect to the app. A handler never sends them in a JSON body.\n\n\
         | Code | Status | Meaning |\n\
         |---|---|---|\n",
    );
    for code in codes.iter().filter(|c| c.audience() == Audience::Reserved) {
        out.push_str(&format!(
            "| `{}` | {} | {} |\n",
            code.as_str(),
            code.status().as_u16(),
            table_cell(code.meaning()),
        ));
    }
    out
}

/// `contracts/errors.json`: `code`, `status` and `audience` of every code, in code order, one
/// code per line so that a change is a one-line diff.
fn render_errors_json() -> String {
    let rows: Vec<String> = sorted_codes()
        .into_iter()
        .map(|c| {
            format!(
                "  {{\"code\": \"{}\", \"status\": {}, \"audience\": \"{}\"}}",
                c.as_str(),
                c.status().as_u16(),
                audience_name(c.audience()),
            )
        })
        .collect();
    format!("[\n{}\n]\n", rows.join(",\n"))
}

/// The committed error reference and `contracts/errors.json` are what `ErrorCode::ALL` renders
/// (`UPDATE_DOCS=1` rewrites both). The JSON lives in `contracts/` because the Docker web stage
/// copies that directory and not `site/`.
#[test]
fn the_error_reference_is_generated() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let files = [
        (
            root.join("site/content/docs/reference/errors.mdx"),
            render_errors_md(),
        ),
        (root.join("contracts/errors.json"), render_errors_json()),
    ];
    if std::env::var_os("UPDATE_DOCS").is_some() {
        for (path, text) in &files {
            std::fs::create_dir_all(path.parent().expect("parent")).expect("create the directory");
            std::fs::write(path, text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        }
        return;
    }
    for (path, text) in &files {
        let committed = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("{}: {e} (UPDATE_DOCS=1 writes it)", path.display()));
        assert!(
            committed == *text,
            "{} is not what ErrorCode::ALL renders: run `UPDATE_DOCS=1 cargo test -p lullaby-api \
             the_error_reference_is_generated` and review the diff",
            path.display()
        );
    }
}

/// `compatibility.md` has a section for every file and directory in `contracts/`, headed by its
/// name in backticks (`### `hook-events.txt``; a directory ends in a slash). A new list without
/// its section fails here.
#[test]
fn the_compatibility_page_has_a_section_for_every_contract_file() {
    let page = read("reference/compatibility.mdx");
    let headings: Vec<&str> = page.lines().filter(|l| l.starts_with('#')).collect();
    let contracts = repo_root().join("contracts");
    // `README.md` is the registry's own page and `lifecycle.mjs` its shared checker.
    let not_a_list = ["README.md", "lifecycle.mjs"];
    let mut missing = Vec::new();
    for entry in std::fs::read_dir(&contracts).expect("contracts/") {
        let entry = entry.expect("dir entry");
        let mut name = entry.file_name().to_string_lossy().into_owned();
        if not_a_list.contains(&name.as_str()) {
            continue;
        }
        if entry.path().is_dir() {
            name.push('/');
        }
        let wanted = format!("`{name}`");
        if !headings.iter().any(|h| h.contains(&wanted)) {
            missing.push(name);
        }
    }
    assert!(
        missing.is_empty(),
        "site/content/docs/reference/compatibility.mdx has no section (a heading with the name in backticks) for: {}",
        missing.join(", ")
    );
}
