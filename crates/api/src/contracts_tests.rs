//! The contract registry (`docs/designs/flows-and-contracts.md` §4): the lists in `contracts/`
//! that Rust owns are generated from their typed sources and compared with the committed files.
//!
//! - A name added in the code but missing from its file fails with "add it (`UPDATE_CONTRACTS=1`)",
//!   so every addition is a reviewed diff. The same goes for a changed attribute.
//! - A name in the file but gone from the code fails unless `deprecations.toml` allows the removal
//!   (§4.3): the entry exists, the workspace version has reached `removed_in`, and from 1.0 at least
//!   90 days have passed since `deprecated_on`.
//! - `deprecations.toml` itself is parsed and validated.
//! - The test writes `target/oasdiff-ignore.txt` from `deprecations.toml` for the CI `oasdiff` job.
//!
//! Every list but `metrics.txt` is read from constants and needs no database. `metrics.txt` is
//! read from a rendered `/metrics`, so it is checked only where a test database is set (as every
//! database-backed test is), and `UPDATE_CONTRACTS=1` for it needs one.
//!
//! The lists owned by the web (`tokens.txt`, `hosted-pages.txt`'s reader) and by auth-client
//! (`auth-client.txt`) are checked by `web/scripts/export-contracts.mjs`, `web/src/lib/pages.test.ts`
//! and `packages/auth-client/scripts/check-dist.mjs`, with the same rules (`contracts/lifecycle.mjs`).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chrono::{Duration, NaiveDate, Utc};
use lullaby_common::branding::css::{PAGES, PARTS, STATES, VARIANTS};
use lullaby_common::webhook::HookEvent;
use serde::Deserialize;

use crate::brand_page::HOSTED_PAGES;
use crate::handlers::authorize::AUTHORIZE_PARAMS;

/// Every surface a `deprecations.toml` entry may name: the lists of §4.1 (both tables), HTTP
/// operations and error codes.
const SURFACES: &[&str] = &[
    "authorize-params",
    "hook-events",
    "css",
    "tokens",
    "auth-client",
    "metrics",
    "hosted-pages",
    "openapi",
    "errors",
    "webhooks",
    "config",
    "headers",
    "oidc",
    "branding",
];

/// Days between `deprecated_on` and a removal, from 1.0 (one quarter).
const MIN_DEPRECATION_DAYS: i64 = 90;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn contracts_dir() -> PathBuf {
    workspace_root().join("contracts")
}

fn updating() -> bool {
    std::env::var_os("UPDATE_CONTRACTS").is_some()
}

// ── Versions and deprecations ───────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Version(u64, u64, u64);

impl Version {
    fn parse(text: &str) -> Result<Version, String> {
        let parts: Vec<&str> = text.split('.').collect();
        let [major, minor, patch] = parts.as_slice() else {
            return Err(format!("{text:?} is not a version (major.minor.patch)"));
        };
        let number = |s: &str| {
            s.parse::<u64>()
                .map_err(|_| format!("{text:?} is not a version (major.minor.patch)"))
        };
        Ok(Version(number(major)?, number(minor)?, number(patch)?))
    }
}

/// One entry of `deprecations.toml` (the fields of §4.3).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Deprecation {
    surface: String,
    name: String,
    /// Required (§4.3) and for people: the checks do not read it.
    #[allow(dead_code)]
    replacement: String,
    deprecated_in: String,
    deprecated_on: String,
    removed_in: String,
    reason: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeprecationFile {
    #[serde(default)]
    deprecation: Vec<Deprecation>,
}

fn workspace_version() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("the workspace version is major.minor.patch")
}

/// The entries of a `deprecations.toml` text, or every reason it is not valid.
fn parse_deprecations(text: &str) -> Result<Vec<Deprecation>, Vec<String>> {
    let file: DeprecationFile = toml::from_str(text).map_err(|e| vec![e.to_string()])?;
    let mut problems = Vec::new();
    for d in &file.deprecation {
        let who = format!("deprecation {} {:?}", d.surface, d.name);
        if !SURFACES.contains(&d.surface.as_str()) {
            problems.push(format!(
                "{who}: unknown surface (one of {})",
                SURFACES.join(", ")
            ));
        }
        for (field, value) in [("name", &d.name), ("reason", &d.reason)] {
            if value.trim().is_empty() {
                problems.push(format!("{who}: {field} is empty"));
            }
        }
        let deprecated_in = Version::parse(&d.deprecated_in);
        let removed_in = Version::parse(&d.removed_in);
        for (field, parsed) in [
            ("deprecated_in", &deprecated_in),
            ("removed_in", &removed_in),
        ] {
            if let Err(e) = parsed {
                problems.push(format!("{who}: {field}: {e}"));
            }
        }
        if let (Ok(a), Ok(b)) = (&deprecated_in, &removed_in) {
            if b <= a {
                problems.push(format!("{who}: removed_in must come after deprecated_in"));
            }
        }
        if NaiveDate::parse_from_str(&d.deprecated_on, "%Y-%m-%d").is_err() {
            problems.push(format!(
                "{who}: deprecated_on {:?} is not a date (YYYY-MM-DD)",
                d.deprecated_on
            ));
        }
    }
    if problems.is_empty() {
        Ok(file.deprecation)
    } else {
        Err(problems)
    }
}

fn load_deprecations() -> Vec<Deprecation> {
    let path = contracts_dir().join("deprecations.toml");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    parse_deprecations(&text).unwrap_or_else(|problems| {
        panic!(
            "contracts/deprecations.toml is not valid:\n  {}",
            problems.join("\n  ")
        )
    })
}

/// Whether the removal of what `d` deprecated is allowed now (§4.3): the workspace version has
/// reached `removed_in`, and from 1.0 at least 90 days have passed since `deprecated_on`.
fn removal_allowed(d: &Deprecation, version: &Version, today: NaiveDate) -> Result<(), String> {
    let removed_in = Version::parse(&d.removed_in)?;
    if *version < removed_in {
        return Err(format!(
            "{} {:?} may only be removed in {} (the workspace is at {}.{}.{})",
            d.surface, d.name, d.removed_in, version.0, version.1, version.2
        ));
    }
    if version.0 >= 1 {
        let on = NaiveDate::parse_from_str(&d.deprecated_on, "%Y-%m-%d")
            .map_err(|e| format!("deprecated_on: {e}"))?;
        if today < on + Duration::days(MIN_DEPRECATION_DAYS) {
            return Err(format!(
                "{} {:?} was deprecated on {} and may not be removed for {MIN_DEPRECATION_DAYS} \
                 days (before {})",
                d.surface,
                d.name,
                d.deprecated_on,
                on + Duration::days(MIN_DEPRECATION_DAYS)
            ));
        }
    }
    Ok(())
}

// ── The list format (§4.1) ──────────────────────────────────────────────────────

/// One line per entry, `name<TAB>attributes` (the tab and attributes may be left out), sorted by
/// name, no name twice; `#` starts a comment line.
fn parse_list(text: &str) -> Result<BTreeMap<String, String>, Vec<String>> {
    let mut entries = BTreeMap::new();
    let mut problems = Vec::new();
    let mut previous: Option<String> = None;
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, attributes) = line.split_once('\t').unwrap_or((line, ""));
        if name.is_empty() || name != name.trim() || attributes != attributes.trim() {
            problems.push(format!("line {n}: stray whitespace or an empty name"));
            continue;
        }
        if let Some(prev) = &previous {
            if name <= prev.as_str() {
                problems.push(format!(
                    "line {n}: {name:?} is not after {prev:?} (sorted, no name twice)"
                ));
            }
        }
        previous = Some(name.to_string());
        entries.insert(name.to_string(), attributes.to_string());
    }
    if problems.is_empty() {
        Ok(entries)
    } else {
        Err(problems)
    }
}

fn render_list(header: &str, entries: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    for line in header.lines() {
        out.push_str("# ");
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("# One entry per line: name<TAB>attributes, sorted. Written by `UPDATE_CONTRACTS=1`; see README.md.\n");
    for (name, attributes) in entries {
        out.push_str(name);
        if !attributes.is_empty() {
            out.push('\t');
            out.push_str(attributes);
        }
        out.push('\n');
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
enum Finding {
    /// In the code, not in the file, or with other attributes: `UPDATE_CONTRACTS=1` fixes it.
    NeedsUpdate(String),
    /// In the file, gone from the code, and the lifecycle allows it: `UPDATE_CONTRACTS=1` drops it.
    RemovalAllowed(String),
    /// Not allowed: no `UPDATE_CONTRACTS` makes it right.
    Refused(String),
}

impl Finding {
    fn message(&self) -> &str {
        match self {
            Finding::NeedsUpdate(m) | Finding::RemovalAllowed(m) | Finding::Refused(m) => m,
        }
    }
}

/// What differs between the committed file `committed` of `surface` and the code's `code`.
fn compare(
    surface: &str,
    committed: &str,
    code: &BTreeMap<String, String>,
    deprecations: &[Deprecation],
    version: &Version,
    today: NaiveDate,
) -> Vec<Finding> {
    let file = match parse_list(committed) {
        Ok(file) => file,
        Err(problems) => {
            return problems
                .into_iter()
                .map(|p| Finding::Refused(format!("contracts/{surface}.txt: {p}")))
                .collect()
        }
    };
    let mut findings = Vec::new();
    for (name, attributes) in code {
        match file.get(name) {
            None => findings.push(Finding::NeedsUpdate(format!(
                "{name:?} is in the code but not in contracts/{surface}.txt: add it \
                 (`UPDATE_CONTRACTS=1`)"
            ))),
            Some(listed) if listed != attributes => findings.push(Finding::NeedsUpdate(format!(
                "{name:?} is {attributes:?} in the code but {listed:?} in contracts/{surface}.txt: \
                 update it (`UPDATE_CONTRACTS=1`)"
            ))),
            Some(_) => {}
        }
    }
    for name in file.keys().filter(|n| !code.contains_key(*n)) {
        let entry = deprecations
            .iter()
            .find(|d| d.surface == surface && d.name == *name);
        findings.push(match entry {
            None => Finding::Refused(format!(
                "{name:?} is in contracts/{surface}.txt but gone from the code: a public name is \
                 removed only after a deprecations.toml entry (surface {surface:?}, name {name:?})"
            )),
            Some(d) => match removal_allowed(d, version, today) {
                Ok(()) => Finding::RemovalAllowed(format!(
                    "{name:?} is gone from the code and its removal is allowed: drop it from \
                     contracts/{surface}.txt (`UPDATE_CONTRACTS=1`)"
                )),
                Err(e) => Finding::Refused(format!("{e}: restore {name:?} in the code")),
            },
        });
    }
    findings
}

/// Check (or, with `UPDATE_CONTRACTS=1`, write) `contracts/<surface>.txt` against `code`.
fn check_surface(surface: &str, header: &str, code: &BTreeMap<String, String>) {
    let path = contracts_dir().join(format!("{surface}.txt"));
    let deprecations = load_deprecations();
    let version = workspace_version();
    let today = Utc::now().date_naive();
    if updating() {
        let committed = std::fs::read_to_string(&path).unwrap_or_default();
        let findings = compare(surface, &committed, code, &deprecations, &version, today);
        let refused: Vec<&str> = findings
            .iter()
            .filter(|f| matches!(f, Finding::Refused(_)))
            .map(Finding::message)
            .collect();
        assert!(
            refused.is_empty(),
            "contracts/{surface}.txt cannot be updated:\n  {}",
            refused.join("\n  ")
        );
        std::fs::create_dir_all(contracts_dir()).expect("create contracts/");
        std::fs::write(&path, render_list(header, code))
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        return;
    }
    let committed = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (`UPDATE_CONTRACTS=1` writes it)", path.display()));
    let findings = compare(surface, &committed, code, &deprecations, &version, today);
    assert!(
        findings.is_empty(),
        "contracts/{surface}.txt and the code disagree:\n  {}",
        findings
            .iter()
            .map(Finding::message)
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

fn entries(pairs: impl IntoIterator<Item = (String, String)>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (name, attributes) in pairs {
        assert!(
            map.insert(name.clone(), attributes).is_none(),
            "{name:?} is listed twice in the code"
        );
    }
    map
}

// ── The lists ───────────────────────────────────────────────────────────────────

#[test]
fn authorize_params_match_their_file() {
    let code = entries(
        AUTHORIZE_PARAMS
            .iter()
            .map(|(name, status)| (name.to_string(), status.as_str().to_string())),
    );
    check_surface(
        "authorize-params",
        "The parameters of /authorize and what each does (docs/designs/flows-and-contracts.md §2).\n\
         Exported from AUTHORIZE_PARAMS in crates/api/src/handlers/authorize.rs.",
        &code,
    );
}

#[test]
fn hook_events_match_their_file() {
    let code = entries(
        HookEvent::ALL
            .iter()
            .map(|e| (e.as_str().to_string(), String::new())),
    );
    check_surface(
        "hook-events",
        "Webhook event names. Exported from HookEvent::ALL in crates/common/src/webhook.rs.",
        &code,
    );
}

#[test]
fn css_names_match_their_file() {
    let code = entries(
        [
            ("part", PARTS),
            ("state", STATES),
            ("variant", VARIANTS),
            ("page", PAGES),
        ]
        .into_iter()
        .flat_map(|(kind, names)| {
            names
                .iter()
                .map(move |name| (format!("{kind}:{name}"), String::new()))
        }),
    );
    check_surface(
        "css",
        "The names custom CSS may use: data-lx-part, data-lx-state, data-lx-variant and data-lx-page,\n\
         written part:<name>, state:<name>, variant:<name> and page:<id>.\n\
         Exported from PARTS, STATES, VARIANTS and PAGES in crates/common/src/branding/css.rs.",
        &code,
    );
}

#[test]
fn hosted_pages_match_their_file() {
    let code = entries(HOSTED_PAGES.iter().map(|(path, how, label)| {
        (
            path.to_string(),
            format!("match={} label={label}", how.as_str()),
        )
    }));
    check_surface(
        "hosted-pages",
        "The paths of the app that name their page in the tab title, how each is matched (exact, or\n\
         prefix: the path and everything under it) and the title's words.\n\
         Exported from HOSTED_PAGES in crates/api/src/brand_page.rs; web/src/lib/pages.test.ts checks\n\
         pageLabelOf against this file.",
        &code,
    );
}

// ── metrics.txt ─────────────────────────────────────────────────────────────────

/// Series that `/metrics` draws only when it has samples, so an empty database does not render
/// them: (name, attributes). They are listed here so the file holds them; a render that does show
/// one must agree.
const CONDITIONAL_METRICS: &[(&str, &str)] = &[
    (
        "lullaby_login_failures_by_reason_24h",
        "type=gauge labels=reason",
    ),
    ("lullaby_logins_by_app_24h", "type=gauge labels=app"),
    ("lullaby_logins_by_method_24h", "type=gauge labels=method"),
];

/// The metric names, types and label names of a Prometheus text rendering:
/// `name -> "type=<type> labels=<a,b>"` (`labels=` is left out for a metric with none).
fn metrics_from_text(text: &str) -> BTreeMap<String, String> {
    let mut types: BTreeMap<String, String> = BTreeMap::new();
    let mut labels: BTreeMap<String, std::collections::BTreeSet<String>> = BTreeMap::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            if let Some((name, kind)) = rest.split_once(' ') {
                types.insert(name.to_string(), kind.trim().to_string());
            }
        } else if !line.starts_with('#') && !line.trim().is_empty() {
            let name_end = line.find(['{', ' ']).unwrap_or(line.len());
            let set = labels.entry(line[..name_end].to_string()).or_default();
            if let Some(inner) = line[name_end..]
                .strip_prefix('{')
                .and_then(|r| r.split_once('}').map(|(inner, _)| inner))
            {
                for pair in inner.split(',') {
                    if let Some((key, _)) = pair.split_once('=') {
                        set.insert(key.trim().to_string());
                    }
                }
            }
        }
    }
    types
        .into_iter()
        .map(|(name, kind)| {
            let keys: Vec<String> = labels
                .get(&name)
                .map(|s| s.iter().cloned().collect())
                .unwrap_or_default();
            let mut attributes = format!("type={kind}");
            if !keys.is_empty() {
                attributes.push_str(&format!(" labels={}", keys.join(",")));
            }
            (name, attributes)
        })
        .collect()
}

/// `metrics.txt` from a rendered `/metrics`. Needs the test database (skipped without one, like
/// every database-backed test; `LULLABY_REQUIRE_DB=1` makes that a failure).
#[tokio::test(flavor = "multi_thread")]
async fn metrics_match_their_file() {
    use crate::handlers::sign_in_experience::tests::{authed, user_with_token};
    use crate::test_support::{app_for, test_database_url, test_state};
    use axum::http::{Method, StatusCode};
    use lullaby_common::UserRole;

    if test_database_url().is_none() {
        assert!(
            !updating(),
            "UPDATE_CONTRACTS=1 needs LULLABY_TEST_DATABASE_URL to render /metrics"
        );
        return;
    }
    // A capped SSO start makes its (process-local) counter appear in the render.
    crate::handlers::metrics::count_sso_start_capped(uuid::Uuid::new_v4());
    // So do the sign-in counters, once something was counted.
    crate::sign_in_counters::count_request("/login", "ok", "none");
    crate::sign_in_counters::count_sign_in("/login", "none");
    let state = test_state().await;
    let app = app_for(state.clone()).await;
    let (admin, token) = user_with_token(&state, UserRole::SuperAdmin).await;
    let res = authed(&app, Method::GET, "/metrics", &token, None).await;
    let _ = state.storage.users().delete(admin.id).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());

    let mut code = metrics_from_text(&res.text());
    for (name, attributes) in CONDITIONAL_METRICS {
        match code.get(*name) {
            Some(rendered) => assert_eq!(
                rendered, attributes,
                "{name} renders differently from CONDITIONAL_METRICS"
            ),
            None => {
                code.insert(name.to_string(), attributes.to_string());
            }
        }
    }
    check_surface(
        "metrics",
        "Prometheus metric names, their type and label names, read from a rendered /metrics\n\
         (crates/api/src/handlers/metrics.rs, crates/api/src/scim/metrics.rs).",
        &code,
    );
}

#[test]
fn metric_text_is_read_into_names_types_and_labels() {
    let text = "# HELP a_total x\n# TYPE a_total counter\na_total{org=\"1\",kind=\"b\"} 3\n\
                a_total{org=\"2\",kind=\"c\"} 1\n\n# HELP up x\n# TYPE up gauge\nup 1\n";
    let map = metrics_from_text(text);
    assert_eq!(map["a_total"], "type=counter labels=kind,org");
    assert_eq!(map["up"], "type=gauge");
}

// ── deprecations.toml ───────────────────────────────────────────────────────────

#[test]
fn deprecations_toml_is_valid() {
    load_deprecations();
}

fn entry(surface: &str, name: &str, removed_in: &str, on: &str) -> Deprecation {
    Deprecation {
        surface: surface.to_string(),
        name: name.to_string(),
        replacement: "x".to_string(),
        deprecated_in: "0.1.0".to_string(),
        deprecated_on: on.to_string(),
        removed_in: removed_in.to_string(),
        reason: "r".to_string(),
    }
}

fn date(text: &str) -> NaiveDate {
    NaiveDate::parse_from_str(text, "%Y-%m-%d").unwrap()
}

#[test]
fn a_deprecation_entry_is_checked_for_surface_versions_and_date() {
    let ok = r#"
[[deprecation]]
surface = "css"
name = "part:card-box"
replacement = "part:card"
deprecated_in = "0.2.0"
deprecated_on = "2026-12-01"
removed_in = "0.3.0"
reason = "merged into card"
"#;
    assert_eq!(parse_deprecations(ok).unwrap().len(), 1);
    assert_eq!(parse_deprecations("").unwrap().len(), 0);
    for (bad, why) in [
        (ok.replace("\"css\"", "\"cs\""), "unknown surface"),
        (ok.replace("\"0.3.0\"", "\"0.1.0\""), "must come after"),
        (ok.replace("\"0.3.0\"", "\"0.3\""), "not a version"),
        (ok.replace("2026-12-01", "1 Dec 2026"), "not a date"),
        (
            ok.replace("reason = \"merged into card\"\n", ""),
            "missing field",
        ),
        (format!("{ok}\nextra = 1\n"), "unknown field"),
    ] {
        let problems = parse_deprecations(&bad).unwrap_err().join("; ");
        assert!(problems.contains(why), "{why}: got {problems}");
    }
}

#[test]
fn removal_waits_for_the_release_and_from_1_0_for_90_days() {
    let d = entry("css", "part:x", "0.3.0", "2026-12-01");
    // Before 1.0 only the release counts.
    assert!(removal_allowed(&d, &Version(0, 2, 0), date("2027-06-01")).is_err());
    assert!(removal_allowed(&d, &Version(0, 3, 0), date("2026-12-02")).is_ok());
    // From 1.0 the 90 days count too.
    let d = entry("css", "part:x", "2.0.0", "2026-12-01");
    assert!(removal_allowed(&d, &Version(1, 9, 0), date("2027-06-01")).is_err());
    assert!(removal_allowed(&d, &Version(2, 0, 0), date("2027-02-28")).is_err());
    assert!(removal_allowed(&d, &Version(2, 0, 0), date("2027-03-01")).is_ok());
}

#[test]
fn a_name_added_or_removed_is_found_and_a_listed_deprecation_allows_the_removal() {
    let code = entries([("a".to_string(), "x".to_string())]);
    let v = Version(0, 3, 0);
    let today = date("2027-01-01");
    // Matches.
    assert!(compare("css", "# c\na\tx\n", &code, &[], &v, today).is_empty());
    // Added in the code.
    let found = compare("css", "# c\n", &code, &[], &v, today);
    assert!(
        matches!(&found[..], [Finding::NeedsUpdate(m)] if m.contains("add it (`UPDATE_CONTRACTS=1`)")),
        "{found:?}"
    );
    // An attribute changed.
    let found = compare("css", "a\ty\n", &code, &[], &v, today);
    assert!(matches!(&found[..], [Finding::NeedsUpdate(_)]), "{found:?}");
    // Gone from the code, with no entry.
    let found = compare("css", "a\tx\nb\n", &code, &[], &v, today);
    assert!(
        matches!(&found[..], [Finding::Refused(m)] if m.contains("deprecations.toml")),
        "{found:?}"
    );
    // Gone, with an entry that is not yet due.
    let due_later = [entry("css", "b", "0.4.0", "2026-12-01")];
    let found = compare("css", "a\tx\nb\n", &code, &due_later, &v, today);
    assert!(matches!(&found[..], [Finding::Refused(_)]), "{found:?}");
    // Gone, with an entry for another surface: still refused.
    let other = [entry("metrics", "b", "0.3.0", "2026-12-01")];
    let found = compare("css", "a\tx\nb\n", &code, &other, &v, today);
    assert!(matches!(&found[..], [Finding::Refused(_)]), "{found:?}");
    // Gone, with a due entry: allowed, and the file is to be updated.
    let due = [entry("css", "b", "0.3.0", "2026-12-01")];
    let found = compare("css", "a\tx\nb\n", &code, &due, &v, today);
    assert!(
        matches!(&found[..], [Finding::RemovalAllowed(_)]),
        "{found:?}"
    );
}

#[test]
fn a_malformed_list_is_refused() {
    let code = entries([]);
    for bad in ["b\na\n", "a\na\n", " a\n", "a\t x\n"] {
        let found = compare(
            "css",
            bad,
            &code,
            &[],
            &Version(0, 1, 0),
            date("2027-01-01"),
        );
        assert!(
            found.iter().any(|f| matches!(f, Finding::Refused(_))),
            "{bad:?}"
        );
    }
}

// ── The ignore file for oasdiff (item 22) ───────────────────────────────────────

/// Lines for `oasdiff breaking --err-ignore`: for each `openapi` entry, whose name is an
/// operation (`GET /path`), the two messages oasdiff gives for a removed operation or path; a
/// name with more words after the path is passed on as written (a specific change oasdiff
/// reports, such as `GET /path removed the optional property 'x' from the response ...`).
fn oasdiff_ignore(deprecations: &[Deprecation]) -> String {
    let mut out = String::new();
    for d in deprecations.iter().filter(|d| d.surface == "openapi") {
        let words = d.name.split_whitespace().count();
        if words > 2 {
            out.push_str(&format!("{}\n", d.name));
        } else {
            out.push_str(&format!("{} api removed without deprecation\n", d.name));
            out.push_str(&format!(
                "{} api path removed without deprecation\n",
                d.name
            ));
        }
    }
    out
}

#[test]
fn the_oasdiff_ignore_file_is_written_from_deprecations_toml() {
    let sample = [
        entry("openapi", "GET /old", "0.2.0", "2026-12-01"),
        entry("css", "part:x", "0.2.0", "2026-12-01"),
        entry(
            "openapi",
            "POST /a removed the optional property 'x' from the response",
            "0.2.0",
            "2026-12-01",
        ),
    ];
    assert_eq!(
        oasdiff_ignore(&sample),
        "GET /old api removed without deprecation\n\
         GET /old api path removed without deprecation\n\
         POST /a removed the optional property 'x' from the response\n"
    );
    assert_eq!(oasdiff_ignore(&[]), "");

    // The CI `oasdiff` job reads this file (an empty file ignores nothing).
    let target = workspace_root().join("target");
    std::fs::create_dir_all(&target).expect("create target/");
    let path = target.join("oasdiff-ignore.txt");
    std::fs::write(&path, oasdiff_ignore(&load_deprecations()))
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
}
