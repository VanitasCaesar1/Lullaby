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
//! `webhooks/<event>.v1.json` (one JSON schema per event) is compared file by file, with the same removal
//! rule.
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
use lullaby_common::deprecation::Deprecation;
use lullaby_common::webhook::HookEvent;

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

fn workspace_version() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("the workspace version is major.minor.patch")
}

/// The entries of a `deprecations.toml` text, or every reason it is not valid.
fn parse_deprecations(text: &str) -> Result<Vec<Deprecation>, Vec<String>> {
    let entries = lullaby_common::deprecation::parse(text).map_err(|e| vec![e])?;
    let mut problems = Vec::new();
    for d in &entries {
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
        Ok(entries)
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

// ── headers.txt ─────────────────────────────────────────────────────────────────

#[test]
fn headers_match_their_file() {
    let code = entries(
        lullaby_common::headers::HEADERS
            .iter()
            .map(|(name, attributes)| (name.to_string(), attributes.to_string())),
    );
    check_surface(
        "headers",
        "The HTTP headers Lullaby reads or sets by contract, and their direction: request (a caller\n\
         sends it), internal (set between Lullaby's own layers; a caller's copy is dropped) or\n\
         webhook (sent with a delivery). Exported from HEADERS in crates/common/src/headers.rs.",
        &code,
    );
}

// ── oidc.txt ────────────────────────────────────────────────────────────────────

/// The JSON type word of a value, as `oidc.txt` writes it.
fn json_type(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// One entry per claim of a serialized token, `claim:<token>:<path>` with `type=<json type>`.
/// An object's keys are listed under its path (`lullaby.active_org.role`), and the keys of the
/// objects in an array under `path[]` (`lullaby.tenants[].slug`).
fn claim_entries(
    token: &str,
    path: &str,
    value: &serde_json::Value,
    out: &mut Vec<(String, String)>,
) {
    let serde_json::Value::Object(map) = value else {
        return;
    };
    for (key, v) in map {
        let here = if path.is_empty() {
            key.clone()
        } else {
            format!("{path}.{key}")
        };
        out.push((
            format!("claim:{token}:{here}"),
            format!("type={}", json_type(v)),
        ));
        match v {
            serde_json::Value::Object(_) => claim_entries(token, &here, v, out),
            serde_json::Value::Array(items) => {
                if let Some(first @ serde_json::Value::Object(_)) = items.first() {
                    claim_entries(token, &format!("{here}[]"), first, out)
                }
            }
            _ => {}
        }
    }
}

/// Every claim of the four token shapes the server mints, read from a serialized sample with
/// every optional claim set. The samples are struct literals without `..Default::default()`, so a
/// claim added to a struct does not compile until it is added here, and then `oidc.txt` shows it.
fn claims_of_the_tokens() -> Vec<(String, String)> {
    use lullaby_core::{Claims, LullabyActiveOrg, LullabyClaims, OrgM2mClaims};
    use serde_json::json;

    let access = Claims {
        sub: "s".into(),
        email: "e".into(),
        email_verified: Some(true),
        name: Some("n".into()),
        iss: "i".into(),
        iat: 1,
        exp: 2,
        aud: Some(vec!["a".into()]),
        phone: Some("p".into()),
        phone_verified: Some(true),
        roles: Some(vec!["r".into()]),
        org_id: Some("o".into()),
        impersonator_id: Some("i".into()),
        lullaby: Some(LullabyClaims {
            mfa_enabled: true,
            global_roles: vec!["r".into()],
            active_org: Some(LullabyActiveOrg {
                id: "o".into(),
                org_type: "organization".into(),
                role: "owner".into(),
                permissions: vec!["p".into()],
            }),
            tenants: Some(vec![lullaby_core::jwt::LullabyTenant {
                id: "o".into(),
                kind: "organization".into(),
                slug: "s".into(),
                roles: vec!["owner".into()],
                scopes: vec!["x".into()],
            }]),
            tenants_truncated: true,
            authz_version: Some(1),
            public_metadata: Some(json!({})),
            public_metadata_truncated: true,
            custom: Some(serde_json::Map::new()),
            custom_truncated: true,
            sso_org: Some("o".into()),
        }),
        act: Some(lullaby_core::jwt::ActorClaim {
            sub: "s".into(),
            email: Some("e".into()),
            name: Some("n".into()),
            session_id: Some("i".into()),
        }),
        jti: Some("j".into()),
        sid: Some("s".into()),
        scope: Some("openid".into()),
        acr: Some("a".into()),
        amr: vec!["pwd".into()],
        auth_time: Some(1),
    };
    let id = lullaby_common::IdTokenClaims {
        iss: "i".into(),
        sub: "s".into(),
        aud: "a".into(),
        exp: 2,
        iat: 1,
        auth_time: Some(1),
        amr: vec!["pwd".into()],
        acr: Some("a".into()),
        nonce: Some("n".into()),
        at_hash: Some("h".into()),
        sid: Some("s".into()),
        name: Some("n".into()),
        picture: Some("p".into()),
        email: Some("e".into()),
        email_verified: Some(true),
    };
    let m2m = OrgM2mClaims {
        iss: "i".into(),
        sub: "m2m:c".into(),
        aud: vec!["lullaby-api".into()],
        azp: "c".into(),
        org_id: "o".into(),
        scope: "events:read".into(),
        iat: 1,
        exp: 2,
        jti: "j".into(),
    };
    let userinfo = lullaby_common::UserInfoResponse {
        sub: "s".into(),
        name: Some("n".into()),
        picture: Some("p".into()),
        email: Some("e".into()),
        email_verified: Some(true),
    };
    let mut out = Vec::new();
    for (token, value) in [
        ("access", serde_json::to_value(access)),
        ("id", serde_json::to_value(id)),
        ("m2m", serde_json::to_value(m2m)),
        ("userinfo", serde_json::to_value(userinfo)),
    ] {
        claim_entries(token, "", &value.expect("a claim set serializes"), &mut out);
    }
    out
}

/// The discovery documents' fields: `discovery:<field>` (OpenID Connect) and `rfc8414:<field>`
/// (the OAuth authorization server metadata), with the JSON type, and for a list of strings its
/// values (`values=a,b`), so that advertising or dropping a grant type or a scope is a diff.
fn discovery_entries() -> Vec<(String, String)> {
    let docs = [
        (
            "discovery",
            serde_json::to_value(lullaby_common::OpenIdConfiguration::new(
                "https://id.example",
            ))
            .expect("the discovery document serializes"),
        ),
        (
            "rfc8414",
            serde_json::to_value(
                crate::handlers::discovery::OAuthAuthorizationServerMetadata::new(
                    "https://id.example",
                ),
            )
            .expect("the metadata document serializes"),
        ),
    ];
    let mut out = Vec::new();
    for (doc, value) in docs {
        let serde_json::Value::Object(map) = value else {
            panic!("{doc} is an object")
        };
        for (field, v) in map {
            let mut attributes = format!("type={}", json_type(&v));
            if let serde_json::Value::Array(items) = &v {
                let words: Vec<&str> = items.iter().filter_map(|i| i.as_str()).collect();
                if words.len() == items.len() && !words.is_empty() {
                    attributes.push_str(&format!(" values={}", words.join(",")));
                }
            }
            out.push((format!("{doc}:{field}"), attributes));
        }
    }
    out
}

#[test]
fn oidc_names_match_their_file() {
    use crate::{management_keys, middleware};

    let mut list = claims_of_the_tokens();
    list.extend(discovery_entries());
    for scope in lullaby_common::scope::all_scopes() {
        list.push((format!("scope:{}", scope.name), "kind=oidc".to_string()));
    }
    for (scope, _) in management_keys::SCOPES {
        list.push((format!("scope:{scope}"), "kind=management".to_string()));
    }
    for scope in middleware::MACHINE_SCOPES {
        list.push((format!("scope:{scope}"), "kind=machine".to_string()));
    }
    list.push((
        format!("acr:{}", lullaby_common::session::ACR_MFA),
        String::new(),
    ));
    check_surface(
        "oidc",
        "What a token or a discovery document carries: claim:<token>:<path> for the claims of the\n\
         access, ID, organization M2M and userinfo shapes (with the JSON type), discovery:<field> and\n\
         rfc8414:<field> for the two discovery documents, scope:<name> for the OIDC scopes\n\
         (kind=oidc), management key scopes (kind=management) and machine client scopes\n\
         (kind=machine), and acr:<value>.\n\
         Exported from Claims, LullabyClaims, IdTokenClaims, OrgM2mClaims and UserInfoResponse\n\
         (the samples in contracts_tests.rs), OpenIdConfiguration, all_scopes(), management_keys::SCOPES,\n\
         middleware::MACHINE_SCOPES and session::ACR_MFA.",
        &entries(list),
    );
}

#[test]
fn config_keys_match_their_file() {
    let code = entries(lullaby_common::config_keys::contract_entries());
    check_surface(
        "config",
        "Every config.toml key (section.key) and environment variable of the server, with its type,\n\
         the variable that overrides it and its default (`env:NAME` is a variable with no key).\n\
         Exported from CONFIG_KEYS in crates/common/src/config_keys.rs.",
        &code,
    );
}

#[test]
fn branding_settings_match_their_file() {
    let code = entries(lullaby_common::branding::contract_entries());
    check_surface(
        "branding",
        "The brand settings an operator can set (look:<field>, setting:<name>) and every text key\n\
         (text:<key>). Exported from LOOK_FIELDS, ORG_LOOK_FIELDS and text_keys() in\n\
         crates/common/src/branding.rs and branding/texts.rs.",
        &code,
    );
}

// ── webhooks/<event>.v1.json ────────────────────────────────────────────────────

/// A JSON Schema (2020-12) of `full`, where `min` is the same value with every optional field at
/// its least (`Some` of the smallest value) and `none` (top level only) with every optional
/// field `None`. A key is required when `none` (top level) or `min` (below it) carries it, and
/// nullable when `none` carries it as `null`.
fn schema_of(
    name: &str,
    full: &serde_json::Value,
    min: &serde_json::Value,
    none: Option<&serde_json::Value>,
) -> serde_json::Value {
    use serde_json::{json, Value};
    // Fields whose content is free-form by design (an event's `metadata`, the geo `location`).
    const FREE_FORM: &[&str] = &["metadata", "location"];
    if FREE_FORM.contains(&name) {
        return json!({ "type": "object", "additionalProperties": true });
    }
    match full {
        Value::Object(fields) => {
            let required_from = none.unwrap_or(min);
            let mut properties = serde_json::Map::new();
            let mut required = Vec::new();
            for (key, v) in fields {
                let mut schema = schema_of(key, v, min.get(key).unwrap_or(&Value::Null), None);
                if let Some(format) = match key.as_str() {
                    "created_at" => Some("date-time"),
                    "organization_id" | "audit_id" => Some("uuid"),
                    _ => None,
                } {
                    schema["format"] = json!(format);
                }
                if none.is_some_and(|n| n.get(key) == Some(&Value::Null)) {
                    schema["type"] = json!([schema["type"].clone(), "null"]);
                }
                if required_from.get(key).is_some() {
                    required.push(Value::String(key.clone()));
                }
                properties.insert(key.clone(), schema);
            }
            json!({
                "type": "object",
                "properties": properties,
                "required": required,
                "additionalProperties": true,
            })
        }
        Value::Array(items) => {
            let first = items.first().unwrap_or(&Value::Null);
            let min_first = min.get(0).unwrap_or(&Value::Null);
            json!({ "type": "array", "items": schema_of(name, first, min_first, None) })
        }
        other => json!({ "type": json_type(other) }),
    }
}

/// `contracts/webhooks/<event>.v1.json` of each catalogue event: the delivery's envelope
/// (`WebhookPayload`), with `event` fixed to the event and, for an event with a metadata struct
/// (`HookEvent::metadata_schema`), the typed `metadata`.
fn webhook_schemas() -> BTreeMap<String, String> {
    webhook_schemas_with(&load_deprecations())
}

/// Mark what `deprecations.toml` deprecates with the schema's `deprecated` keyword (§4.3):
/// an event (`webhooks` entry named `<event>`), a top-level field (`<event>.<field>`) or a
/// metadata field of a typed event (`<event>.metadata.<field>`).
fn mark_deprecated(schema: &mut serde_json::Value, event: &str, deprecations: &[Deprecation]) {
    for d in deprecations.iter().filter(|d| d.surface == "webhooks") {
        let Some(rest) = d.name.strip_prefix(event) else {
            continue;
        };
        let target = if rest.is_empty() {
            Some(&mut *schema)
        } else {
            rest.strip_prefix('.').and_then(|path| {
                let mut at = schema.get_mut("properties")?;
                for part in path.split('.') {
                    at = at.get_mut(part)?;
                    if part == "metadata" {
                        at = at.get_mut("properties")?;
                    }
                }
                Some(at)
            })
        };
        if let Some(target) = target {
            target["deprecated"] = serde_json::json!(true);
        }
    }
}

fn webhook_schemas_with(deprecations: &[Deprecation]) -> BTreeMap<String, String> {
    use chrono::TimeZone;
    use lullaby_common::audit::{AuditActor, AuditActorType, AuditContext, AuditTarget};
    use lullaby_common::webhook::WebhookPayload;
    use serde_json::json;

    let at = Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap();
    let id = uuid::Uuid::nil();
    let payload = |actor, targets, organization_id, metadata, audit_id, request_id, context| {
        serde_json::to_value(WebhookPayload {
            event: "E".into(),
            created_at: at,
            actor,
            targets,
            organization_id,
            metadata,
            audit_id,
            request_id,
            context,
        })
        .expect("a payload serializes")
    };
    let full = payload(
        Some(AuditActor {
            kind: AuditActorType::User,
            id: "a".into(),
            name: Some("n".into()),
        }),
        vec![AuditTarget {
            kind: "user".into(),
            id: "t".into(),
            name: Some("n".into()),
        }],
        Some(id),
        Some(json!({})),
        Some(id),
        Some("r".into()),
        Some(AuditContext {
            ip: Some("i".into()),
            user_agent: Some("u".into()),
            request_id: Some("r".into()),
            client_id: Some("c".into()),
            session_id: Some("s".into()),
            location: Some(json!({})),
        }),
    );
    let min = payload(
        Some(AuditActor::new(AuditActorType::User, "a")),
        vec![AuditTarget::new("user", "t")],
        Some(id),
        Some(json!({})),
        Some(id),
        Some("r".into()),
        Some(AuditContext::default()),
    );
    let none = payload(None, vec![], None, None, None, None, None);

    HookEvent::ALL
        .iter()
        .map(|event| {
            let mut schema = schema_of("", &full, &min, Some(&none));
            schema["properties"]["event"] = json!({ "const": event.as_str() });
            if let Some(metadata) = event.metadata_schema() {
                // A typed event: its struct's schema, an object that is always present.
                schema["properties"]["metadata"] = metadata;
            }
            mark_deprecated(&mut schema, event.as_str(), deprecations);
            schema["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
            schema["title"] = json!(format!("{} webhook payload, version 1", event.as_str()));
            schema["description"] = json!(
                "The body of a delivery of this event. Receivers must ignore fields they do not \
                 know. metadata is typed where the event has a metadata struct \
                 (HookEvent::metadata_schema) and free-form otherwise. Written from WebhookPayload \
                 (crates/common/src/webhook.rs) by UPDATE_CONTRACTS=1."
            );
            (
                format!("{}.v1", event.as_str()),
                serde_json::to_string_pretty(&schema).expect("a schema serializes") + "\n",
            )
        })
        .collect()
}

#[test]
fn webhook_payload_schemas_match_their_files() {
    let dir = contracts_dir().join("webhooks");
    let code = webhook_schemas();
    let deprecations = load_deprecations();
    let version = workspace_version();
    let today = Utc::now().date_naive();
    let on_disk: Vec<String> = std::fs::read_dir(&dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    name.strip_suffix(".json").map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();

    let mut findings = Vec::new();
    for (name, text) in &code {
        match std::fs::read_to_string(dir.join(format!("{name}.json"))) {
            Err(_) => findings.push(Finding::NeedsUpdate(format!(
                "{name:?} is in the code but contracts/webhooks/{name}.json is missing: add it \
                 (`UPDATE_CONTRACTS=1`)"
            ))),
            Ok(file) if file != *text => findings.push(Finding::NeedsUpdate(format!(
                "contracts/webhooks/{name}.json differs from the payload in the code: update it \
                 (`UPDATE_CONTRACTS=1`), and keep a v1 change to additions (a removal or a type \
                 change needs a v2 file and a deprecations.toml entry)"
            ))),
            Ok(_) => {}
        }
    }
    for name in on_disk.iter().filter(|n| !code.contains_key(*n)) {
        let entry = deprecations
            .iter()
            .find(|d| d.surface == "webhooks" && d.name == *name);
        findings.push(match entry {
            None => Finding::Refused(format!(
                "contracts/webhooks/{name}.json has no payload in the code: a schema is removed \
                 only after a deprecations.toml entry (surface \"webhooks\", name {name:?})"
            )),
            Some(d) => match removal_allowed(d, &version, today) {
                Ok(()) => Finding::RemovalAllowed(format!(
                    "{name:?} is gone from the code and its removal is allowed: delete \
                     contracts/webhooks/{name}.json (`UPDATE_CONTRACTS=1`)"
                )),
                Err(e) => Finding::Refused(format!("{e}: restore {name:?} in the code")),
            },
        });
    }

    if updating() {
        let refused: Vec<&str> = findings
            .iter()
            .filter(|f| matches!(f, Finding::Refused(_)))
            .map(Finding::message)
            .collect();
        assert!(
            refused.is_empty(),
            "contracts/webhooks cannot be updated:\n  {}",
            refused.join("\n  ")
        );
        std::fs::create_dir_all(&dir).expect("create contracts/webhooks/");
        for name in &on_disk {
            if !code.contains_key(name) {
                let _ = std::fs::remove_file(dir.join(format!("{name}.json")));
            }
        }
        for (name, text) in &code {
            std::fs::write(dir.join(format!("{name}.json")), text)
                .unwrap_or_else(|e| panic!("contracts/webhooks/{name}.json: {e}"));
        }
        return;
    }
    assert!(
        findings.is_empty(),
        "contracts/webhooks and the code disagree:\n  {}",
        findings
            .iter()
            .map(Finding::message)
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

#[test]
fn a_schema_marks_what_a_payload_always_carries() {
    let schemas = webhook_schemas();
    assert_eq!(schemas.len(), HookEvent::ALL.len());
    let schema: serde_json::Value =
        serde_json::from_str(&schemas["PostSignIn.v1"]).expect("a schema is JSON");
    assert_eq!(schema["properties"]["event"]["const"], "PostSignIn");
    let required: Vec<&str> = schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    // `context` is left out of a payload without PII; the rest is always there (null when unset).
    assert!(required.contains(&"event") && required.contains(&"actor"));
    assert!(!required.contains(&"context"));
    assert_eq!(
        schema["properties"]["actor"]["type"],
        serde_json::json!(["object", "null"])
    );
    assert_eq!(
        schema["properties"]["created_at"]["format"],
        serde_json::json!("date-time")
    );
}

/// A fixture entry: the real `deprecations.toml` has none.
fn webhook_entry(name: &str) -> Deprecation {
    entry("webhooks", name, "0.3.0", "2026-12-01")
}

#[test]
fn a_deprecated_event_or_field_gets_the_deprecated_keyword() {
    let entries = [
        webhook_entry("PostSignIn"),
        webhook_entry("User.Created.request_id"),
        webhook_entry("Security.Alert.metadata.method"),
        webhook_entry("Security.Alert.metadata.nothing_here"),
    ];
    let schemas = webhook_schemas_with(&entries);
    let schema = |event: &str| -> serde_json::Value {
        serde_json::from_str(&schemas[&format!("{event}.v1")]).unwrap()
    };
    assert_eq!(schema("PostSignIn")["deprecated"], true);
    assert_eq!(schema("User.Created").get("deprecated"), None);
    assert_eq!(
        schema("User.Created")["properties"]["request_id"]["deprecated"],
        true
    );
    assert_eq!(
        schema("User.Created")["properties"]["actor"].get("deprecated"),
        None
    );
    let alert = schema("Security.Alert");
    assert_eq!(
        alert["properties"]["metadata"]["properties"]["method"]["deprecated"],
        true
    );
    assert!(
        alert["properties"]["metadata"]["properties"]
            .get("nothing_here")
            .is_none(),
        "an unknown path adds nothing"
    );
    // With no entries nothing is marked, and the committed files carry no keyword.
    let plain = webhook_schemas_with(&[]);
    assert!(plain.values().all(|text| !text.contains("\"deprecated\"")));
}

#[test]
fn security_alert_metadata_is_typed_and_the_rest_stay_free_form() {
    let typed: Vec<&str> = HookEvent::ALL
        .iter()
        .filter(|e| e.metadata_schema().is_some())
        .map(|e| e.as_str())
        .collect();
    assert_eq!(typed, ["Security.Alert"]);
    let schema: serde_json::Value =
        serde_json::from_str(&webhook_schemas()["Security.Alert.v1"]).unwrap();
    let metadata = &schema["properties"]["metadata"];
    assert_eq!(metadata["required"], serde_json::json!(["alert"]));
    assert_eq!(metadata["additionalProperties"], true);
    let properties = metadata["properties"].as_object().unwrap();
    for name in ["alert", "user_id", "method", "ip_country"] {
        assert!(properties.contains_key(name), "{name}");
    }
    let free: serde_json::Value =
        serde_json::from_str(&webhook_schemas()["User.Created.v1"]).unwrap();
    assert_eq!(free["properties"]["metadata"]["additionalProperties"], true);
    assert!(free["properties"]["metadata"].get("properties").is_none());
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
    (
        "lullaby_deprecated_use_total",
        "type=counter labels=app,name,surface",
    ),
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
