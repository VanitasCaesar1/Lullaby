//! JWT templates (Wave 4 item 2, commit T1): the claims an application asks for in its own
//! access tokens, as data. The model is closed: a claim is a literal or one of a fixed list of
//! sources ([`ClaimSource`]), so there is no expression language to parse, nothing to inject
//! into and nothing to fuzz. Private metadata, email, phone and name have no variant, so no
//! template can name them; anything else fails validation with a `field` and a `reason` the
//! console shows (`template_invalid`), and an over-size document is [`TemplateError::TooLarge`]
//! (`template_too_large`).
//!
//! Wire shape (`PUT /admin/clients/:client_id/jwt-template`, T3):
//!
//! ```json
//! { "claims": {
//!     "department": {"from": "user.public_metadata.department", "default": "general"},
//!     "plan":      {"from": "org.public_metadata.plan"},
//!     "role":      {"from": "membership.role"},
//!     "tier":      {"literal": "gold"} } }
//! ```
//!
//! The `jwt_templates.claims` column holds the inner `claims` object, which
//! [`JwtTemplate::from_stored`] validates again on every read: a row is never trusted because it
//! is in the table. Errors name the claim and the part of it that is wrong, never the text that
//! was sent.

use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;
use serde_json::{Map, Number, Value};

/// Claims in one template.
pub const MAX_CLAIMS: usize = 16;
/// The stored claims object, measured as PostgreSQL prints `jsonb` (the column's CHECK).
pub const MAX_DOCUMENT_BYTES: usize = 4096;
/// A literal or default string, in characters.
pub const MAX_LITERAL_CHARS: usize = 128;
/// Segments in a metadata path, and characters in each.
pub const MAX_PATH_SEGMENTS: usize = 4;
pub const MAX_PATH_SEGMENT_CHARS: usize = 32;
/// A claim name: `^[a-z][a-z0-9_]{0,31}$`.
pub const MAX_NAME_CHARS: usize = 32;
/// A resolved value, compact JSON; a larger one leaves its claim out (T2).
pub const MAX_RESOLVED_BYTES: usize = 256;
/// The rendered `lullaby.custom`, compact JSON; the same cap as `public_metadata` (T2).
pub const MAX_CUSTOM_BYTES: usize = 1024;

const USER_PUBLIC_METADATA: &str = "user.public_metadata";
const ORG_PUBLIC_METADATA: &str = "org.public_metadata";

/// Where a claim's value comes from. `org` and `membership` mean the session's active
/// organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimSource {
    /// `user.public_metadata` and a path of at most four segments into it.
    UserPublicMetadata(Vec<String>),
    /// `org.public_metadata` and a path into it.
    OrgPublicMetadata(Vec<String>),
    OrgId,
    OrgSlug,
    OrgKind,
    MembershipRole,
    MembershipRoles,
}

impl ClaimSource {
    /// Parse `user.public_metadata[.path]`, `org.public_metadata[.path]`, `org.id`, `org.slug`,
    /// `org.kind`, `membership.role` or `membership.roles`. The reason is `unknown_source` for
    /// anything else and `invalid_path` for a bad metadata path.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        match text {
            "org.id" => return Ok(Self::OrgId),
            "org.slug" => return Ok(Self::OrgSlug),
            "org.kind" => return Ok(Self::OrgKind),
            "membership.role" => return Ok(Self::MembershipRole),
            "membership.roles" => return Ok(Self::MembershipRoles),
            _ => {}
        }
        for (prefix, make) in [
            (
                USER_PUBLIC_METADATA,
                Self::UserPublicMetadata as fn(Vec<String>) -> Self,
            ),
            (ORG_PUBLIC_METADATA, Self::OrgPublicMetadata),
        ] {
            let Some(rest) = text.strip_prefix(prefix) else {
                continue;
            };
            if rest.is_empty() {
                return Ok(make(Vec::new()));
            }
            return match rest.strip_prefix('.') {
                Some(path) => parse_path(path).map(make).ok_or("invalid_path"),
                None => Err("unknown_source"),
            };
        }
        Err("unknown_source")
    }
}

impl fmt::Display for ClaimSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (base, path): (&str, &[String]) = match self {
            Self::UserPublicMetadata(p) => (USER_PUBLIC_METADATA, p),
            Self::OrgPublicMetadata(p) => (ORG_PUBLIC_METADATA, p),
            Self::OrgId => return f.write_str("org.id"),
            Self::OrgSlug => return f.write_str("org.slug"),
            Self::OrgKind => return f.write_str("org.kind"),
            Self::MembershipRole => return f.write_str("membership.role"),
            Self::MembershipRoles => return f.write_str("membership.roles"),
        };
        f.write_str(base)?;
        for segment in path {
            write!(f, ".{segment}")?;
        }
        Ok(())
    }
}

/// One to four segments of one to 32 characters from `[A-Za-z0-9_-]`.
fn parse_path(path: &str) -> Option<Vec<String>> {
    let segments: Vec<&str> = path.split('.').collect();
    let well_formed = segments.len() <= MAX_PATH_SEGMENTS
        && segments.iter().all(|s| {
            (1..=MAX_PATH_SEGMENT_CHARS).contains(&s.chars().count())
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        });
    well_formed.then(|| segments.into_iter().map(str::to_string).collect())
}

/// A fixed value: a short string, a number or a boolean. Never null, an array or an object.
#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    Text(String),
    Number(Number),
    Bool(bool),
}

impl Literal {
    fn from_json(value: &Value) -> Option<Self> {
        match value {
            Value::String(s) if s.chars().count() <= MAX_LITERAL_CHARS => {
                Some(Self::Text(s.clone()))
            }
            Value::Number(n) => Some(Self::Number(n.clone())),
            Value::Bool(b) => Some(Self::Bool(*b)),
            _ => None,
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Self::Text(s) => Value::String(s.clone()),
            Self::Number(n) => Value::Number(n.clone()),
            Self::Bool(b) => Value::Bool(*b),
        }
    }
}

/// How one claim gets its value.
#[derive(Debug, Clone, PartialEq)]
pub enum ClaimSpec {
    /// Read `source`; when it yields nothing, use `default`, or leave the claim out.
    From {
        source: ClaimSource,
        default: Option<Literal>,
    },
    Literal(Literal),
}

/// A validated template: claim name to how its value is found.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct JwtTemplate {
    pub claims: BTreeMap<String, ClaimSpec>,
}

/// Why a template was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TemplateError {
    /// The stored document would be over [`MAX_DOCUMENT_BYTES`] (`template_too_large`).
    #[error("the template is too large")]
    TooLarge { bytes: usize },
    /// Something in it is wrong (`template_invalid`): `field` names the claim and part
    /// (`claims.plan.from`), `reason` is a fixed code. Neither carries the text that was sent.
    #[error("invalid template at '{field}': {reason}")]
    Invalid { field: String, reason: &'static str },
}

fn invalid(field: impl Into<String>, reason: &'static str) -> TemplateError {
    TemplateError::Invalid {
        field: field.into(),
        reason,
    }
}

/// `^[a-z][a-z0-9_]{0,31}$`
fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase())
        && name.len() <= MAX_NAME_CHARS
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

impl JwtTemplate {
    /// Validate a submitted document, `{"claims": {...}}`.
    pub fn parse(doc: &Value) -> Result<Self, TemplateError> {
        let Some(top) = doc.as_object() else {
            return Err(invalid("", "not_an_object"));
        };
        if top.keys().any(|k| k != "claims") {
            return Err(invalid("", "unknown_field"));
        }
        let Some(claims) = top.get("claims") else {
            return Err(invalid("claims", "missing_claims"));
        };
        Self::from_stored(claims)
    }

    /// Validate the object the table holds (the document's `claims`).
    pub fn from_stored(claims: &Value) -> Result<Self, TemplateError> {
        let Some(map) = claims.as_object() else {
            return Err(invalid("claims", "not_an_object"));
        };
        if map.len() > MAX_CLAIMS {
            return Err(invalid("claims", "too_many_claims"));
        }
        let mut parsed = BTreeMap::new();
        for (name, spec) in map {
            if !valid_name(name) {
                return Err(invalid("claims", "invalid_name"));
            }
            parsed.insert(name.clone(), parse_spec(name, spec)?);
        }
        let template = Self { claims: parsed };
        let bytes = jsonb_len(&template.to_stored());
        if bytes > MAX_DOCUMENT_BYTES {
            return Err(TemplateError::TooLarge { bytes });
        }
        Ok(template)
    }

    /// The object stored in `jwt_templates.claims`.
    pub fn to_stored(&self) -> Value {
        let mut map = Map::new();
        for (name, spec) in &self.claims {
            let mut out = Map::new();
            match spec {
                ClaimSpec::From { source, default } => {
                    out.insert("from".into(), Value::String(source.to_string()));
                    if let Some(default) = default {
                        out.insert("default".into(), default.to_json());
                    }
                }
                ClaimSpec::Literal(literal) => {
                    out.insert("literal".into(), literal.to_json());
                }
            }
            map.insert(name.clone(), Value::Object(out));
        }
        Value::Object(map)
    }
}

/// What a session's active organization contributes to a render. `org` and `membership` in a
/// source mean this organization; a session with none renders with `org: None`.
#[derive(Debug, Clone, Copy)]
pub struct RenderOrg<'a> {
    pub id: &'a str,
    pub slug: Option<&'a str>,
    pub kind: Option<&'a str>,
    /// Public metadata only (`organizations.custom_data`); the type has no place for the private
    /// object.
    pub public_metadata: Option<&'a Value>,
    pub role: Option<&'a str>,
    pub roles: Option<&'a [String]>,
}

/// Everything a render may read. Private metadata, email, phone and name are not in here, so no
/// template can reach them.
#[derive(Debug, Clone, Copy, Default)]
pub struct RenderInput<'a> {
    /// `users`' public metadata object.
    pub user_public_metadata: Option<&'a Value>,
    pub org: Option<RenderOrg<'a>>,
}

/// Which reads a template needs, so a mint only asks the database for what it will use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TemplateNeeds {
    /// Any `org.*` or `membership.*` source.
    pub org: bool,
    /// `org.slug` or `org.kind` (the organization record).
    pub org_record: bool,
    /// `org.public_metadata`.
    pub org_metadata: bool,
    /// `membership.roles`.
    pub roles: bool,
}

/// Follow `path` through nested objects. A step into anything but an object reaches nothing;
/// JSON `null` is nothing.
fn walk(root: &Value, path: &[String]) -> Option<Value> {
    let mut current = root;
    for segment in path {
        current = current.as_object()?.get(segment)?;
    }
    (!current.is_null()).then(|| current.clone())
}

impl ClaimSource {
    fn resolve(&self, input: &RenderInput<'_>) -> Option<Value> {
        let text = |s: Option<&str>| s.map(|s| Value::String(s.to_string()));
        match self {
            Self::UserPublicMetadata(path) => walk(input.user_public_metadata?, path),
            Self::OrgPublicMetadata(path) => walk(input.org.as_ref()?.public_metadata?, path),
            Self::OrgId => text(input.org.as_ref().map(|o| o.id)),
            Self::OrgSlug => text(input.org.as_ref()?.slug),
            Self::OrgKind => text(input.org.as_ref()?.kind),
            Self::MembershipRole => text(input.org.as_ref()?.role),
            Self::MembershipRoles => input
                .org
                .as_ref()?
                .roles
                .map(|roles| Value::from(roles.to_vec())),
        }
    }
}

impl JwtTemplate {
    /// The claims this template renders for `input`, by name. A claim whose source yields nothing
    /// (no such path, JSON null, no organization) takes its default or is left out; a resolved
    /// value over [`MAX_RESOLVED_BYTES`] compact JSON is left out (its default is not used in its
    /// place). Nothing here can fail, and nothing is checked against the token's budget: the
    /// caller applies [`MAX_CUSTOM_BYTES`] and the budget to the whole block.
    pub fn render(&self, input: &RenderInput<'_>) -> Map<String, Value> {
        let mut out = Map::new();
        for (name, spec) in &self.claims {
            let value = match spec {
                ClaimSpec::Literal(literal) => Some(literal.to_json()),
                ClaimSpec::From { source, default } => match source.resolve(input) {
                    Some(found) => (compact_len(&found) <= MAX_RESOLVED_BYTES).then_some(found),
                    None => default.as_ref().map(Literal::to_json),
                },
            };
            if let Some(value) = value {
                out.insert(name.clone(), value);
            }
        }
        out
    }

    /// What [`JwtTemplate::render`] would read.
    pub fn needs(&self) -> TemplateNeeds {
        let mut needs = TemplateNeeds::default();
        for spec in self.claims.values() {
            let ClaimSpec::From { source, .. } = spec else {
                continue;
            };
            match source {
                ClaimSource::UserPublicMetadata(_) => {}
                ClaimSource::OrgId | ClaimSource::MembershipRole => needs.org = true,
                ClaimSource::OrgSlug | ClaimSource::OrgKind => {
                    needs.org = true;
                    needs.org_record = true;
                }
                ClaimSource::OrgPublicMetadata(_) => {
                    needs.org = true;
                    needs.org_metadata = true;
                }
                ClaimSource::MembershipRoles => {
                    needs.org = true;
                    needs.roles = true;
                }
            }
        }
        needs
    }
}

fn compact_len(value: &Value) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |v| v.len())
}

fn parse_spec(name: &str, spec: &Value) -> Result<ClaimSpec, TemplateError> {
    let at = |part: &str| format!("claims.{name}.{part}");
    let Some(obj) = spec.as_object() else {
        return Err(invalid(format!("claims.{name}"), "not_an_object"));
    };
    if obj
        .keys()
        .any(|k| !matches!(k.as_str(), "from" | "literal" | "default"))
    {
        return Err(invalid(format!("claims.{name}"), "unknown_field"));
    }
    let (from, literal, default) = (obj.get("from"), obj.get("literal"), obj.get("default"));
    match (from, literal) {
        (Some(_), Some(_)) => {
            return Err(invalid(format!("claims.{name}"), "both_from_and_literal"))
        }
        (None, None) => return Err(invalid(format!("claims.{name}"), "missing_value")),
        _ => {}
    }
    if default.is_some() && from.is_none() {
        return Err(invalid(format!("claims.{name}"), "default_needs_from"));
    }
    if let Some(from) = from {
        let source = from
            .as_str()
            .map(ClaimSource::parse)
            .unwrap_or(Err("unknown_source"))
            .map_err(|reason| invalid(at("from"), reason))?;
        let default = default
            .map(|d| Literal::from_json(d).ok_or_else(|| invalid(at("default"), "invalid_value")))
            .transpose()?;
        return Ok(ClaimSpec::From { source, default });
    }
    let literal = literal.and_then(Literal::from_json);
    literal
        .map(ClaimSpec::Literal)
        .ok_or_else(|| invalid(at("literal"), "invalid_value"))
}

/// Length of `value` as PostgreSQL prints a `jsonb` (a space after every `:` and `,`), which is
/// what the column's CHECK measures.
fn jsonb_len(value: &Value) -> usize {
    struct Jsonb;
    impl serde_json::ser::Formatter for Jsonb {
        fn begin_array_value<W: ?Sized + std::io::Write>(
            &mut self,
            w: &mut W,
            first: bool,
        ) -> std::io::Result<()> {
            if first {
                Ok(())
            } else {
                w.write_all(b", ")
            }
        }
        fn begin_object_key<W: ?Sized + std::io::Write>(
            &mut self,
            w: &mut W,
            first: bool,
        ) -> std::io::Result<()> {
            if first {
                Ok(())
            } else {
                w.write_all(b", ")
            }
        }
        fn begin_object_value<W: ?Sized + std::io::Write>(
            &mut self,
            w: &mut W,
        ) -> std::io::Result<()> {
            w.write_all(b": ")
        }
    }
    let mut out = Vec::new();
    let mut ser = serde_json::Serializer::with_formatter(&mut out, Jsonb);
    match value.serialize(&mut ser) {
        Ok(()) => out.len(),
        Err(_) => usize::MAX,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn parse(doc: Value) -> Result<JwtTemplate, TemplateError> {
        JwtTemplate::parse(&doc)
    }

    /// The `(field, reason)` of a refusal.
    fn refused(doc: Value) -> (String, &'static str) {
        match parse(doc).unwrap_err() {
            TemplateError::Invalid { field, reason } => (field, reason),
            other => panic!("expected an invalid template, got {other:?}"),
        }
    }

    fn one(name: &str, spec: Value) -> Value {
        json!({ "claims": { name: spec } })
    }

    #[test]
    fn the_documented_template_parses_and_round_trips() {
        let doc = json!({ "claims": {
            "department": {"from": "user.public_metadata.department", "default": "general"},
            "plan":      {"from": "org.public_metadata.plan"},
            "role":      {"from": "membership.role"},
            "roles":     {"from": "membership.roles"},
            "tier":      {"literal": "gold"},
            "level":     {"literal": 3},
            "beta":      {"literal": true},
            "org_id":    {"from": "org.id"},
            "org_slug":  {"from": "org.slug"},
            "org_kind":  {"from": "org.kind"},
        }});
        let template = parse(doc.clone()).unwrap();
        assert_eq!(template.claims.len(), 10);
        // What is stored is the claims object; reading it back gives the same template.
        let stored = template.to_stored();
        assert_eq!(stored, doc["claims"]);
        assert_eq!(JwtTemplate::from_stored(&stored).unwrap(), template);
    }

    #[test]
    fn at_most_sixteen_claims() {
        let claims = |n: usize| -> Value {
            let map: serde_json::Map<String, Value> = (0..n)
                .map(|i| (format!("c{i}"), json!({"literal": "x"})))
                .collect();
            json!({ "claims": map })
        };
        assert_eq!(parse(claims(16)).unwrap().claims.len(), 16);
        assert_eq!(
            refused(claims(17)),
            ("claims".to_string(), "too_many_claims")
        );
    }

    #[test]
    fn claim_names_follow_the_fixed_pattern() {
        let ok = |n: &str| parse(one(n, json!({"literal": 1}))).is_ok();
        assert!(ok("a"));
        assert!(ok("plan_2"));
        assert!(ok(&format!("a{}", "b".repeat(31)))); // 32 characters
        for bad in [
            "",
            "Tier",
            "1x",
            "_x",
            "a-b",
            "a.b",
            "a b",
            "é",
            &format!("a{}", "b".repeat(32)), // 33 characters
        ] {
            assert!(!ok(bad), "{bad:?} should be refused");
            let (field, reason) = refused(one(bad, json!({"literal": 1})));
            assert_eq!((field.as_str(), reason), ("claims", "invalid_name"));
        }
    }

    #[test]
    fn the_saved_document_is_at_most_4_kib() {
        // 16 claims of the longest valid shape are well over 4 KiB.
        let path = [
            "a".repeat(32),
            "b".repeat(32),
            "c".repeat(32),
            "d".repeat(32),
        ]
        .join(".");
        let from = format!("user.public_metadata.{path}");
        let long = "x".repeat(128);
        let map: serde_json::Map<String, Value> = (0..16)
            .map(|i| {
                (
                    format!("{}{i:02}", "n".repeat(20)),
                    json!({"from": from, "default": long}),
                )
            })
            .collect();
        let doc = json!({ "claims": map });
        assert!(serde_json::to_vec(&doc).unwrap().len() > MAX_DOCUMENT_BYTES);
        assert!(matches!(parse(doc), Err(TemplateError::TooLarge { .. })));
        // Under the cap is fine (the same shape with fewer claims).
        let few: serde_json::Map<String, Value> = (0..8)
            .map(|i| (format!("n{i}"), json!({"from": from, "default": long})))
            .collect();
        assert!(parse(json!({ "claims": few })).is_ok());
    }

    #[test]
    fn only_the_closed_sources_are_accepted() {
        for ok in [
            "user.public_metadata",
            "user.public_metadata.a",
            "user.public_metadata.a.b.c.d",
            "org.public_metadata.plan",
            "org.id",
            "org.slug",
            "org.kind",
            "membership.role",
            "membership.roles",
        ] {
            let t = parse(one("x", json!({"from": ok}))).unwrap();
            // The source prints back as it was written.
            assert_eq!(t.to_stored()["x"]["from"], ok);
        }
        for bad in [
            // Private metadata, email, phone and name cannot be named.
            "user.private_metadata",
            "user.private_metadata.x",
            "org.private_metadata.x",
            "user.email",
            "user.phone",
            "user.name",
            "user.id",
            "membership.permissions",
            "membership.role.x",
            "org.id.x",
            "org",
            "user",
            "",
            "USER.public_metadata.x",
            "user.public_metadata ",
            "{{user.email}}",
        ] {
            assert_eq!(
                refused(one("x", json!({"from": bad}))),
                ("claims.x.from".to_string(), "unknown_source"),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_metadata_path_has_at_most_4_segments_of_1_to_32_safe_characters() {
        let bad_path = |p: &str| {
            assert_eq!(
                refused(one(
                    "x",
                    json!({"from": format!("user.public_metadata.{p}")})
                )),
                ("claims.x.from".to_string(), "invalid_path"),
                "{p:?}"
            );
        };
        for p in [
            "a.b.c.d.e",
            "",
            "a..b",
            "a.",
            &"a".repeat(33),
            "a b",
            "a/b",
            "a$b",
            "__proto__.é",
            "a.\u{0}",
        ] {
            // The empty path is `user.public_metadata.` (a trailing dot), not the bare source.
            bad_path(p);
        }
        let ok = |p: &str| {
            parse(one(
                "x",
                json!({"from": format!("org.public_metadata.{p}")}),
            ))
            .is_ok()
        };
        assert!(ok(&"a".repeat(32)));
        assert!(ok("a-b_C9.d"));
    }

    #[test]
    fn literals_and_defaults_are_a_short_string_a_number_or_a_boolean() {
        let ok_literal = |v: Value| parse(one("x", json!({"literal": v}))).is_ok();
        assert!(ok_literal(json!("x".repeat(128))));
        assert!(ok_literal(json!(1.5)));
        assert!(ok_literal(json!(-7)));
        assert!(ok_literal(json!(false)));
        assert!(ok_literal(json!("")));
        // 128 characters, not bytes: multi-byte text counts once per character.
        assert!(ok_literal(json!("é".repeat(128))));
        assert!(!ok_literal(json!("é".repeat(129))));
        for bad in [
            json!("x".repeat(129)),
            json!(null),
            json!([1]),
            json!({"a": 1}),
        ] {
            assert_eq!(
                refused(one("x", json!({"literal": bad}))),
                ("claims.x.literal".to_string(), "invalid_value")
            );
        }
        // The same rules for a default.
        for bad in [json!("x".repeat(129)), json!(null), json!([]), json!({})] {
            assert_eq!(
                refused(one("x", json!({"from": "org.slug", "default": bad}))),
                ("claims.x.default".to_string(), "invalid_value")
            );
        }
        assert!(parse(one("x", json!({"from": "org.slug", "default": 0}))).is_ok());
    }

    #[test]
    fn a_claim_is_a_source_or_a_literal_and_nothing_else() {
        let cases = [
            (json!({}), "missing_value"),
            (json!({"default": "x"}), "missing_value"),
            (
                json!({"from": "org.slug", "literal": "x"}),
                "both_from_and_literal",
            ),
            (
                json!({"literal": "x", "default": "y"}),
                "default_needs_from",
            ),
        ];
        for (spec, reason) in cases {
            assert_eq!(refused(one("x", spec)), ("claims.x".to_string(), reason));
        }
        // Anything else in a claim is refused, including a string template.
        for spec in [
            json!({"from": "org.slug", "template": "{{org.slug}}"}),
            json!({"expr": "user.email"}),
        ] {
            // The unknown key is not echoed back: the error names the claim.
            assert_eq!(
                refused(one("x", spec)),
                ("claims.x".to_string(), "unknown_field")
            );
        }
        for spec in [json!("user.email"), json!(1), json!(null), json!([])] {
            assert_eq!(
                refused(one("x", spec)),
                ("claims.x".to_string(), "not_an_object")
            );
        }
        // `from` must be a string.
        assert_eq!(
            refused(one("x", json!({"from": 5}))),
            ("claims.x.from".to_string(), "unknown_source")
        );
    }

    #[test]
    fn the_document_is_an_object_with_only_claims() {
        for doc in [
            json!(null),
            json!([]),
            json!("x"),
            json!({"claims": []}),
            json!({}),
        ] {
            let (field, reason) = refused(doc);
            assert!(
                reason == "not_an_object" || reason == "missing_claims",
                "{reason}"
            );
            assert!(field.is_empty() || field == "claims", "{field}");
        }
        assert_eq!(
            refused(json!({"claims": {}, "lifetime": 60})),
            (String::new(), "unknown_field")
        );
        // An empty template is allowed: it renders nothing.
        assert!(parse(json!({"claims": {}})).unwrap().claims.is_empty());
    }

    fn template(claims: Value) -> JwtTemplate {
        JwtTemplate::parse(&json!({ "claims": claims })).unwrap()
    }

    fn org<'a>(public: &'a Value, roles: &'a [String]) -> RenderOrg<'a> {
        RenderOrg {
            id: "11111111-1111-1111-1111-111111111111",
            slug: Some("acme"),
            kind: Some("organization"),
            public_metadata: Some(public),
            role: Some("admin"),
            roles: Some(roles),
        }
    }

    #[test]
    fn render_reads_every_source_and_applies_defaults() {
        let t = template(json!({
            "department": {"from": "user.public_metadata.department", "default": "general"},
            "city":      {"from": "user.public_metadata.address.city"},
            "plan":      {"from": "org.public_metadata.plan"},
            "whole":     {"from": "org.public_metadata"},
            "org_id":    {"from": "org.id"},
            "org_slug":  {"from": "org.slug"},
            "org_kind":  {"from": "org.kind"},
            "role":      {"from": "membership.role"},
            "roles":     {"from": "membership.roles"},
            "tier":      {"literal": "gold"},
            "level":     {"literal": 3},
            "beta":      {"literal": false},
            "fallback":  {"from": "user.public_metadata.missing", "default": 7},
        }));
        let user = json!({"department": "engineering", "address": {"city": "Pune"}});
        let org_meta = json!({"plan": "pro"});
        let roles = vec!["admin".to_string(), "member".to_string()];
        let out = t.render(&RenderInput {
            user_public_metadata: Some(&user),
            org: Some(org(&org_meta, &roles)),
        });
        let out = Value::Object(out);
        assert_eq!(
            out,
            json!({
                "department": "engineering",
                "city": "Pune",
                "plan": "pro",
                "whole": {"plan": "pro"},
                "org_id": "11111111-1111-1111-1111-111111111111",
                "org_slug": "acme",
                "org_kind": "organization",
                "role": "admin",
                "roles": ["admin", "member"],
                "tier": "gold",
                "level": 3,
                "beta": false,
                "fallback": 7,
            })
        );
    }

    #[test]
    fn render_with_no_organization_uses_the_default_or_leaves_the_claim_out() {
        let t = template(json!({
            "plan": {"from": "org.public_metadata.plan", "default": "free"},
            "role": {"from": "membership.role"},
            "slug": {"from": "org.slug"},
            "department": {"from": "user.public_metadata.department"},
        }));
        let user = json!({"department": "sales"});
        let out = t.render(&RenderInput {
            user_public_metadata: Some(&user),
            org: None,
        });
        assert_eq!(
            Value::Object(out),
            json!({"plan": "free", "department": "sales"})
        );
        // No metadata at all: nothing to read, and no default, so nothing is rendered.
        let none = t.render(&RenderInput::default());
        assert_eq!(Value::Object(none), json!({"plan": "free"}));
    }

    #[test]
    fn render_leaves_out_null_unreachable_and_oversized_values() {
        let t = template(json!({
            "a": {"from": "user.public_metadata.a"},
            "b": {"from": "user.public_metadata.b.c"},
            "c": {"from": "user.public_metadata.c"},
            "d": {"from": "user.public_metadata.d", "default": "kept"},
            "e": {"from": "user.public_metadata.e"},
            "f": {"from": "user.public_metadata.f"},
        }));
        let user = json!({
            "a": null,
            // a path through a string, and through an array, reaches nothing
            "b": "text",
            "c": [1, 2],
            "d": null,
            // 257 bytes compact (255 characters and the two quotes); `f` is 256 and fits
            "e": "x".repeat(255),
            "f": "x".repeat(254),
        });
        let out = Value::Object(t.render(&RenderInput {
            user_public_metadata: Some(&user),
            org: None,
        }));
        // `c` is an array at the end of its path: it is a value like any other.
        assert_eq!(
            out,
            json!({"c": [1, 2], "d": "kept", "f": "x".repeat(254)}),
            "null and unreachable claims are out; 256 bytes fit and 257 do not"
        );
    }

    #[test]
    fn needs_says_what_a_template_reads() {
        let none = template(json!({"a": {"literal": 1}, "b": {"from": "user.public_metadata.x"}}));
        assert_eq!(none.needs(), TemplateNeeds::default());
        let org = template(json!({"a": {"from": "org.id"}}));
        assert_eq!(
            org.needs(),
            TemplateNeeds {
                org: true,
                ..Default::default()
            }
        );
        let record = template(json!({"a": {"from": "org.kind"}}));
        assert_eq!(
            record.needs(),
            TemplateNeeds {
                org: true,
                org_record: true,
                ..Default::default()
            }
        );
        let meta = template(json!({"a": {"from": "org.public_metadata.p"}}));
        assert_eq!(
            meta.needs(),
            TemplateNeeds {
                org: true,
                org_metadata: true,
                ..Default::default()
            }
        );
        let roles = template(json!({"a": {"from": "membership.roles"}}));
        assert_eq!(
            roles.needs(),
            TemplateNeeds {
                org: true,
                roles: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn a_stored_value_that_no_longer_validates_is_refused_not_trusted() {
        // Rows are written through the model, but the column is plain JSON: a row that was
        // edited by hand is read through the same validation, never as is.
        let stored = json!({"x": {"from": "user.private_metadata.secret"}});
        assert!(JwtTemplate::from_stored(&stored).is_err());
        assert!(JwtTemplate::from_stored(&json!([1, 2])).is_err());
    }
}
