//! A directory user as the IdP sees it: the stored document, the projected columns and the
//! server-managed attributes (`id`, `meta`, `groups`), put together; and the attribute selection of
//! `attributes` and `excludedAttributes` (RFC 7644 §3.4.2.5).

use std::collections::HashMap;

use lullaby_storage::scim::{ScimGroup, ScimUser, UserGroupRef};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::scim::discovery::base_url;
use crate::AppState;

pub const USER_SCHEMA: &str = scim_v2::schema_urns::USER;
pub const GROUP_SCHEMA: &str = scim_v2::schema_urns::GROUP;

/// Attributes a client never gets back, and never sets.
const NEVER_STORED: [&str; 4] = ["id", "meta", "groups", "password"];

/// Which attributes an answer includes: the `attributes` list, or all but `excludedAttributes`.
#[derive(Debug, Clone, Default)]
pub struct Selection {
    include: Option<Vec<String>>,
    exclude: Vec<String>,
}

impl Selection {
    /// From the query string: comma-separated, case-insensitive attribute names. Both given:
    /// `attributes` wins (RFC 7644 §3.4.2.5 says to ignore `excludedAttributes` then).
    pub fn from_query(params: &HashMap<String, String>) -> Self {
        let list = |key: &str| -> Option<Vec<String>> {
            params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
                .map(|(_, v)| {
                    v.split(',')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
        };
        Self {
            include: list("attributes").filter(|l| !l.is_empty()),
            exclude: list("excludedAttributes").unwrap_or_default(),
        }
    }

    /// Whether `attribute` is excluded by name (and not overridden by an `attributes` list).
    pub fn excludes(&self, attribute: &str) -> bool {
        match &self.include {
            Some(include) => !include.iter().any(|i| i.eq_ignore_ascii_case(attribute)),
            None => self
                .exclude
                .iter()
                .any(|e| e.eq_ignore_ascii_case(attribute)),
        }
    }

    /// Apply to a resource object. `id` and `schemas` always stay. A name may be a top-level
    /// attribute (`userName`), a sub-attribute (`name.givenName`), an extension's whole object
    /// (`urn:...:enterprise:2.0:User`) or one of its attributes (`urn:...:enterprise:2.0:User:manager`).
    pub fn apply(&self, resource: Value) -> Value {
        let Value::Object(source) = resource else {
            return resource;
        };
        let always = |k: &str| matches!(k, "id" | "schemas");
        if let Some(include) = &self.include {
            let mut out: Map<String, Value> = source
                .iter()
                .filter(|(k, _)| always(k))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for entry in include {
                copy_selected(&source, &mut out, entry);
            }
            Value::Object(out)
        } else {
            let mut out = source;
            for entry in &self.exclude {
                remove_selected(&mut out, entry, &always);
            }
            Value::Object(out)
        }
    }
}

/// The key of `map` equal to `name` ignoring ASCII case.
fn key_of(map: &Map<String, Value>, name: &str) -> Option<String> {
    map.keys().find(|k| k.eq_ignore_ascii_case(name)).cloned()
}

type Located = (Option<String>, String, Option<String>);

/// `(extension key, attribute, sub-attribute)` of a selection entry against a resource.
fn locate(resource: &Map<String, Value>, entry: &str) -> Located {
    if let Some(whole) = key_of(resource, entry) {
        // A top-level name, or an extension's whole object.
        return (None, whole, None);
    }
    if entry.starts_with("urn:") {
        if let Some((uri, attr)) = entry.rsplit_once(':') {
            if [USER_SCHEMA, GROUP_SCHEMA]
                .iter()
                .any(|c| c.eq_ignore_ascii_case(uri))
            {
                return split_sub(None, attr);
            }
            if let Some(container) = key_of(resource, uri) {
                return split_sub(Some(container), attr);
            }
        }
    }
    split_sub(None, entry)
}

fn split_sub(container: Option<String>, attr: &str) -> Located {
    match attr.split_once('.') {
        Some((a, sub)) => (container, a.to_string(), Some(sub.to_string())),
        None => (container, attr.to_string(), None),
    }
}

fn copy_selected(source: &Map<String, Value>, out: &mut Map<String, Value>, entry: &str) {
    let (container, attr, sub) = locate(source, entry);
    let from = match &container {
        Some(c) => source.get(c).and_then(Value::as_object),
        None => Some(source),
    };
    let Some(from) = from else { return };
    let Some(key) = key_of(from, &attr) else {
        return;
    };
    let Some(value) = from.get(&key) else { return };
    let target: &mut Map<String, Value> = match &container {
        Some(c) => match out
            .entry(c.clone())
            .or_insert_with(|| Value::Object(Map::new()))
        {
            Value::Object(m) => m,
            _ => return,
        },
        None => out,
    };
    match sub {
        None => {
            target.insert(key, value.clone());
        }
        Some(sub) => {
            if let Some(inner) = value.as_object() {
                if let Some(sk) = key_of(inner, &sub) {
                    if let Value::Object(m) = target
                        .entry(key)
                        .or_insert_with(|| Value::Object(Map::new()))
                    {
                        m.insert(sk.clone(), inner[&sk].clone());
                    }
                }
            }
        }
    }
}

fn remove_selected(out: &mut Map<String, Value>, entry: &str, always: &dyn Fn(&str) -> bool) {
    let (container, attr, sub) = locate(out, entry);
    let scope: &mut Map<String, Value> = match &container {
        Some(c) => match out.get_mut(c) {
            Some(Value::Object(m)) => m,
            _ => return,
        },
        None => out,
    };
    let Some(key) = key_of(scope, &attr) else {
        return;
    };
    match sub {
        None => {
            if container.is_some() || !always(&key) {
                scope.remove(&key);
            }
        }
        Some(sub) => {
            if let Some(Value::Object(m)) = scope.get_mut(&key) {
                if let Some(sk) = key_of(m, &sub) {
                    m.remove(&sk);
                }
            }
        }
    }
}

/// The stored document of an incoming user: what the IdP sent minus what the server owns.
pub fn sanitize(mut doc: Map<String, Value>) -> Map<String, Value> {
    doc.retain(|k, _| !NEVER_STORED.iter().any(|n| n.eq_ignore_ascii_case(k)));
    doc
}

fn rfc3339(t: chrono::DateTime<chrono::Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

/// The SCIM `User` of a row. `groups` are the live groups the user is in.
pub fn render_user(state: &AppState, user: &ScimUser, groups: &[&UserGroupRef]) -> Value {
    let base = base_url(state, user.directory_id);
    let mut obj = user.resource.as_object().cloned().unwrap_or_default();
    // The columns are the truth for what they hold.
    obj.insert("id".into(), json!(user.id));
    obj.insert("userName".into(), json!(user.user_name));
    obj.insert("active".into(), json!(user.active));
    match &user.external_id {
        Some(e) => obj.insert("externalId".into(), json!(e)),
        None => obj.remove("externalId"),
    };
    if let Some(d) = &user.display_name {
        obj.insert("displayName".into(), json!(d));
    }
    let mut schemas: Vec<Value> = obj
        .get("schemas")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if !schemas.iter().any(|s| s.as_str() == Some(USER_SCHEMA)) {
        schemas.insert(0, json!(USER_SCHEMA));
    }
    // A schema extension the document carries is named in `schemas` (RFC 7643 section 3.1).
    for key in obj.keys().filter(|k| k.starts_with("urn:")) {
        if !schemas
            .iter()
            .any(|s| s.as_str().is_some_and(|s| s.eq_ignore_ascii_case(key)))
        {
            schemas.push(json!(key));
        }
    }
    obj.insert("schemas".into(), Value::Array(schemas));
    obj.insert(
        "meta".into(),
        json!({
            "resourceType": "User",
            "created": rfc3339(user.created_at),
            "lastModified": rfc3339(user.updated_at),
            "location": format!("{base}/Users/{}", user.id),
        }),
    );
    if !groups.is_empty() {
        obj.insert(
            "groups".into(),
            Value::Array(
                groups
                    .iter()
                    .map(|g| {
                        json!({
                            "value": g.group_id,
                            "display": g.display_name,
                            "$ref": format!("{base}/Groups/{}", g.group_id),
                            "type": "direct",
                        })
                    })
                    .collect(),
            ),
        );
    }
    Value::Object(obj)
}

/// The SCIM `Group` of a row, with its members when asked for.
pub fn render_group(
    state: &AppState,
    group: &ScimGroup,
    members: Option<&[(Uuid, String)]>,
) -> Value {
    let base = base_url(state, group.directory_id);
    let mut obj = group.resource.as_object().cloned().unwrap_or_default();
    obj.insert("id".into(), json!(group.id));
    obj.insert("displayName".into(), json!(group.display_name));
    match &group.external_id {
        Some(e) => obj.insert("externalId".into(), json!(e)),
        None => obj.remove("externalId"),
    };
    obj.insert("schemas".into(), json!([GROUP_SCHEMA]));
    obj.insert(
        "meta".into(),
        json!({
            "resourceType": "Group",
            "created": rfc3339(group.created_at),
            "lastModified": rfc3339(group.updated_at),
            "location": format!("{base}/Groups/{}", group.id),
        }),
    );
    match members {
        Some(members) => {
            obj.insert(
                "members".into(),
                Value::Array(
                    members
                        .iter()
                        .map(|(id, _label)| {
                            json!({
                                "value": id,
                                "$ref": format!("{base}/Users/{id}"),
                                "type": "User",
                            })
                        })
                        .collect(),
                ),
            );
        }
        None => {
            obj.remove("members");
        }
    }
    Value::Object(obj)
}

// ---- an incoming user ---------------------------------------------------------------------

use scim_v2::models::errors::ScimType;

use crate::scim::errors::ScimError;

/// The largest user document this server stores.
const MAX_DOC_BYTES: usize = 64 * 1024;
const MAX_USER_NAME_CHARS: usize = 320;
const MAX_EXTERNAL_ID_CHARS: usize = 255;
const MAX_DISPLAY_NAME_CHARS: usize = 255;

/// An incoming `User` (a `POST` body, a `PUT` body or a patched document), validated, with the
/// attributes the store projects into columns.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedUser {
    pub user_name: String,
    pub external_id: Option<String>,
    /// Lower case; `None` when the document has no usable work address.
    pub work_email: Option<String>,
    /// Why `work_email` is empty although the document listed addresses (`EMAIL_AMBIGUOUS`).
    pub email_note: Option<&'static str>,
    pub active: bool,
    pub display_name: Option<String>,
    /// The document as stored: everything the IdP sent but what the server owns.
    pub resource: Value,
}

fn invalid(detail: &'static str) -> ScimError {
    ScimError::bad_request(ScimType::InvalidValue, detail)
}

fn text(
    value: Option<&Value>,
    max: usize,
    what: &'static str,
) -> Result<Option<String>, ScimError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let s = s.trim();
            if s.is_empty() {
                return Ok(None);
            }
            if s.chars().count() > max || s.chars().any(char::is_control) {
                return Err(invalid(what));
            }
            Ok(Some(s.to_string()))
        }
        Some(_) => Err(invalid(what)),
    }
}

/// An address the way matching reads it: trimmed, lower case, one `@`, no whitespace.
pub fn clean_email(value: &str) -> Option<String> {
    let v = value.trim().to_lowercase();
    let (local, domain) = v.split_once('@')?;
    let ok = !local.is_empty()
        && domain.contains('.')
        && !domain.contains('@')
        && v.len() <= 254
        && !v.chars().any(|c| c.is_whitespace() || c.is_control());
    ok.then_some(v)
}

/// Why a person got no address from their `emails` (kept in the audit row, never the addresses).
pub const EMAIL_AMBIGUOUS: &str = "ambiguous_email";

/// What [`pick_email`] decided.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EmailPick {
    /// Lower case; `None` when no entry gave a usable address.
    address: Option<String>,
    /// Set when the list had several candidates and none could be told apart.
    note: Option<&'static str>,
}

fn entry_is(obj: &Map<String, Value>, key: &str, want: &str) -> bool {
    obj.get(key)
        .and_then(Value::as_str)
        .is_some_and(|t| t.trim().eq_ignore_ascii_case(want))
}

fn entry_is_primary(obj: &Map<String, Value>) -> bool {
    match obj.get("primary") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// The address an `emails` array stands for, in this order (the IdPs differ: Okta and Entra send
/// `work`, authentik's default mapping sends `other` with `primary`):
///
/// 1. the entry typed `work`;
/// 2. else the entry marked `primary: true` (two primaries are ambiguous);
/// 3. else the only entry, when there is exactly one;
/// 4. else none: several addresses that are neither work nor primary are never guessed between,
///    and the person stays `unlinked` with the reason `ambiguous_email`.
///
/// The entry that decides is the one used even when its address is unusable (no fallback past it).
/// Every address stays in the stored document; only the chosen one is matched.
fn pick_email(emails: Option<&Value>) -> Result<EmailPick, ScimError> {
    let list = match emails {
        None | Some(Value::Null) => {
            return Ok(EmailPick {
                address: None,
                note: None,
            })
        }
        Some(Value::Array(list)) => list,
        Some(_) => return Err(invalid("emails must be a list")),
    };
    let mut entries: Vec<&Map<String, Value>> = Vec::new();
    for entry in list {
        let Some(obj) = entry.as_object() else {
            return Err(invalid("an email entry must be an object"));
        };
        if obj.get("value").and_then(Value::as_str).is_some() {
            entries.push(obj);
        }
    }
    let address_of = |obj: &Map<String, Value>| {
        obj.get("value")
            .and_then(Value::as_str)
            .and_then(clean_email)
    };
    let chosen = |address| EmailPick {
        address,
        note: None,
    };
    if let Some(work) = entries.iter().find(|o| entry_is(o, "type", "work")) {
        return Ok(chosen(address_of(work)));
    }
    let primaries: Vec<_> = entries.iter().filter(|o| entry_is_primary(o)).collect();
    match primaries.as_slice() {
        [only] => return Ok(chosen(address_of(only))),
        [_, _, ..] => {
            return Ok(EmailPick {
                address: None,
                note: Some(EMAIL_AMBIGUOUS),
            })
        }
        [] => {}
    }
    match entries.as_slice() {
        [] => Ok(chosen(None)),
        [only] => Ok(chosen(address_of(only))),
        _ => Ok(EmailPick {
            address: None,
            note: Some(EMAIL_AMBIGUOUS),
        }),
    }
}

fn active_of(value: Option<&Value>) -> Result<bool, ScimError> {
    match value {
        None | Some(Value::Null) => Ok(true),
        Some(Value::Bool(b)) => Ok(*b),
        Some(Value::String(s)) if s.trim().eq_ignore_ascii_case("true") => Ok(true),
        Some(Value::String(s)) if s.trim().eq_ignore_ascii_case("false") => Ok(false),
        Some(_) => Err(invalid("active must be true or false")),
    }
}

impl ParsedUser {
    pub fn parse(doc: &Value) -> Result<Self, ScimError> {
        let Some(obj) = doc.as_object() else {
            return Err(ScimError::bad_request(
                ScimType::InvalidSyntax,
                "The body must be a JSON object.",
            ));
        };
        if serde_json::to_vec(doc).map_or(true, |b| b.len() > MAX_DOC_BYTES) {
            return Err(invalid("The user is too large."));
        }
        let user_name = text(
            obj.get("userName"),
            MAX_USER_NAME_CHARS,
            "userName is not valid",
        )?
        .ok_or_else(|| invalid("userName is required"))?;
        let external_id = text(
            obj.get("externalId"),
            MAX_EXTERNAL_ID_CHARS,
            "externalId is not valid",
        )?;
        let display_name = match text(
            obj.get("displayName"),
            MAX_DISPLAY_NAME_CHARS,
            "displayName is not valid",
        )? {
            Some(d) => Some(d),
            None => obj
                .get("name")
                .and_then(Value::as_object)
                .and_then(|n| n.get("formatted"))
                .map(|f| {
                    text(
                        Some(f),
                        MAX_DISPLAY_NAME_CHARS,
                        "name.formatted is not valid",
                    )
                })
                .transpose()?
                .flatten(),
        };
        let mut resource = sanitize(obj.clone());
        match resource.get("schemas") {
            None | Some(Value::Null) => {
                resource.insert("schemas".into(), json!([USER_SCHEMA]));
            }
            Some(Value::Array(list)) if list.iter().all(Value::is_string) => {}
            Some(_) => return Err(invalid("schemas must be a list of strings")),
        }
        let email = pick_email(obj.get("emails"))?;
        Ok(Self {
            user_name,
            external_id,
            work_email: email.address,
            email_note: email.note,
            active: active_of(obj.get("active"))?,
            display_name,
            resource: Value::Object(resource),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_document_is_projected_and_stripped_of_what_the_server_owns() {
        let parsed = ParsedUser::parse(&json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "id": "client-chosen", "meta": {"x": 1}, "groups": [{"value": "g"}], "password": "hunter2",
            "userName": " Asha@X.in ", "externalId": "ext", "active": "False",
            "emails": [{"type": "home", "value": "h@x.in"}, {"type": "WORK", "value": " Asha@X.IN "}],
            "name": {"formatted": "Asha Rao"}
        }))
        .unwrap();
        assert_eq!(parsed.user_name, "Asha@X.in");
        assert_eq!(parsed.work_email.as_deref(), Some("asha@x.in"));
        assert!(!parsed.active);
        assert_eq!(parsed.display_name.as_deref(), Some("Asha Rao"));
        for gone in ["id", "meta", "groups", "password"] {
            assert!(parsed.resource.get(gone).is_none(), "{gone}");
        }
        assert!(
            parsed.resource.get("emails").is_some(),
            "other addresses stay in the document"
        );
    }

    #[test]
    fn what_is_missing_or_malformed_is_refused() {
        for doc in [
            json!({}),
            json!({"userName": ""}),
            json!({"userName": 3}),
            json!({"userName": "a", "active": "maybe"}),
            json!({"userName": "a", "emails": "x"}),
            json!({"userName": "a", "emails": ["x"]}),
            json!({"userName": "a", "schemas": [1]}),
            json!({"userName": "a\u{0}b"}),
            json!([1]),
        ] {
            assert!(ParsedUser::parse(&doc).is_err(), "{doc}");
        }
        assert_eq!(
            ParsedUser::parse(&json!({"userName": "a"}))
                .unwrap()
                .work_email,
            None
        );
        // An unusable work address is no address, not an error.
        let p = ParsedUser::parse(
            &json!({"userName": "a", "emails": [{"type":"work","value":"nope"}]}),
        )
        .unwrap();
        assert_eq!(p.work_email, None);
    }

    fn pick(emails: Value) -> (Option<String>, Option<&'static str>) {
        let p = ParsedUser::parse(&json!({"userName": "a", "emails": emails})).unwrap();
        (p.work_email, p.email_note)
    }

    #[test]
    fn okta_and_entra_send_a_work_address_and_it_wins() {
        // Okta: work primary, often a second `home`.
        assert_eq!(
            pick(json!([{"value": "Asha@X.in", "type": "work", "primary": true}])),
            (Some("asha@x.in".into()), None)
        );
        // Entra: `work` primary; a second, non-work primary must not take over.
        assert_eq!(
            pick(json!([
                {"type": "home", "primary": true, "value": "home@x.in"},
                {"type": "work", "primary": false, "value": "w@x.in"}
            ])),
            (Some("w@x.in".into()), None)
        );
    }

    #[test]
    fn authentik_sends_other_and_the_single_or_primary_address_is_used() {
        // authentik's default mapping: type "other", primary true (the live test, 3 Nov 2026).
        assert_eq!(
            pick(json!([{"type": "other", "primary": true, "value": "Doc@X.in"}])),
            (Some("doc@x.in".into()), None)
        );
        // The same without `primary`: the only entry.
        assert_eq!(
            pick(json!([{"type": "other", "value": "doc@x.in"}])),
            (Some("doc@x.in".into()), None)
        );
        // No type at all.
        assert_eq!(
            pick(json!([{"value": "doc@x.in"}])),
            (Some("doc@x.in".into()), None)
        );
        // Several, one primary: the primary.
        assert_eq!(
            pick(json!([
                {"type": "other", "value": "a@x.in"},
                {"type": "other", "primary": true, "value": "b@x.in"},
                {"type": "home", "primary": "false", "value": "c@x.in"}
            ])),
            (Some("b@x.in".into()), None)
        );
    }

    #[test]
    fn several_addresses_that_cannot_be_told_apart_are_never_guessed_between() {
        for emails in [
            // Two non-primary, non-work addresses.
            json!([{"type": "other", "value": "a@x.in"}, {"type": "home", "value": "b@x.in"}]),
            // Two primaries, neither work.
            json!([
                {"type": "other", "primary": true, "value": "a@x.in"},
                {"type": "other", "primary": true, "value": "b@x.in"}
            ]),
        ] {
            assert_eq!(
                pick(emails.clone()),
                (None, Some(EMAIL_AMBIGUOUS)),
                "{emails}"
            );
        }
        // Nothing listed, or nothing usable, is not "ambiguous".
        assert_eq!(pick(json!([])), (None, None));
        assert_eq!(
            pick(json!([{"type": "other", "value": "nope"}])),
            (None, None)
        );
        assert_eq!(
            pick(
                json!([{"type": "other", "primary": true, "value": "nope"}, {"type": "x", "value": "b@x.in"}])
            ),
            (None, None),
            "the primary decides even when unusable"
        );
    }
}
