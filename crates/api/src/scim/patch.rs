//! Apply a PATCH (RFC 7644 §3.5.2) to a stored document. `scim_v2` parses the path; this module
//! is the part it does not do: `add`, `replace` and `remove` on the JSON of a user or a group,
//! including the forms Entra and Okta send.
//!
//! Tolerated beyond the RFC, because the two IdPs depend on it:
//! - a path-less `value` object whose keys are paths (`name.givenName`, `emails[type eq "work"].value`,
//!   `urn:...:enterprise:2.0:User:manager`);
//! - `add` or `replace` of a value path that matches nothing creates the entry from the filter's
//!   equalities (`emails[type eq "work"].value` on a user with no work address adds one);
//! - `remove` of a value path that matches nothing succeeds (removing a member twice is not an error).
//!
//! A `remove` with no path is `noTarget` (checked when the request is parsed, `types.rs`).

use scim_v2::filter::{
    AttrExp, AttrPath, CompValue, CompareOp, PatchPath, PatchValuePath, ValFilter,
};
use scim_v2::schema_urns;
use serde_json::{Map, Value};

use super::types::{PatchKind, PatchOperation, PatchRequest};

/// Why a patch could not be applied. Each maps to one RFC 7644 `scimType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchFail {
    /// The path names nothing that can be targeted (`noTarget`).
    NoTarget,
    /// The path does not fit the document (`invalidPath`).
    InvalidPath,
    /// The value does not fit the attribute (`invalidValue`).
    InvalidValue,
}

/// Apply every operation, in order, to `doc` (a JSON object). On an error `doc` is left as the
/// failed operation found it; callers apply to a copy.
pub fn apply(doc: &mut Value, request: &PatchRequest) -> Result<(), PatchFail> {
    let obj = doc.as_object_mut().ok_or(PatchFail::InvalidPath)?;
    for op in &request.operations {
        apply_one(obj, op)?;
    }
    Ok(())
}

fn apply_one(doc: &mut Map<String, Value>, op: &PatchOperation) -> Result<(), PatchFail> {
    match &op.path {
        Some(path) => apply_path(doc, op.kind, path, op.value.as_ref()),
        None => {
            // `remove` with no path was refused when the request was parsed.
            let Some(Value::Object(values)) = &op.value else {
                return Err(PatchFail::InvalidValue);
            };
            for (key, value) in values {
                match key.trim().parse::<PatchPath>() {
                    Ok(path) => apply_path(doc, op.kind, &path, Some(value))?,
                    // A key that is no path is a plain attribute name.
                    Err(_) => set_attr(doc, key, value.clone(), op.kind)?,
                }
            }
            Ok(())
        }
    }
}

fn apply_path(
    doc: &mut Map<String, Value>,
    kind: PatchKind,
    path: &PatchPath,
    value: Option<&Value>,
) -> Result<(), PatchFail> {
    match path {
        PatchPath::Attr(attr) => apply_attr(doc, kind, attr, value),
        PatchPath::Value(vp) => apply_value_path(doc, kind, vp, value),
    }
}

/// The object an attribute lives in: the document, or a schema extension's object.
fn container<'a>(
    doc: &'a mut Map<String, Value>,
    uri: Option<&str>,
    create: bool,
) -> Result<Option<&'a mut Map<String, Value>>, PatchFail> {
    let Some(uri) = uri.filter(|u| {
        !u.eq_ignore_ascii_case(schema_urns::USER) && !u.eq_ignore_ascii_case(schema_urns::GROUP)
    }) else {
        return Ok(Some(doc));
    };
    let key = find_key(doc, uri).unwrap_or_else(|| uri.to_string());
    if !doc.contains_key(&key) {
        if !create {
            return Ok(None);
        }
        doc.insert(key.clone(), Value::Object(Map::new()));
    }
    match doc.get_mut(&key) {
        Some(Value::Object(m)) => Ok(Some(m)),
        _ => Err(PatchFail::InvalidPath),
    }
}

/// The existing key that equals `name` ignoring ASCII case.
fn find_key(map: &Map<String, Value>, name: &str) -> Option<String> {
    map.keys().find(|k| k.eq_ignore_ascii_case(name)).cloned()
}

fn apply_attr(
    doc: &mut Map<String, Value>,
    kind: PatchKind,
    attr: &AttrPath,
    value: Option<&Value>,
) -> Result<(), PatchFail> {
    // A schema extension's own URN as the path (`urn:...:enterprise:2.0:User`) is the whole
    // extension object: scim_v2 reads it as the attribute `User` of the schema `urn:...:2.0`.
    if let (Some(uri), None, true) = (
        attr.uri.as_deref(),
        &attr.sub_attr,
        attr.name.starts_with(|c: char| c.is_ascii_uppercase()),
    ) {
        let whole = format!("{uri}:{}", attr.name);
        let key = find_key(doc, &whole).unwrap_or(whole);
        return match kind {
            PatchKind::Remove => {
                doc.remove(&key);
                Ok(())
            }
            _ => match value {
                Some(Value::Object(fields)) => {
                    let entry = doc.entry(key).or_insert_with(|| Value::Object(Map::new()));
                    match (kind, entry) {
                        (PatchKind::Replace, e) => *e = Value::Object(fields.clone()),
                        (_, Value::Object(existing)) => {
                            for (k, v) in fields {
                                existing.insert(k.clone(), v.clone());
                            }
                        }
                        (_, e) => *e = Value::Object(fields.clone()),
                    }
                    Ok(())
                }
                _ => Err(PatchFail::InvalidValue),
            },
        };
    }
    let create = kind != PatchKind::Remove;
    let Some(c) = container(doc, attr.uri.as_deref(), create)? else {
        return Ok(());
    };
    match (kind, &attr.sub_attr) {
        (PatchKind::Remove, None) => {
            if let Some(k) = find_key(c, &attr.name) {
                c.remove(&k);
            }
            Ok(())
        }
        (PatchKind::Remove, Some(sub)) => {
            if let Some(Value::Object(m)) = find_key(c, &attr.name).and_then(|k| c.get_mut(&k)) {
                if let Some(k) = find_key(m, sub) {
                    m.remove(&k);
                }
            }
            Ok(())
        }
        (_, None) => set_attr(
            c,
            &attr.name,
            value.cloned().ok_or(PatchFail::InvalidValue)?,
            kind,
        ),
        (_, Some(sub)) => {
            let key = find_key(c, &attr.name).unwrap_or_else(|| attr.name.clone());
            let entry = c.entry(key).or_insert_with(|| Value::Object(Map::new()));
            let Value::Object(m) = entry else {
                return Err(PatchFail::InvalidPath);
            };
            let key = find_key(m, sub).unwrap_or_else(|| sub.clone());
            m.insert(key, value.cloned().ok_or(PatchFail::InvalidValue)?);
            Ok(())
        }
    }
}

/// `add` merges into what is there (a list gets the new items, an object the new fields);
/// `replace` sets.
fn set_attr(
    c: &mut Map<String, Value>,
    name: &str,
    value: Value,
    kind: PatchKind,
) -> Result<(), PatchFail> {
    let key = find_key(c, name).unwrap_or_else(|| name.to_string());
    if kind == PatchKind::Remove {
        c.remove(&key);
        return Ok(());
    }
    if kind == PatchKind::Add {
        match (c.get_mut(&key), &value) {
            (Some(Value::Array(existing)), Value::Array(items)) => {
                for item in items {
                    if !existing.contains(item) {
                        existing.push(item.clone());
                    }
                }
                return Ok(());
            }
            (Some(Value::Array(existing)), item) => {
                if !existing.contains(item) {
                    existing.push(item.clone());
                }
                return Ok(());
            }
            (Some(Value::Object(existing)), Value::Object(fields)) => {
                for (k, v) in fields {
                    existing.insert(k.clone(), v.clone());
                }
                return Ok(());
            }
            _ => {}
        }
    }
    c.insert(key, value);
    Ok(())
}

fn apply_value_path(
    doc: &mut Map<String, Value>,
    kind: PatchKind,
    vp: &PatchValuePath,
    value: Option<&Value>,
) -> Result<(), PatchFail> {
    let create = kind != PatchKind::Remove;
    let Some(c) = container(doc, vp.attr.uri.as_deref(), create)? else {
        return Ok(());
    };
    let key = find_key(c, &vp.attr.name);
    if key.is_none() && kind == PatchKind::Remove {
        return Ok(());
    }
    let key = key.unwrap_or_else(|| vp.attr.name.clone());
    let entry = c.entry(key).or_insert_with(|| Value::Array(Vec::new()));
    let Value::Array(items) = entry else {
        return Err(PatchFail::InvalidPath);
    };
    let sub = vp.sub_attr.as_deref();
    match kind {
        PatchKind::Remove => {
            match sub {
                Some(sub) => {
                    for item in items.iter_mut().filter(|i| matches_filter(i, &vp.filter)) {
                        if let Value::Object(m) = item {
                            if let Some(k) = find_key(m, sub) {
                                m.remove(&k);
                            }
                        }
                    }
                }
                None => items.retain(|i| !matches_filter(i, &vp.filter)),
            }
            Ok(())
        }
        PatchKind::Add | PatchKind::Replace => {
            let value = value.ok_or(PatchFail::InvalidValue)?;
            let hits: Vec<usize> = items
                .iter()
                .enumerate()
                .filter(|(_, i)| matches_filter(i, &vp.filter))
                .map(|(n, _)| n)
                .collect();
            if hits.is_empty() {
                // Create the entry from the filter's equalities and the value.
                let mut fresh = equalities(&vp.filter).ok_or(PatchFail::NoTarget)?;
                write_entry(&mut fresh, sub, value, PatchKind::Add)?;
                items.push(Value::Object(fresh));
                return Ok(());
            }
            for n in hits {
                let Some(Value::Object(m)) = items.get_mut(n) else {
                    continue;
                };
                write_entry(m, sub, value, kind)?;
            }
            Ok(())
        }
    }
}

/// Write `value` into one list entry: a sub-attribute of it, or (with no sub-attribute) its fields.
fn write_entry(
    entry: &mut Map<String, Value>,
    sub: Option<&str>,
    value: &Value,
    kind: PatchKind,
) -> Result<(), PatchFail> {
    match (sub, value) {
        (Some(sub), v) => {
            let key = find_key(entry, sub).unwrap_or_else(|| sub.to_string());
            entry.insert(key, v.clone());
            Ok(())
        }
        (None, Value::Object(fields)) => {
            if kind == PatchKind::Replace {
                // Keep what identifies the entry only through the new value.
                entry.clear();
            }
            for (k, v) in fields {
                entry.insert(k.clone(), v.clone());
            }
            Ok(())
        }
        (None, _) => Err(PatchFail::InvalidValue),
    }
}

/// The `attr eq "x"` terms a filter is made of (an `and` of equalities), as an object: the
/// entry a non-matching `add` creates. `None` for any other shape.
fn equalities(filter: &ValFilter) -> Option<Map<String, Value>> {
    fn walk(f: &ValFilter, out: &mut Map<String, Value>) -> Option<()> {
        match f {
            ValFilter::Attr(AttrExp::Comparison(path, CompareOp::Eq, value))
                if path.sub_attr.is_none() =>
            {
                out.insert(path.name.clone(), comp_to_json(value)?);
                Some(())
            }
            ValFilter::And(ops) => {
                for op in ops.as_slice() {
                    walk(op, out)?;
                }
                Some(())
            }
            _ => None,
        }
    }
    let mut out = Map::new();
    walk(filter, &mut out)?;
    Some(out)
}

fn comp_to_json(v: &CompValue) -> Option<Value> {
    Some(match v {
        CompValue::Str(s) => Value::String(s.clone()),
        CompValue::True => Value::Bool(true),
        CompValue::False => Value::Bool(false),
        CompValue::Number(n) => Value::Number(n.clone()),
        CompValue::Null => Value::Null,
    })
}

// ---- filter evaluation over one list entry ------------------------------------------------

/// Whether a list entry satisfies a value filter (RFC 7644 §3.4.2.2 over one object).
pub fn matches_filter(item: &Value, filter: &ValFilter) -> bool {
    let Some(obj) = item.as_object() else {
        return false;
    };
    match filter {
        ValFilter::Attr(exp) => attr_matches(obj, exp),
        ValFilter::Not(inner) => !matches_filter(item, inner),
        ValFilter::And(ops) => ops.as_slice().iter().all(|f| matches_filter(item, f)),
        ValFilter::Or(ops) => ops.as_slice().iter().any(|f| matches_filter(item, f)),
    }
}

fn attr_of<'a>(obj: &'a Map<String, Value>, path: &AttrPath) -> Option<&'a Value> {
    let v = obj
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(&path.name))
        .map(|(_, v)| v)?;
    match &path.sub_attr {
        None => Some(v),
        Some(sub) => v
            .as_object()?
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(sub))
            .map(|(_, v)| v),
    }
}

fn attr_matches(obj: &Map<String, Value>, exp: &AttrExp) -> bool {
    match exp {
        AttrExp::Present(path) => attr_of(obj, path).is_some_and(|v| !v.is_null()),
        AttrExp::Comparison(path, op, expected) => compare(attr_of(obj, path), op, expected),
    }
}

fn compare(actual: Option<&Value>, op: &CompareOp, expected: &CompValue) -> bool {
    use CompareOp::*;
    match (actual, expected) {
        (None | Some(Value::Null), CompValue::Null) => matches!(op, Eq | Le | Ge),
        (Some(Value::Bool(a)), CompValue::True | CompValue::False) => {
            let want = matches!(expected, CompValue::True);
            match op {
                Eq => *a == want,
                Ne => *a != want,
                _ => false,
            }
        }
        (Some(Value::String(a)), CompValue::Str(e)) => {
            let (a, e) = (a.to_lowercase(), e.to_lowercase());
            match op {
                Eq => a == e,
                Ne => a != e,
                Co => a.contains(&e),
                Sw => a.starts_with(&e),
                Ew => a.ends_with(&e),
                Gt => a > e,
                Lt => a < e,
                Ge => a >= e,
                Le => a <= e,
            }
        }
        (Some(Value::Number(a)), CompValue::Number(e)) => {
            let (a, e) = (
                a.as_f64().unwrap_or(f64::NAN),
                e.as_f64().unwrap_or(f64::NAN),
            );
            match op {
                Eq => a == e,
                Ne => a != e,
                Gt => a > e,
                Lt => a < e,
                Ge => a >= e,
                Le => a <= e,
                Co | Sw | Ew => false,
            }
        }
        (Some(_), _) | (None, _) => matches!(op, Ne),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn patch(doc: Value, ops: Value) -> Result<Value, PatchFail> {
        let mut doc = doc;
        let req = PatchRequest::parse(&json!({ "Operations": ops })).expect("a valid request");
        apply(&mut doc, &req).map(|_| doc)
    }

    #[test]
    fn replace_of_active_with_a_string_boolean_sets_it() {
        let out = patch(
            json!({"active": true}),
            json!([{"op": "Replace", "path": "active", "value": "False"}]),
        )
        .unwrap();
        assert_eq!(out["active"], json!(false));
    }

    #[test]
    fn a_pathless_value_with_dotted_keys_sets_nested_fields() {
        let out = patch(
            json!({"name": {"familyName": "Rao"}}),
            json!([{"op": "Add", "value": {"name.givenName": "Asha", "displayName": "Asha Rao"}}]),
        )
        .unwrap();
        assert_eq!(
            out["name"],
            json!({"familyName": "Rao", "givenName": "Asha"})
        );
        assert_eq!(out["displayName"], "Asha Rao");
    }

    #[test]
    fn a_value_path_replaces_only_the_matching_entry() {
        let doc = json!({"emails": [
            {"type": "work", "value": "old@x.in", "primary": true},
            {"type": "home", "value": "home@x.in"}
        ]});
        let out = patch(doc, json!([{"op": "replace", "path": "emails[type eq \"work\"].value", "value": "new@x.in"}])).unwrap();
        assert_eq!(
            out["emails"][0],
            json!({"type": "work", "value": "new@x.in", "primary": true})
        );
        assert_eq!(
            out["emails"][1],
            json!({"type": "home", "value": "home@x.in"})
        );
    }

    #[test]
    fn a_value_path_with_no_match_creates_the_entry_from_the_filter() {
        let out = patch(
            json!({}),
            json!([{"op": "add", "path": "emails[type eq \"work\"].value", "value": "a@x.in"}]),
        )
        .unwrap();
        assert_eq!(out["emails"], json!([{"type": "work", "value": "a@x.in"}]));
        // A filter that is not equalities cannot make an entry.
        let err = patch(
            json!({}),
            json!([{"op": "add", "path": "emails[value co \"x\"].value", "value": "a"}]),
        )
        .unwrap_err();
        assert_eq!(err, PatchFail::NoTarget);
    }

    #[test]
    fn remove_takes_an_attribute_a_sub_attribute_or_matching_entries() {
        let doc = json!({"title": "Dr", "name": {"givenName": "A", "familyName": "R"},
            "emails": [{"type": "work", "value": "w@x.in"}, {"type": "home", "value": "h@x.in"}]});
        let out = patch(
            doc,
            json!([
                {"op": "remove", "path": "title"},
                {"op": "remove", "path": "name.givenName"},
                {"op": "remove", "path": "emails[type eq \"home\"]"},
                {"op": "remove", "path": "emails[type eq \"nothing\"]"}
            ]),
        )
        .unwrap();
        assert!(out.get("title").is_none());
        assert_eq!(out["name"], json!({"familyName": "R"}));
        assert_eq!(out["emails"], json!([{"type": "work", "value": "w@x.in"}]));
    }

    #[test]
    fn add_to_a_list_appends_without_duplicating_and_to_an_object_merges() {
        let doc = json!({"roles": ["a"], "name": {"givenName": "A"}});
        let out = patch(
            doc,
            json!([
                {"op": "add", "path": "roles", "value": ["a", "b"]},
                {"op": "add", "path": "name", "value": {"familyName": "R"}}
            ]),
        )
        .unwrap();
        assert_eq!(out["roles"], json!(["a", "b"]));
        assert_eq!(out["name"], json!({"givenName": "A", "familyName": "R"}));
    }

    #[test]
    fn extension_attributes_live_under_their_schema() {
        let urn = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
        let out = patch(
            json!({}),
            json!([
                {"op": "add", "path": format!("{urn}:department"), "value": "ENT"},
                {"op": "add", "value": {format!("{urn}:manager"): {"value": "m1"}}}
            ]),
        )
        .unwrap();
        assert_eq!(out[urn]["department"], "ENT");
        assert_eq!(out[urn]["manager"], json!({"value": "m1"}));
        // The core schema's own prefix is the document itself.
        let out = patch(
            json!({}),
            json!([{"op": "replace", "path": "urn:ietf:params:scim:schemas:core:2.0:User:userName", "value": "x"}]),
        )
        .unwrap();
        assert_eq!(out["userName"], "x");
    }

    #[test]
    fn an_extensions_own_urn_is_the_whole_extension() {
        let urn = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
        let doc = json!({urn: {"department": "ENT", "division": "D"}});
        let out = patch(doc.clone(), json!([{"op": "remove", "path": urn}])).unwrap();
        assert!(out.get(urn).is_none());
        let out = patch(
            doc.clone(),
            json!([{"op": "replace", "path": urn, "value": {"manager": {"value": "m"}}}]),
        )
        .unwrap();
        assert_eq!(out[urn], json!({"manager": {"value": "m"}}));
        let out = patch(
            doc,
            json!([{"op": "add", "path": urn, "value": {"manager": {"value": "m"}}}]),
        )
        .unwrap();
        assert_eq!(out[urn]["department"], "ENT");
        assert_eq!(out[urn]["manager"], json!({"value": "m"}));
    }

    #[test]
    fn attribute_names_match_ignoring_case_and_keep_the_documents_casing() {
        let out = patch(
            json!({"userName": "a"}),
            json!([{"op": "replace", "path": "USERNAME", "value": "b"}]),
        )
        .unwrap();
        assert_eq!(out, json!({"userName": "b"}));
    }

    #[test]
    fn a_value_for_a_list_that_is_not_one_is_an_invalid_path_and_a_scalar_entry_value_is_invalid() {
        let err = patch(
            json!({"emails": "x"}),
            json!([{"op": "add", "path": "emails[type eq \"work\"].value", "value": "a"}]),
        )
        .unwrap_err();
        assert_eq!(err, PatchFail::InvalidPath);
        let err = patch(
            json!({"emails": [{"type": "work"}]}),
            json!([{"op": "replace", "path": "emails[type eq \"work\"]", "value": "x"}]),
        )
        .unwrap_err();
        assert_eq!(err, PatchFail::InvalidValue);
    }
}
