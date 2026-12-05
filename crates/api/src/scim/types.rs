//! Typed SCIM requests, with the tolerance layer for the forms Entra ID and Okta send.
//!
//! `scim_v2` parses the filter and PATCH-path grammar. It does not apply a PATCH and it does not
//! take Entra's capitalised `"op": "Replace"` or its string booleans, so this module does.

use scim_v2::filter::PatchPath;
use serde_json::Value;

/// What a PATCH operation does (RFC 7644 §3.5.2.1 to 3.5.2.3). The wire word is case-insensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchKind {
    Add,
    Remove,
    Replace,
}

/// One PATCH operation: a kind, an optional parsed path and an optional value.
#[derive(Debug, Clone, PartialEq)]
pub struct PatchOperation {
    pub kind: PatchKind,
    pub path: Option<PatchPath>,
    pub value: Option<Value>,
}

/// A parsed PatchOp message.
#[derive(Debug, Clone, PartialEq)]
pub struct PatchRequest {
    pub operations: Vec<PatchOperation>,
}

/// The most operations one PATCH may carry. Each can scan a whole group or document under a row
/// lock, so an unbounded list (the body limit alone allows tens of thousands) is a stall.
/// RFC 7644's ServiceProviderConfig has no field for it (`bulk.maxOperations` is Bulk's), so it is
/// documented in `site/content/docs/enterprise/scim.mdx` instead.
pub const MAX_PATCH_OPERATIONS: usize = 1_000;

/// Why a PATCH body was refused. Each variant maps to one RFC 7644 §3.12 `scimType`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchError {
    /// Not a PatchOp message, or an operation with an unknown `op` (`invalidSyntax`).
    InvalidSyntax(&'static str),
    /// The `path` is not RFC 7644 §3.5.2 grammar (`invalidPath`).
    InvalidPath,
    /// A `remove` with no `path` (`noTarget`).
    NoTarget,
    /// An `add` or `replace` with no value (`invalidValue`).
    InvalidValue(&'static str),
    /// More than [`MAX_PATCH_OPERATIONS`] operations (`413`).
    TooManyOperations,
}

impl PatchRequest {
    /// Parses the body of a `PATCH` request.
    ///
    /// Tolerated: `Operations` or `operations`; `op` in any letter case; a missing `schemas`;
    /// a string boolean (`"True"`, `"False"`) for `active`, as a path value and as a key of a
    /// path-less value object.
    pub fn parse(body: &Value) -> Result<Self, PatchError> {
        let operations = body
            .as_object()
            .and_then(|o| {
                o.iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("operations"))
                    .map(|(_, v)| v)
            })
            .and_then(Value::as_array)
            .ok_or(PatchError::InvalidSyntax("Operations is missing"))?;
        if operations.is_empty() {
            return Err(PatchError::InvalidSyntax("Operations is empty"));
        }
        if operations.len() > MAX_PATCH_OPERATIONS {
            return Err(PatchError::TooManyOperations);
        }
        operations
            .iter()
            .map(PatchOperation::parse)
            .collect::<Result<Vec<_>, _>>()
            .map(|operations| Self { operations })
    }
}

impl PatchOperation {
    fn parse(raw: &Value) -> Result<Self, PatchError> {
        let obj = raw
            .as_object()
            .ok_or(PatchError::InvalidSyntax("an operation is not an object"))?;
        let kind = match obj
            .get("op")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("add") => PatchKind::Add,
            Some("remove") => PatchKind::Remove,
            Some("replace") => PatchKind::Replace,
            _ => {
                return Err(PatchError::InvalidSyntax(
                    "op is not add, remove or replace",
                ))
            }
        };
        let path = match obj.get("path") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.trim().is_empty() => None,
            Some(Value::String(s)) => Some(
                s.trim()
                    .parse::<PatchPath>()
                    .map_err(|_| PatchError::InvalidPath)?,
            ),
            Some(_) => return Err(PatchError::InvalidPath),
        };
        let mut value = match obj.get("value") {
            None | Some(Value::Null) => None,
            Some(v) => Some(v.clone()),
        };
        match kind {
            PatchKind::Remove if path.is_none() => return Err(PatchError::NoTarget),
            PatchKind::Add | PatchKind::Replace if value.is_none() => {
                return Err(PatchError::InvalidValue("the operation has no value"));
            }
            _ => {}
        }
        if let Some(v) = value.as_mut() {
            coerce_active(path.as_ref(), v);
        }
        Ok(Self { kind, path, value })
    }
}

/// Entra sends `"active": "False"`. Turn a string boolean into a boolean wherever the attribute is
/// `active`: the value of the path `active`, or the `active` key of a path-less object.
fn coerce_active(path: Option<&PatchPath>, value: &mut Value) {
    fn to_bool(v: &mut Value) {
        if let Value::String(s) = v {
            match s.trim().to_ascii_lowercase().as_str() {
                "true" => *v = Value::Bool(true),
                "false" => *v = Value::Bool(false),
                _ => {}
            }
        }
    }
    match path {
        Some(PatchPath::Attr(a))
            if a.uri.is_none() && a.sub_attr.is_none() && a.name.eq_ignore_ascii_case("active") =>
        {
            to_bool(value)
        }
        None => {
            if let Value::Object(map) = value {
                for (k, v) in map.iter_mut() {
                    if k.eq_ignore_ascii_case("active") {
                        to_bool(v);
                    }
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn ops(n: usize) -> Value {
        json!({"Operations": (0..n)
            .map(|_| json!({"op": "replace", "path": "displayName", "value": "x"}))
            .collect::<Vec<_>>()})
    }

    #[test]
    fn a_patch_may_carry_1000_operations_and_not_one_more() {
        assert_eq!(
            PatchRequest::parse(&ops(MAX_PATCH_OPERATIONS))
                .unwrap()
                .operations
                .len(),
            MAX_PATCH_OPERATIONS
        );
        assert_eq!(
            PatchRequest::parse(&ops(MAX_PATCH_OPERATIONS + 1)),
            Err(PatchError::TooManyOperations)
        );
    }
}
