//! A SCIM list filter (RFC 7644 §3.4.2.2), parsed by `scim_v2`, reduced to the equalities the
//! store can answer. The result is a typed [`UserCond`] list, never SQL text: the store maps each
//! variant to a column of its own choosing and binds the value, so a filter value cannot reach a
//! statement as text.
//!
//! Supported: `userName`, `externalId`, `displayName`, `active`, `emails.value` and
//! `emails[type eq "work" and value eq "x"]` with `eq`, joined by `and`. Anything else (an
//! unknown attribute, another operator, `or`, `not`, `pr`, a sub-attribute of `name`, the non-RFC
//! `emails[type eq "work"].value eq "x"`) is `invalidFilter`.

use lullaby_storage::scim::{GroupCond, UserCond};
use scim_v2::filter::{
    AttrExp, AttrPath, CompValue, CompareOp, Filter, Operands, ValFilter, ValuePath,
};
use scim_v2::schema_urns;

/// The longest raw filter this server parses.
pub const MAX_FILTER_CHARS: usize = 2000;

/// Why a filter is refused. Both are `400 invalidFilter`; the text is fixed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterError {
    /// Not RFC 7644 filter grammar (or past its depth or term limit).
    Syntax,
    /// Valid grammar this server does not answer.
    Unsupported,
}

impl FilterError {
    pub fn detail(self) -> &'static str {
        match self {
            Self::Syntax => "The filter could not be parsed.",
            Self::Unsupported => "This filter is not supported.",
        }
    }
}

/// Parse a group `filter` parameter: `displayName eq` and `externalId eq`, joined by `and`.
pub fn group_conditions(raw: &str) -> Result<Vec<GroupCond>, FilterError> {
    if raw.chars().count() > MAX_FILTER_CHARS {
        return Err(FilterError::Syntax);
    }
    let filter: Filter = raw.parse().map_err(|_| FilterError::Syntax)?;
    let mut flat = Vec::new();
    collect_attrs(&filter, &mut flat)?;
    flat.into_iter()
        .map(|exp| {
            let AttrExp::Comparison(path, CompareOp::Eq, value) = exp else {
                return Err(FilterError::Unsupported);
            };
            if is_attr(path, "displayName") {
                Ok(GroupCond::DisplayName(string(value)?))
            } else if is_attr(path, "externalId") {
                Ok(GroupCond::ExternalId(string(value)?))
            } else {
                Err(FilterError::Unsupported)
            }
        })
        .collect()
}

fn collect_attrs<'a>(filter: &'a Filter, out: &mut Vec<&'a AttrExp>) -> Result<(), FilterError> {
    match filter {
        Filter::Attr(exp) => out.push(exp),
        Filter::And(ops) => {
            for op in ops.as_slice() {
                collect_attrs(op, out)?;
            }
        }
        _ => return Err(FilterError::Unsupported),
    }
    Ok(())
}

/// Parse a raw `filter` parameter into equalities.
pub fn user_conditions(raw: &str) -> Result<Vec<UserCond>, FilterError> {
    if raw.chars().count() > MAX_FILTER_CHARS {
        return Err(FilterError::Syntax);
    }
    let filter: Filter = raw.parse().map_err(|_| FilterError::Syntax)?;
    let mut out = Vec::new();
    collect(&filter, &mut out)?;
    Ok(out)
}

fn collect(filter: &Filter, out: &mut Vec<UserCond>) -> Result<(), FilterError> {
    match filter {
        Filter::Attr(exp) => out.push(condition(exp)?),
        Filter::And(ops) => {
            for op in ops.as_slice() {
                collect(op, out)?;
            }
        }
        Filter::ValuePath(vp) => out.push(email_value_path(vp)?),
        Filter::Or(_) | Filter::Not(_) => return Err(FilterError::Unsupported),
    }
    Ok(())
}

/// Whether `path` names `name` with no sub-attribute, in the core schema or none.
fn is_attr(path: &AttrPath, name: &str) -> bool {
    path.sub_attr.is_none() && path.name.eq_ignore_ascii_case(name) && core_or_bare(path)
}

fn core_or_bare(path: &AttrPath) -> bool {
    path.uri
        .as_deref()
        .is_none_or(|u| u.eq_ignore_ascii_case(schema_urns::USER))
}

fn string(value: &CompValue) -> Result<String, FilterError> {
    match value {
        CompValue::Str(s) => Ok(s.clone()),
        _ => Err(FilterError::Unsupported),
    }
}

fn boolean(value: &CompValue) -> Result<bool, FilterError> {
    match value {
        CompValue::True => Ok(true),
        CompValue::False => Ok(false),
        // Some IdPs quote the boolean.
        CompValue::Str(s) if s.eq_ignore_ascii_case("true") => Ok(true),
        CompValue::Str(s) if s.eq_ignore_ascii_case("false") => Ok(false),
        _ => Err(FilterError::Unsupported),
    }
}

fn email(value: &str) -> String {
    value.trim().to_lowercase()
}

fn condition(exp: &AttrExp) -> Result<UserCond, FilterError> {
    let AttrExp::Comparison(path, op, value) = exp else {
        return Err(FilterError::Unsupported);
    };
    if *op != CompareOp::Eq {
        return Err(FilterError::Unsupported);
    }
    if is_attr(path, "userName") {
        Ok(UserCond::UserName(string(value)?))
    } else if is_attr(path, "externalId") {
        Ok(UserCond::ExternalId(string(value)?))
    } else if is_attr(path, "displayName") {
        Ok(UserCond::DisplayName(string(value)?))
    } else if is_attr(path, "active") {
        Ok(UserCond::Active(boolean(value)?))
    } else if path.name.eq_ignore_ascii_case("emails")
        && path
            .sub_attr
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("value"))
        && core_or_bare(path)
    {
        Ok(UserCond::WorkEmail(email(&string(value)?)))
    } else {
        Err(FilterError::Unsupported)
    }
}

/// `emails[value eq "x"]`, optionally with `type eq "work"` (in either order).
fn email_value_path(vp: &ValuePath) -> Result<UserCond, FilterError> {
    if !is_attr(&vp.attr, "emails") {
        return Err(FilterError::Unsupported);
    }
    let mut value = None;
    let mut kind_ok = true;
    let mut parts: Vec<&ValFilter> = Vec::new();
    match vp.filter.as_ref() {
        ValFilter::And(ops) => parts.extend(ops_slice(ops)),
        other => parts.push(other),
    }
    for part in parts {
        let ValFilter::Attr(AttrExp::Comparison(path, CompareOp::Eq, v)) = part else {
            return Err(FilterError::Unsupported);
        };
        if path.uri.is_some() || path.sub_attr.is_some() {
            return Err(FilterError::Unsupported);
        }
        if path.name.eq_ignore_ascii_case("value") {
            if value.replace(email(&string(v)?)).is_some() {
                return Err(FilterError::Unsupported);
            }
        } else if path.name.eq_ignore_ascii_case("type") {
            kind_ok &= string(v)?.eq_ignore_ascii_case("work");
        } else {
            return Err(FilterError::Unsupported);
        }
    }
    let value = value.ok_or(FilterError::Unsupported)?;
    // Only the work address is stored; a filter for another type finds nothing.
    Ok(if kind_ok {
        UserCond::WorkEmail(value)
    } else {
        UserCond::WorkEmail(String::new())
    })
}

fn ops_slice(ops: &Operands<ValFilter>) -> &[ValFilter] {
    ops.as_slice()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_supported_forms_become_equalities() {
        assert_eq!(
            user_conditions(r#"userName eq "A@x.in" and active eq true"#),
            Ok(vec![
                UserCond::UserName("A@x.in".into()),
                UserCond::Active(true)
            ])
        );
        assert_eq!(
            user_conditions(r#"emails[type eq "work" and value eq "A@X.in"]"#),
            Ok(vec![UserCond::WorkEmail("a@x.in".into())])
        );
        assert_eq!(
            user_conditions(r#"urn:ietf:params:scim:schemas:core:2.0:User:userName eq "x""#),
            Ok(vec![UserCond::UserName("x".into())])
        );
    }

    #[test]
    fn group_filters_are_display_name_and_external_id() {
        assert_eq!(
            group_conditions(r#"displayName eq "Engineers" and externalId eq "g-1""#),
            Ok(vec![
                GroupCond::DisplayName("Engineers".into()),
                GroupCond::ExternalId("g-1".into())
            ])
        );
        for f in [
            r#"members.value eq "x""#,
            r#"displayName co "D""#,
            r#"userName eq "x""#,
        ] {
            assert_eq!(group_conditions(f), Err(FilterError::Unsupported), "{f}");
        }
        assert_eq!(group_conditions("displayName eq"), Err(FilterError::Syntax));
    }

    #[test]
    fn nothing_else_is_answered() {
        for f in [
            r#"userName co "a""#,
            r#"userName pr"#,
            r#"userName eq "a" or userName eq "b""#,
            r#"not (userName eq "a")"#,
            r#"name.givenName eq "a""#,
            r#"emails[type eq "work" and primary eq true]"#,
            r#"userName eq 3"#,
            r#"active eq "maybe""#,
        ] {
            assert_eq!(user_conditions(f), Err(FilterError::Unsupported), "{f}");
        }
        for f in [
            "",
            "userName eq",
            r#"emails[type eq "work"].value eq "x""#,
            "(((",
        ] {
            assert_eq!(user_conditions(f), Err(FilterError::Syntax), "{f:?}");
        }
    }
}
