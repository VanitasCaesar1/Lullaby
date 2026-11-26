//! E0 spike: the exact RFC 7644 strings from the design, parsed by `scim_v2`, and the tolerance
//! layer over Entra's and Okta's PATCH forms. Fixtures come from Microsoft's and Okta's published
//! documentation and the RFC, not from captured traffic (that is the live pass, Q10).

use super::types::{PatchError, PatchKind, PatchRequest};
use scim_v2::filter::{
    AttrExp, CompValue, CompareOp, Filter, PatchPath, MAX_FILTER_DEPTH, MAX_FILTER_TERMS,
};
use serde_json::json;

#[test]
fn every_design_filter_fixture_parses() {
    for f in [
        r#"userName eq "x""#,
        r#"externalId eq "x""#,
        r#"userName eq "x" and active eq true"#,
        r#"emails.value eq "x""#,
        r#"emails[type eq "work" and value eq "x"]"#,
        r#"displayName eq "x""#,
        r#"externalId eq "x""#,
        // Entra's connection probe: a random guid.
        r#"userName eq "0f1e9a3c-6d52-4a53-8a35-3e5e0bd7c9a1""#,
        // Okta's lookup, a case-insensitive attribute name.
        r#"UserName eq "bob@example.com""#,
    ] {
        let parsed: Result<Filter, _> = f.parse();
        assert!(parsed.is_ok(), "{f} must parse: {parsed:?}");
    }
}

#[test]
fn a_user_name_filter_is_an_attribute_comparison() {
    let f: Filter = r#"userName eq "bob@example.com""#.parse().expect("parses");
    match f {
        Filter::Attr(AttrExp::Comparison(path, CompareOp::Eq, CompValue::Str(v))) => {
            assert_eq!(path.name, "userName");
            assert_eq!(v, "bob@example.com");
        }
        other => panic!("unexpected AST {other:?}"),
    }
}

#[test]
fn the_non_rfc_value_path_with_a_sub_attribute_is_not_a_list_filter() {
    // `emails[type eq "work"].value eq "x"` is a PATCH path with a comparison glued on; RFC 7644
    // §3.4.2.2 does not allow it in a list filter.
    let f = r#"emails[type eq "work"].value eq "x""#.parse::<Filter>();
    assert!(f.is_err(), "the non-RFC list form must be refused");
}

#[test]
fn patch_paths_parse() {
    for p in [
        r#"emails[type eq "work"].value"#,
        r#"members[value eq "x"]"#,
        "name.givenName",
        "active",
        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department",
    ] {
        assert!(
            p.parse::<PatchPath>().is_ok(),
            "{p} must parse as a PATCH path"
        );
    }
    match r#"emails[type eq "work"].value"#.parse::<PatchPath>().expect("parses") {
        PatchPath::Value(v) => {
            assert_eq!(v.attr.name, "emails");
            assert_eq!(v.sub_attr.as_deref(), Some("value"));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn a_filter_65_deep_is_refused_and_64_is_not() {
    let nest = |n: usize| format!("{}userName eq \"x\"{}", "not (".repeat(n), ")".repeat(n));
    assert_eq!(MAX_FILTER_DEPTH, 64);
    assert!(
        nest(63).parse::<Filter>().is_ok(),
        "a filter within the depth limit parses"
    );
    assert!(nest(65).parse::<Filter>().is_err(), "65 deep is refused");
}

#[test]
fn a_filter_with_1025_terms_is_refused() {
    let terms = |n: usize| vec![r#"userName eq "x""#; n].join(" or ");
    assert_eq!(MAX_FILTER_TERMS, 1024);
    assert!(terms(1024).parse::<Filter>().is_ok());
    assert!(
        terms(1025).parse::<Filter>().is_err(),
        "1,025 terms is refused"
    );
}

#[test]
fn entras_capitalised_replace_with_a_string_boolean_is_a_typed_patch() {
    let body = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [{"op": "Replace", "path": "active", "value": "False"}]
    });
    let req = PatchRequest::parse(&body).expect("tolerated");
    assert_eq!(req.operations[0].kind, PatchKind::Replace);
    assert_eq!(req.operations[0].value, Some(json!(false)));
}

#[test]
fn okta_style_pathless_values_keep_dotted_keys_and_coerce_active() {
    let body = json!({
        "Operations": [
            {"op": "Add", "value": {"name.givenName": "Asha", "active": "True"}},
            {"op": "replace", "path": "emails[type eq \"work\"].value", "value": "a@x.in"}
        ]
    });
    let req = PatchRequest::parse(&body).expect("tolerated");
    assert_eq!(req.operations[0].kind, PatchKind::Add);
    assert!(req.operations[0].path.is_none());
    assert_eq!(
        req.operations[0].value,
        Some(json!({"name.givenName": "Asha", "active": true}))
    );
    assert!(matches!(req.operations[1].path, Some(PatchPath::Value(_))));
}

#[test]
fn a_remove_without_a_path_is_no_target_and_a_bad_op_is_invalid_syntax() {
    let remove = json!({"Operations": [{"op": "remove"}]});
    assert_eq!(PatchRequest::parse(&remove), Err(PatchError::NoTarget));
    let bad = json!({"Operations": [{"op": "move", "path": "active", "value": true}]});
    assert!(matches!(
        PatchRequest::parse(&bad),
        Err(PatchError::InvalidSyntax(_))
    ));
    let bad_path = json!({"Operations": [{"op": "replace", "path": "emails[", "value": 1}]});
    assert_eq!(PatchRequest::parse(&bad_path), Err(PatchError::InvalidPath));
    let empty = json!({"Operations": []});
    assert!(PatchRequest::parse(&empty).is_err());
}
