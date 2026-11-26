//! OR0 of the custom roles design: every source file that reads `organization_member_roles` (the
//! template role holders) or `organization_member_custom_roles` (the custom role holders) is
//! named here with what it does about custom roles. A new file that reads either table fails
//! this test until someone decides, in one place, whether custom roles must be unioned in
//! ("union": a missed site under-grants, or under-classifies a privileged holder), shown beside
//! the template roles ("display"), written ("write"), or deliberately left alone ("unchanged").
//! The per-statement classification is in the commit body of OR1; this is the per-file guard.
//!
//! No database needed.

use std::fs;
use std::path::{Path, PathBuf};

/// `(file under crates/, classification)`. Files that read `organization_member_roles`.
const TEMPLATE_HOLDER_READERS: &[(&str, &str)] = &[
    // MEMBER_SELECT: display (custom_roles beside role_names, never inside it);
    // privileged_account_sql, effective_scopes, direct_scopes, user_tenants: union;
    // set_member_roles, invitation accept: write; list_member_roles, join_via_jit,
    // mirror_legacy_role, sync_legacy_member_columns: unchanged (template only).
    (
        "storage/src/organizations.rs",
        "union, display, write, unchanged",
    ),
    // put_seat: write (Q-R6: also removes the administrative custom roles); a read at the
    // member listing: unchanged.
    ("storage/src/directory.rs", "write, unchanged"),
    // classified_links_sql: union (a custom role holding an administrative scope is 'admin').
    ("storage/src/sso_links.rs", "union"),
    // memberships in the console user detail: template names only, unchanged.
    ("storage/src/user_admin.rs", "unchanged"),
    // ERASED_TABLES: the custom holder table is listed beside it.
    ("storage/src/erasure.rs", "write (erasure list)"),
    // SCIM phase E. The exemption reads (`is_exempt`, the dry run and the unknown-seat list) look
    // for an `owner` row only (founder 2 Nov 2026): a custom role is never an owner, so it
    // exempts nobody, unchanged on purpose. `sync_idp_roles_in` writes `idp` rows of
    // template roles only; a group mapping cannot name a custom role.
    (
        "storage/src/scim.rs",
        "unchanged (template only, idp provenance)",
    ),
    // The access catalog counts a template role's seats (list, "in use" on delete) and bumps
    // its holders' `authz_version` when its scopes change: about the template role itself, so
    // custom roles are not unioned in, unchanged on purpose. Its scope rules read the custom
    // role scope table, never the holder table.
    (
        "storage/src/access_catalog.rs",
        "unchanged (template role holders only)",
    ),
    // Action strings, not SQL.
    ("storage/src/audit.rs", "n/a"),
    // A doc comment.
    ("common/src/organization.rs", "n/a"),
];

/// Files that read `organization_member_custom_roles`.
const CUSTOM_HOLDER_READERS: &[(&str, &str)] = &[
    ("storage/src/org_custom_roles.rs", "the store"),
    // ERASED_TABLES: the person's holder rows are deleted and counted in the proof.
    ("storage/src/erasure.rs", "write (erasure list)"),
    // put_seat: write (Q-R6: removes the member's administrative custom roles).
    ("storage/src/directory.rs", "write"),
    // member_role_scopes_sql (union), privileged_account_sql (union), MEMBER_SELECT (display),
    // write_member_roles and the invitation accept (write).
    ("storage/src/organizations.rs", "union, display, write"),
];

fn crates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .expect("crates directory")
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            // Tests may name a table to set up or inspect it; only shipped sources count.
            if path
                .file_name()
                .is_some_and(|n| n == "tests" || n == "target")
            {
                continue;
            }
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs")
            && !path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().ends_with("_tests.rs"))
        {
            // `*_tests.rs` files inside `src/` are test code too.
            out.push(path);
        }
    }
}

fn files_naming(needle: &str) -> Vec<String> {
    let root = crates_dir();
    let mut files = Vec::new();
    rust_sources(&root, &mut files);
    let mut hits: Vec<String> = files
        .into_iter()
        .filter(|p| fs::read_to_string(p).is_ok_and(|s| s.contains(needle)))
        .filter_map(|p| p.strip_prefix(&root).ok().map(|r| r.display().to_string()))
        .collect();
    hits.sort();
    hits
}

fn check(needle: &str, listed: &[(&str, &str)]) {
    let found = files_naming(needle);
    let mut want: Vec<String> = listed.iter().map(|(f, _)| f.to_string()).collect();
    want.sort();
    let unclassified: Vec<_> = found.iter().filter(|f| !want.contains(f)).collect();
    assert!(
        unclassified.is_empty(),
        "{unclassified:?} read {needle}: decide whether custom roles must be unioned in, then \
         add the file to the list in this test with its classification"
    );
    let stale: Vec<_> = want.iter().filter(|f| !found.contains(f)).collect();
    assert!(
        stale.is_empty(),
        "{stale:?} no longer read {needle}: drop them from the list"
    );
}

#[test]
fn every_reader_of_member_roles_is_classified() {
    check("organization_member_roles", TEMPLATE_HOLDER_READERS);
}

#[test]
fn every_reader_of_member_custom_roles_is_classified() {
    check("organization_member_custom_roles", CUSTOM_HOLDER_READERS);
}
