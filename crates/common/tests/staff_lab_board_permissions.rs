//! The front-desk ("staff") clinic role must be able to read the lab board
//! (`lab:orders:read`) and nothing clinical beyond it. The role grants live in
//! SQL migrations, so this reads them as text: no database needed.

use std::fs;
use std::path::PathBuf;

fn migrations() -> Vec<(String, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../migrations");
    let mut files: Vec<_> = fs::read_dir(&dir)
        .expect("migrations dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().map(|x| x == "sql").unwrap_or(false))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                fs::read_to_string(&p).unwrap(),
            )
        })
        .collect()
}

/// Permission names an INSERT ... role_permissions statement grants to `role`
/// (clinic org) in one migration. Handles the two shapes the repo uses:
/// `p.name IN ('a', 'b', ...)` and `p.name = 'a'`.
fn granted(sql: &str, role: &str) -> Vec<String> {
    let mut out = Vec::new();
    let marker = format!("r.name = '{}' AND r.org_type = 'clinic'", role);
    let mut rest = sql;
    while let Some(i) = rest.find(&marker) {
        let after = &rest[i + marker.len()..];
        // The permission list ends at the statement's terminator.
        let stmt_end = after.find(';').unwrap_or(after.len());
        let stmt = &after[..stmt_end];
        let mut chars = stmt.split('\'');
        chars.next();
        for (n, piece) in chars.enumerate() {
            if n % 2 == 0 && piece.contains(':') {
                out.push(piece.to_string());
            }
        }
        rest = &after[stmt_end..];
    }
    out
}

fn effective(role: &str) -> Vec<String> {
    let mut perms = Vec::new();
    for (_, sql) in migrations() {
        perms.extend(granted(&sql, role));
    }
    perms.sort();
    perms.dedup();
    perms
}

#[test]
fn staff_can_read_the_lab_board() {
    let perms = effective("staff");
    assert!(
        perms.iter().any(|p| p == "lab:orders:read"),
        "staff must hold lab:orders:read, has {perms:?}"
    );
}

#[test]
fn staff_gets_no_emr_or_lab_result_access() {
    let perms = effective("staff");
    for forbidden in [
        "patients:read_emr",
        "patients:write_emr",
        "lab:results:read",
        "lab:results:write",
        "lab:orders:create",
        "prescriptions:read",
        "prescriptions:create",
    ] {
        assert!(
            !perms.iter().any(|p| p == forbidden),
            "staff must not hold {forbidden}, has {perms:?}"
        );
    }
}

#[test]
fn staff_keeps_its_existing_front_desk_grants() {
    let perms = effective("staff");
    for needed in [
        "clinic:read",
        "appointments:checkin",
        "appointments:create",
        "patients:read",
        "patients:search",
        "tokens:write",
    ] {
        assert!(
            perms.iter().any(|p| p == needed),
            "lost {needed}: {perms:?}"
        );
    }
}

#[test]
fn every_permission_granted_to_staff_exists() {
    let defined: String = migrations()
        .into_iter()
        .map(|(_, sql)| sql)
        .collect::<Vec<_>>()
        .join("\n");
    for p in effective("staff") {
        assert!(
            defined.contains(&format!("('{p}'")),
            "{p} is granted but never defined in permissions"
        );
    }
}

#[test]
fn the_grant_lives_in_its_own_idempotent_migration() {
    let (name, sql) = migrations()
        .into_iter()
        .find(|(_, sql)| sql.contains("lab:orders:read") && sql.contains("r.name = 'staff'"))
        .expect("a migration grants lab:orders:read to staff");
    assert!(name.starts_with("021_"), "unexpected file {name}");
    assert!(sql.contains("ON CONFLICT DO NOTHING"));
}
