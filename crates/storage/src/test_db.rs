//! The gate every DB-backed test passes before it touches a database.
//!
//! Tests read `LULLABY_TEST_DATABASE_URL` and `LULLABY_REQUIRE_DB` themselves and hand the values
//! to [`db_gate`], which is pure: it reads no environment and changes none, so it is tested with
//! plain arguments. Without a URL a test is skipped, unless `LULLABY_REQUIRE_DB=1` (CI and the
//! local DB gate), where a missing database is a failure rather than a silent pass. A URL whose
//! database name does not start with `lullaby_test_` always fails: tests once wiped real dev data.

/// Environment variable naming the test database.
pub const DATABASE_URL_ENV: &str = "LULLABY_TEST_DATABASE_URL";
/// Environment variable that turns a missing test database into a failure (`1` or `true`).
pub const REQUIRE_DB_ENV: &str = "LULLABY_REQUIRE_DB";

/// What a DB-backed test does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate {
    /// Run against this URL.
    Run(String),
    /// No database and none required: the test returns at once.
    Skip,
    /// Refuse to run; the test fails with this reason.
    Fail(String),
}

/// Decide from the two environment values (`None` when unset).
pub fn db_gate(url: Option<&str>, require: Option<&str>) -> Gate {
    let required = matches!(
        require.map(str::trim),
        Some(v) if v == "1" || v.eq_ignore_ascii_case("true")
    );
    match url.map(str::trim).filter(|u| !u.is_empty()) {
        None if required => Gate::Fail(format!(
            "{REQUIRE_DB_ENV} is set but {DATABASE_URL_ENV} is not: a DB-backed test would be skipped"
        )),
        None => Gate::Skip,
        Some(url) => {
            let name = database_name(url);
            if name.starts_with("lullaby_test_") {
                Gate::Run(url.to_string())
            } else {
                Gate::Fail(format!(
                    "{DATABASE_URL_ENV} must point at a database named lullaby_test_*; refusing to use '{name}'"
                ))
            }
        }
    }
}

/// The path segment after the last `/`, before any `?`.
pub fn database_name(url: &str) -> &str {
    let without_query = url.split('?').next().unwrap_or("");
    without_query.rsplit('/').next().unwrap_or("")
}

/// `url` pointed at the tables of `schema` on the same database: any `options` parameter it has
/// is replaced by `-c search_path=<schema>,public`. For tests that need a table of their own
/// (no other test's rows), such as the last-owner tests, which count every Owner in `users`.
/// `schema` is lower-case letters, digits and `_`.
pub fn url_in_schema(url: &str, schema: &str) -> String {
    assert!(
        !schema.is_empty()
            && schema
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
        "schema name {schema:?}"
    );
    let schema = lane_schema(url, schema);
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let mut params: Vec<&str> = query
        .split('&')
        .filter(|p| !p.is_empty() && !p.starts_with("options="))
        .collect();
    let options = format!("options=-c%20search_path%3D{schema},public");
    params.push(&options);
    format!("{base}?{}", params.join("&"))
}

/// `schema`, or `<schema>_<lane>` when `url` already names a lane schema of its own
/// (`options=-c search_path=<lane>,public`, percent-encoded or not). Parallel work trees share a
/// test database, each in its own schema; a fixed-name test schema must follow that split, or one
/// tree's migrations land in another's tables.
fn lane_schema(url: &str, schema: &str) -> String {
    let query = url.split_once('?').map_or("", |(_, q)| q);
    let lane: String = query
        .split('&')
        .filter_map(|p| p.strip_prefix("options="))
        .find_map(|o| {
            let o = o.replace("%3D", "=").replace("%3d", "=");
            o.split_once("search_path=").map(|(_, rest)| {
                rest.chars()
                    .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
                    .collect()
            })
        })
        .unwrap_or_default();
    if lane.is_empty() || lane == "public" || lane == schema {
        schema.to_string()
    } else {
        format!("{schema}_{lane}")
    }
}

/// Create `schema` on the database `url` names, if it is not there yet (the migrations create the
/// tables when a [`crate::Storage`] first connects through [`url_in_schema`]).
pub async fn ensure_schema(url: &str, schema: &str) -> Result<(), sqlx::Error> {
    assert!(
        matches!(db_gate(Some(url), Some("1")), Gate::Run(_)),
        "not a test database"
    );
    let _ = url_in_schema(url, schema); // validates the name
    let schema = lane_schema(url, schema);
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(url)
        .await?;
    let made = sqlx::query(&format!("CREATE SCHEMA IF NOT EXISTS {schema}"))
        .execute(&pool)
        .await;
    pool.close().await;
    match made {
        Ok(_) => Ok(()),
        // `IF NOT EXISTS` is not atomic: when several tests create a new schema at once, the
        // losers hit the catalog's unique index (23505) or `duplicate_schema` (42P06). The
        // schema exists either way, which is all the caller asked for.
        Err(sqlx::Error::Database(e))
            if matches!(e.code().as_deref(), Some("23505") | Some("42P06")) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "postgres://u:p@db.example.invalid:5433/lullaby_test_dev1?sslmode=require";

    #[test]
    fn a_named_schema_on_a_lane_url_is_the_lanes_own() {
        // A lane's URL names its schema; a fixed-name test schema (`console_owners_test`) must
        // not be shared with another lane on the same database, or one lane's migrations land
        // in the other's tables ("migration 92 was previously applied but is missing").
        let lane = format!("{GOOD}&options=-c%20search_path%3Dscim%2Cpublic");
        assert!(url_in_schema(&lane, "console_owners_test")
            .ends_with("options=-c%20search_path%3Dconsole_owners_test_scim,public"));
        let plain = format!("{GOOD}&options=-c search_path=ssoc,public");
        assert!(url_in_schema(&plain, "x").ends_with("search_path%3Dx_ssoc,public"));
    }

    #[test]
    fn a_named_schema_without_a_lane_keeps_its_name() {
        assert!(url_in_schema(GOOD, "console_owners_test")
            .ends_with("options=-c%20search_path%3Dconsole_owners_test,public"));
        let public = format!("{GOOD}&options=-c%20search_path%3Dpublic");
        assert!(url_in_schema(&public, "o").ends_with("search_path%3Do,public"));
    }

    #[test]
    fn a_test_database_runs_whether_or_not_it_is_required() {
        assert_eq!(db_gate(Some(GOOD), None), Gate::Run(GOOD.to_string()));
        assert_eq!(db_gate(Some(GOOD), Some("1")), Gate::Run(GOOD.to_string()));
    }

    #[test]
    fn no_database_skips_unless_required() {
        assert_eq!(db_gate(None, None), Gate::Skip);
        assert_eq!(db_gate(Some(""), None), Gate::Skip);
        assert_eq!(db_gate(None, Some("0")), Gate::Skip);
        assert_eq!(db_gate(None, Some("")), Gate::Skip);
        for require in ["1", "true", "TRUE", " 1 "] {
            assert!(
                matches!(db_gate(None, Some(require)), Gate::Fail(_)),
                "{require:?} requires a database"
            );
            assert!(matches!(db_gate(Some("  "), Some(require)), Gate::Fail(_)));
        }
    }

    #[test]
    fn a_database_not_named_lullaby_test_is_refused_always() {
        for url in [
            "postgres://u@127.0.0.1:5432/lullaby",
            "postgres://u@127.0.0.1:5432/lullaby_dev?x=lullaby_test_a",
            "postgres://u@127.0.0.1:5432/",
        ] {
            assert!(matches!(db_gate(Some(url), None), Gate::Fail(_)), "{url}");
            assert!(
                matches!(db_gate(Some(url), Some("1")), Gate::Fail(_)),
                "{url}"
            );
        }
    }

    #[test]
    fn database_name_is_the_last_path_segment_without_the_query() {
        assert_eq!(
            database_name("postgres://u@h:1/lullaby_test_a"),
            "lullaby_test_a"
        );
        assert_eq!(
            database_name("postgres://u@h:1/lullaby_test_a?sslmode=disable"),
            "lullaby_test_a"
        );
        assert_eq!(database_name("postgres://u@h:1/lullaby"), "lullaby");
    }

    #[test]
    fn a_refusal_names_the_database_but_not_the_url() {
        let Gate::Fail(reason) = db_gate(Some("postgres://user:secret@h:1/prod_db"), None) else {
            panic!("expected a refusal");
        };
        assert!(reason.contains("prod_db"));
        assert!(!reason.contains("secret"));
    }

    #[test]
    fn a_url_is_pointed_at_a_schema_replacing_its_options() {
        assert_eq!(
            url_in_schema("postgres://u@h:5433/lullaby_test_dev2?sslmode=disable", "own"),
            "postgres://u@h:5433/lullaby_test_dev2?sslmode=disable&options=-c%20search_path%3Down,public"
        );
        assert_eq!(
            url_in_schema(
                "postgres://u@h/lullaby_test_dev2?options=-c%20search_path%3Droles,public&sslmode=disable",
                "own"
            ),
            // The URL named the `roles` lane, so the schema is that lane's own copy.
            "postgres://u@h/lullaby_test_dev2?sslmode=disable&options=-c%20search_path%3Down_roles,public"
        );
        assert_eq!(
            url_in_schema("postgres://u@h/lullaby_test_dev2", "own"),
            "postgres://u@h/lullaby_test_dev2?options=-c%20search_path%3Down,public"
        );
    }

    #[test]
    #[should_panic(expected = "schema name")]
    fn a_schema_name_with_anything_but_lower_case_letters_digits_and_underscores_is_refused() {
        url_in_schema("postgres://u@h/lullaby_test_dev2", "own; drop");
    }
}
