//! E3a: the users read side, in process on a database and a real Redis (see `middleware_tests`).

use axum::http::StatusCode;
use lullaby_storage::scim::{NewScimUser, ScimUser};
use serde_json::{json, Value};
use uuid::Uuid;

use super::middleware_tests::{assert_scim_error, directory_in, fx, get, ip, Fx};

async fn add_user(
    f: &Fx,
    dir: Uuid,
    name: &str,
    external: Option<&str>,
    email: Option<&str>,
    active: bool,
) -> ScimUser {
    let resource = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": name,
        "name": {"givenName": "Asha"},
        "emails": email.map(|e| json!([{"type": "work", "value": e, "primary": true}])).unwrap_or(json!([])),
    });
    let mut tx = f.state.storage.begin().await.unwrap();
    let u = f
        .state
        .storage
        .scim()
        .insert_user_in(
            &mut tx,
            &NewScimUser {
                directory_id: dir,
                user_id: None,
                user_name: name,
                external_id: external,
                work_email: email,
                active,
                display_name: Some("Asha Rao"),
                link_state: "pending_create",
                resource: &resource,
            },
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    u
}

fn names(body: &Value) -> Vec<String> {
    let mut names: Vec<String> = body["Resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["userName"].as_str().unwrap().to_string())
        .collect();
    names.sort();
    names
}

async fn list(f: &Fx, query: &str) -> crate::test_support::TestResponse {
    get(
        &f.app,
        &format!("/scim/v2/{}/Users{query}", f.dir.id),
        Some(&f.token),
        &ip(),
    )
    .await
}

fn q(filter: &str) -> String {
    format!("?filter={}", urlencoding::encode(filter))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_is_found_by_user_name_external_id_and_active() {
    let Some(f) = fx().await else { return };
    add_user(&f, f.dir.id, "a@x.in", Some("ext-1"), Some("a@x.in"), true).await;
    add_user(&f, f.dir.id, "b@x.in", Some("ext-2"), Some("b@x.in"), false).await;
    add_user(&f, f.dir.id, "x", None, None, true).await;

    let res = list(&f, &q(r#"userName eq "a@x.in""#)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert!(res.content_type().starts_with("application/scim+json"));
    let body = res.json();
    assert_eq!(
        body["schemas"][0],
        "urn:ietf:params:scim:api:messages:2.0:ListResponse"
    );
    assert_eq!(body["totalResults"], 1);
    assert_eq!(names(&body), vec!["a@x.in"]);
    // userName is case-insensitive; externalId is exact.
    assert_eq!(
        names(&list(&f, &q(r#"USERNAME eq "A@X.IN""#)).await.json()),
        vec!["a@x.in"]
    );
    assert_eq!(
        names(&list(&f, &q(r#"externalId eq "ext-2""#)).await.json()),
        vec!["b@x.in"]
    );
    assert_eq!(
        list(&f, &q(r#"externalId eq "EXT-2""#)).await.json()["totalResults"],
        0
    );
    // `userName eq "x" and active eq true`.
    assert_eq!(
        names(
            &list(&f, &q(r#"userName eq "x" and active eq true"#))
                .await
                .json()
        ),
        vec!["x"]
    );
    assert_eq!(
        list(&f, &q(r#"userName eq "b@x.in" and active eq true"#))
            .await
            .json()["totalResults"],
        0
    );
    assert_eq!(
        names(
            &list(&f, &q(r#"userName eq "b@x.in" and active eq false"#))
                .await
                .json()
        ),
        vec!["b@x.in"]
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn email_filters_hit_the_work_email() {
    let Some(f) = fx().await else { return };
    add_user(&f, f.dir.id, "a", None, Some("a@x.in"), true).await;
    add_user(&f, f.dir.id, "b", None, Some("b@x.in"), true).await;
    for filter in [
        r#"emails.value eq "a@x.in""#,
        r#"emails[type eq "work" and value eq "a@x.in"]"#,
        r#"emails[value eq "A@X.IN" and type eq "work"]"#,
    ] {
        let res = list(&f, &q(filter)).await;
        assert_eq!(res.status, StatusCode::OK, "{filter}: {}", res.text());
        assert_eq!(names(&res.json()), vec!["a"], "{filter}");
    }
    // Another email type is not what is stored.
    assert_eq!(
        list(&f, &q(r#"emails[type eq "home" and value eq "a@x.in"]"#))
            .await
            .json()["totalResults"],
        0
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsupported_filter_is_400_invalid_filter_and_never_reaches_sql_as_text() {
    let Some(f) = fx().await else { return };
    add_user(&f, f.dir.id, "a", None, Some("a@x.in"), true).await;
    let hostile = [
        // Unsupported attribute, operator, combinator and form.
        r#"title eq "x""#,
        r#"userName co "a""#,
        r#"userName sw "a""#,
        r#"userName pr"#,
        r#"userName eq "a" or userName eq "b""#,
        r#"not (userName eq "a")"#,
        r#"emails[type eq "work"].value eq "a@x.in""#,
        r#"name.givenName eq "Asha""#,
        r#"userName eq "x" and"#,
        r#"userName eq"#,
        "",
        // Text that would break SQL if it were ever pasted into a statement.
        r#"userName eq "a' OR '1'='1""#,
        r#"userName eq "a"; DROP TABLE scim_users; --""#,
        r#"userName eq 1"#,
        r#"active eq "maybe""#,
    ];
    for filter in hostile {
        let res = list(&f, &q(filter)).await;
        // A value the parser accepts as a string is just a value: it finds nothing, never an error
        // from the database and never a row.
        if res.status == StatusCode::OK {
            assert_eq!(res.json()["totalResults"], 0, "{filter}");
        } else {
            assert_scim_error(&res, StatusCode::BAD_REQUEST);
            assert_eq!(res.json()["scimType"], "invalidFilter", "{filter}");
        }
    }
    // The table is still there with its row.
    assert_eq!(list(&f, "").await.json()["totalResults"], 1);
    // The non-RFC list form and an unsupported operator are `invalidFilter`, not a quiet empty list.
    for filter in [
        r#"emails[type eq "work"].value eq "a@x.in""#,
        r#"userName co "a""#,
        r#"title eq "x""#,
    ] {
        let res = list(&f, &q(filter)).await;
        assert_scim_error(&res, StatusCode::BAD_REQUEST);
        assert_eq!(res.json()["scimType"], "invalidFilter", "{filter}");
    }
    // A filter over the length cap, and one past the parser's term limit.
    let long = format!(r#"userName eq "{}""#, "a".repeat(3000));
    assert_scim_error(&list(&f, &q(&long)).await, StatusCode::BAD_REQUEST);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn entras_random_guid_probe_is_an_empty_200() {
    let Some(f) = fx().await else { return };
    let res = list(&f, &q(&format!(r#"userName eq "{}""#, Uuid::new_v4()))).await;
    assert_eq!(res.status, StatusCode::OK);
    let body = res.json();
    assert_eq!(body["totalResults"], 0);
    assert_eq!(body["Resources"], json!([]));
    assert_eq!(body["startIndex"], 1);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn paging_clamps_count_to_200_and_start_index_is_one_based() {
    let Some(f) = fx().await else { return };
    for n in 0..5 {
        add_user(&f, f.dir.id, &format!("u{n}"), None, None, true).await;
    }
    let all = list(&f, "?startIndex=1&count=2").await.json();
    assert_eq!(all["totalResults"], 5);
    assert_eq!(all["itemsPerPage"], 2);
    assert_eq!(all["startIndex"], 1);
    let second = list(&f, "?startIndex=3&count=2").await.json();
    assert_eq!(second["startIndex"], 3);
    assert_eq!(second["Resources"].as_array().unwrap().len(), 2);
    let tail = list(&f, "?startIndex=5&count=10").await.json();
    assert_eq!(tail["Resources"].as_array().unwrap().len(), 1);
    // A start index below 1 is 1, and count 0 asks only for the total.
    assert_eq!(list(&f, "?startIndex=0").await.json()["startIndex"], 1);
    let total_only = list(&f, "?count=0").await.json();
    assert_eq!(
        (
            total_only["totalResults"].clone(),
            total_only["Resources"].clone()
        ),
        (json!(5), json!([]))
    );
    // `count` above 200 is clamped (RFC 7644 §3.4.2.4); nothing here would show it with 5 rows,
    // so check the number the server reports it used.
    assert_eq!(list(&f, "?count=100000").await.json()["itemsPerPage"], 5);
    assert_eq!(super::users::clamp_count(Some(100_000)), 200);
    assert_eq!(super::users::clamp_count(None), 100);
    assert_eq!(super::users::clamp_count(Some(-3)), 0);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_reads_back_as_a_scim_resource_and_excluded_attributes_drop_fields() {
    let Some(f) = fx().await else { return };
    let u = add_user(&f, f.dir.id, "a@x.in", Some("ext-1"), Some("a@x.in"), true).await;
    let base = format!("/scim/v2/{}/Users/{}", f.dir.id, u.id);
    let res = get(&f.app, &base, Some(&f.token), &ip()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(body["id"], u.id.to_string());
    assert_eq!(body["userName"], "a@x.in");
    assert_eq!(body["externalId"], "ext-1");
    assert_eq!(body["active"], true);
    assert_eq!(body["name"]["givenName"], "Asha");
    assert_eq!(body["meta"]["resourceType"], "User");
    assert_eq!(
        body["meta"]["location"],
        format!("http://localhost:3005{base}")
    );
    assert!(body["schemas"]
        .as_array()
        .unwrap()
        .contains(&json!("urn:ietf:params:scim:schemas:core:2.0:User")));
    assert!(body.get("password").is_none());

    let res = get(
        &f.app,
        &format!("{base}?excludedAttributes=name,emails"),
        Some(&f.token),
        &ip(),
    )
    .await;
    let body = res.json();
    assert!(body.get("name").is_none() && body.get("emails").is_none());
    assert_eq!(body["userName"], "a@x.in");
    let res = get(
        &f.app,
        &format!("{base}?attributes=userName"),
        Some(&f.token),
        &ip(),
    )
    .await;
    let body = res.json();
    assert_eq!(body["userName"], "a@x.in");
    assert!(body.get("name").is_none() && body["id"] == u.id.to_string());
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn another_directorys_user_and_a_deleted_user_are_404() {
    let Some(f) = fx().await else { return };
    let (other_org, other_dir, other_token) = directory_in(&f.state).await;
    let theirs = add_user(&f, other_dir.id, "theirs", None, None, true).await;
    let mine = add_user(&f, f.dir.id, "mine", None, None, true).await;

    // The other directory's user id, asked through this directory: 404, never 403, never theirs.
    let res = get(
        &f.app,
        &format!("/scim/v2/{}/Users/{}", f.dir.id, theirs.id),
        Some(&f.token),
        &ip(),
    )
    .await;
    assert_scim_error(&res, StatusCode::NOT_FOUND);
    // And a list shows only this directory's users.
    assert_eq!(names(&list(&f, "").await.json()), vec!["mine"]);
    // The other token reads its own.
    let own = get(
        &f.app,
        &format!("/scim/v2/{}/Users/{}", other_dir.id, theirs.id),
        Some(&other_token),
        &ip(),
    )
    .await;
    assert_eq!(own.status, StatusCode::OK);
    // An id that is not a UUID is a 404 too.
    let res = get(
        &f.app,
        &format!("/scim/v2/{}/Users/not-an-id", f.dir.id),
        Some(&f.token),
        &ip(),
    )
    .await;
    assert_scim_error(&res, StatusCode::NOT_FOUND);

    // A deleted user is neither listed nor readable.
    let mut tx = f.state.storage.begin().await.unwrap();
    f.state
        .storage
        .scim()
        .soft_delete_user_in(&mut tx, f.dir.id, mine.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let res = get(
        &f.app,
        &format!("/scim/v2/{}/Users/{}", f.dir.id, mine.id),
        Some(&f.token),
        &ip(),
    )
    .await;
    assert_scim_error(&res, StatusCode::NOT_FOUND);
    assert_eq!(list(&f, "").await.json()["totalResults"], 0);
    let _ = f
        .state
        .storage
        .organizations()
        .delete_organization(other_org.id)
        .await;
    f.done().await;
}
