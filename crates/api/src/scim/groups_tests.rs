//! E7a: `/Groups`, in process on a database and a real Redis (see `middleware_tests`).

use axum::http::{Method, StatusCode};
use serde_json::{json, Value};
use uuid::Uuid;

use super::middleware_tests::{assert_scim_error, directory_in, fx, get, ip, Fx};
use crate::test_support::TestResponse;

const PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

async fn user(f: &Fx, name: &str) -> String {
    let res = f
        .write(
            Method::POST,
            "/Users",
            Some(json!({"userName": name, "active": true})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    res.json()["id"].as_str().unwrap().to_string()
}

fn members(ids: &[&str]) -> Value {
    Value::Array(ids.iter().map(|id| json!({"value": id})).collect())
}

async fn group(f: &Fx, name: &str, external: Option<&str>, ids: &[&str]) -> TestResponse {
    let mut d = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
        "displayName": name,
        "members": members(ids),
    });
    if let Some(e) = external {
        d["externalId"] = json!(e);
    }
    f.write(Method::POST, "/Groups", Some(d)).await
}

async fn patch(f: &Fx, id: &str, ops: Value) -> TestResponse {
    f.write(
        Method::PATCH,
        &format!("/Groups/{id}"),
        Some(json!({"schemas": [PATCH_OP], "Operations": ops})),
    )
    .await
}

async fn member_values(f: &Fx, id: &str) -> Vec<String> {
    let res = get(
        &f.app,
        &format!("/scim/v2/{}/Groups/{id}", f.dir.id),
        Some(&f.token),
        &ip(),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let mut v: Vec<String> = res.json()["members"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|m| m["value"].as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn sorted(mut v: Vec<&str>) -> Vec<String> {
    v.sort();
    v.into_iter().map(str::to_string).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_is_created_read_and_listed_with_its_members() {
    let Some(f) = fx().await else { return };
    let (a, b) = (user(&f, "a").await, user(&f, "b").await);
    let res = group(&f, "Engineers", Some("g-1"), &[&a, &b]).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    assert!(res.headers.get(axum::http::header::LOCATION).is_some());
    let body = res.json();
    let id = body["id"].as_str().unwrap().to_string();
    assert_eq!(body["displayName"], "Engineers");
    assert_eq!(body["externalId"], "g-1");
    assert_eq!(body["meta"]["resourceType"], "Group");
    assert_eq!(member_values(&f, &id).await, sorted(vec![&a, &b]));
    // A user shows its group.
    let user_body = get(
        &f.app,
        &format!("/scim/v2/{}/Users/{a}", f.dir.id),
        Some(&f.token),
        &ip(),
    )
    .await
    .json();
    assert_eq!(user_body["groups"][0]["value"], id);
    assert_eq!(user_body["groups"][0]["display"], "Engineers");
    let list = get(
        &f.app,
        &format!("/scim/v2/{}/Groups", f.dir.id),
        Some(&f.token),
        &ip(),
    )
    .await
    .json();
    assert_eq!(
        (
            list["totalResults"].clone(),
            list["Resources"][0]["members"].as_array().unwrap().len()
        ),
        (json!(1), 2)
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn filters_find_a_group_and_excluded_attributes_omit_members() {
    let Some(f) = fx().await else { return };
    let a = user(&f, "a").await;
    group(&f, "Engineers", Some("g-1"), &[&a]).await;
    group(&f, "Designers", Some("g-2"), &[]).await;
    let q = |filter: &str, extra: &str| {
        format!(
            "/scim/v2/{}/Groups?filter={}{extra}",
            f.dir.id,
            urlencoding::encode(filter)
        )
    };
    for filter in [r#"displayName eq "engineers""#, r#"externalId eq "g-1""#] {
        let res = get(&f.app, &q(filter, ""), Some(&f.token), &ip()).await;
        assert_eq!(res.json()["totalResults"], 1, "{filter}");
        assert_eq!(res.json()["Resources"][0]["displayName"], "Engineers");
    }
    let res = get(
        &f.app,
        &q(
            r#"displayName eq "Engineers""#,
            "&excludedAttributes=members",
        ),
        Some(&f.token),
        &ip(),
    )
    .await;
    let g = &res.json()["Resources"][0];
    assert!(g.get("members").is_none() && g["displayName"] == "Engineers");
    // An unsupported filter is invalidFilter.
    let res = get(
        &f.app,
        &q(r#"members.value eq "x""#, ""),
        Some(&f.token),
        &ip(),
    )
    .await;
    assert_scim_error(&res, StatusCode::BAD_REQUEST);
    assert_eq!(res.json()["scimType"], "invalidFilter");
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_duplicate_external_id_is_409() {
    let Some(f) = fx().await else { return };
    assert_eq!(
        group(&f, "One", Some("same"), &[]).await.status,
        StatusCode::CREATED
    );
    let res = group(&f, "Two", Some("same"), &[]).await;
    assert_scim_error(&res, StatusCode::CONFLICT);
    assert_eq!(res.json()["scimType"], "uniqueness");
    // The same display name is allowed.
    assert_eq!(
        group(&f, "One", Some("other"), &[]).await.status,
        StatusCode::CREATED
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn entras_remove_by_filter_and_oktas_replace_both_change_membership() {
    let Some(f) = fx().await else { return };
    let (a, b, c) = (
        user(&f, "a").await,
        user(&f, "b").await,
        user(&f, "c").await,
    );
    let res = group(&f, "Team", None, &[&a, &b]).await;
    let id = res.json()["id"].as_str().unwrap().to_string();

    // Entra: Add with a value list, then Remove with a filter path.
    let res = patch(
        &f,
        &id,
        json!([{"op": "Add", "path": "members", "value": members(&[&c])}]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(member_values(&f, &id).await, sorted(vec![&a, &b, &c]));
    let res = patch(
        &f,
        &id,
        json!([{"op": "Remove", "path": format!("members[value eq \"{b}\"]")}]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(member_values(&f, &id).await, sorted(vec![&a, &c]));
    // Removing it again is not an error.
    assert_eq!(
        patch(
            &f,
            &id,
            json!([{"op": "Remove", "path": format!("members[value eq \"{b}\"]")}])
        )
        .await
        .status,
        StatusCode::OK
    );

    // Okta: remove by value list, then replace the whole list, then a PUT.
    let res = patch(
        &f,
        &id,
        json!([{"op": "remove", "path": "members", "value": members(&[&a])}]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(member_values(&f, &id).await, vec![c.clone()]);
    let res = patch(
        &f,
        &id,
        json!([{"op": "replace", "path": "members", "value": members(&[&a, &b])}]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(member_values(&f, &id).await, sorted(vec![&a, &b]));
    let res = f
        .write(
            Method::PUT,
            &format!("/Groups/{id}"),
            Some(json!({"displayName": "Team", "members": members(&[&c])})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(member_values(&f, &id).await, vec![c.clone()]);
    // A PUT with no members attribute (a rename) keeps them.
    let res = f
        .write(
            Method::PUT,
            &format!("/Groups/{id}"),
            Some(json!({"displayName": "Renamed"})),
        )
        .await;
    assert_eq!(res.json()["displayName"], "Renamed");
    assert_eq!(member_values(&f, &id).await, vec![c]);
    // A rename by patch.
    let res = patch(
        &f,
        &id,
        json!([{"op": "Replace", "path": "displayName", "value": "Again"}]),
    )
    .await;
    assert_eq!(res.json()["displayName"], "Again");
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_member_of_another_directory_is_400_invalid_value_and_changes_nothing() {
    let Some(f) = fx().await else { return };
    let (org2, dir2, token2) = directory_in(&f.state).await;
    let theirs = {
        let res = crate::test_support::send(
            &f.app,
            axum::http::Request::builder()
                .method(Method::POST)
                .uri(format!("/scim/v2/{}/Users", dir2.id))
                .header("x-real-ip", ip())
                .header(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {token2}"),
                )
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({"userName": "theirs"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        res.json()["id"].as_str().unwrap().to_string()
    };
    let mine = user(&f, "mine").await;
    let id = group(&f, "Team", None, &[&mine]).await.json()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let before = f.queue_rows().await;

    for res in [
        group(&f, "Evil", None, &[&theirs]).await,
        patch(&f, &id, json!([{"op": "add", "path": "members", "value": members(&[&theirs])}])).await,
        f.write(Method::PUT, &format!("/Groups/{id}"), Some(json!({"displayName": "Team", "members": members(&[&mine, &theirs])}))).await,
        patch(&f, &id, json!([{"op": "add", "path": "members", "value": members(&[&Uuid::new_v4().to_string()])}])).await,
        patch(&f, &id, json!([{"op": "add", "path": "members", "value": [{"value": "not-an-id"}]}])).await,
    ] {
        assert_scim_error(&res, StatusCode::BAD_REQUEST);
        assert_eq!(res.json()["scimType"], "invalidValue");
    }
    assert_eq!(member_values(&f, &id).await, vec![mine.clone()]);
    assert_eq!(
        f.queue_rows().await,
        before,
        "a refused change queued nothing"
    );
    // The other directory's group is a 404 here.
    let other_group = {
        let res = crate::test_support::send(
            &f.app,
            axum::http::Request::builder()
                .method(Method::POST)
                .uri(format!("/scim/v2/{}/Groups", dir2.id))
                .header("x-real-ip", ip())
                .header(
                    axum::http::header::AUTHORIZATION,
                    format!("Bearer {token2}"),
                )
                .header(axum::http::header::CONTENT_TYPE, "application/json")
                .body(axum::body::Body::from(
                    json!({"displayName": "Theirs"}).to_string(),
                ))
                .unwrap(),
        )
        .await;
        res.json()["id"].as_str().unwrap().to_string()
    };
    let res = get(
        &f.app,
        &format!("/scim/v2/{}/Groups/{other_group}", f.dir.id),
        Some(&f.token),
        &ip(),
    )
    .await;
    assert_scim_error(&res, StatusCode::NOT_FOUND);
    assert_scim_error(
        &patch(
            &f,
            &other_group,
            json!([{"op": "replace", "path": "displayName", "value": "x"}]),
        )
        .await,
        StatusCode::NOT_FOUND,
    );
    let _ = f
        .state
        .storage
        .organizations()
        .delete_organization(org2.id)
        .await;
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_change_queues_one_row_per_user_and_a_second_change_queues_none_and_a_delete_queues_its_members(
) {
    let Some(f) = fx().await else { return };
    let (a, b, c) = (
        user(&f, "a").await,
        user(&f, "b").await,
        user(&f, "c").await,
    );
    assert_eq!(
        f.queue_rows().await,
        0,
        "observing: the users queued nothing"
    );
    let id = group(&f, "Team", None, &[&a, &b]).await.json()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(f.queue_rows().await, 2, "one row per member");
    // Another change touching the same pending users queues none; a new member queues one.
    patch(
        &f,
        &id,
        json!([{"op": "add", "path": "members", "value": members(&[&c])}]),
    )
    .await;
    assert_eq!(f.queue_rows().await, 3);
    patch(
        &f,
        &id,
        json!([{"op": "remove", "path": format!("members[value eq \"{c}\"]")}]),
    )
    .await;
    assert_eq!(
        f.queue_rows().await,
        3,
        "the user already has a pending row"
    );

    // Once the worker has claimed the rows, the delete queues each member again, once.
    sqlx::query("UPDATE scim_recompute_queue SET status = 'done' WHERE directory_id = $1")
        .bind(f.dir.id)
        .execute(&super::users_write_tests::pool().await)
        .await
        .unwrap();
    assert_eq!(f.queue_rows().await, 0);
    let res = f
        .write(Method::DELETE, &format!("/Groups/{id}"), None)
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    assert_eq!(f.queue_rows().await, 2, "its members (a and b) were queued");
    assert_scim_error(
        &f.write(Method::DELETE, &format!("/Groups/{id}"), None)
            .await,
        StatusCode::NOT_FOUND,
    );
    assert_scim_error(
        &get(
            &f.app,
            &format!("/scim/v2/{}/Groups/{id}", f.dir.id),
            Some(&f.token),
            &ip(),
        )
        .await,
        StatusCode::NOT_FOUND,
    );
    // The user no longer shows the group.
    let body = get(
        &f.app,
        &format!("/scim/v2/{}/Users/{a}", f.dir.id),
        Some(&f.token),
        &ip(),
    )
    .await
    .json();
    assert!(body.get("groups").is_none());
    f.done().await;
}

/// Two PATCHes that each add a different person, sent while a third transaction holds the
/// group's row lock, so both are waiting on it. The members each request reads before the lock
/// are stale by the time it gets the lock: the result must still hold both people.
#[tokio::test(flavor = "multi_thread")]
async fn two_concurrent_add_patches_both_end_up_in_the_group() {
    let Some(f) = fx().await else { return };
    let (u1, u2, u3) = (
        user(&f, "u1").await,
        user(&f, "u2").await,
        user(&f, "u3").await,
    );
    let created = group(&f, "Engineers", Some("g-race"), &[&u1]).await;
    let gid = created.json()["id"].as_str().unwrap().to_string();
    let add = |u: &str| json!([{"op": "add", "path": "members", "value": [{"value": u}]}]);

    let mut holder = f.state.storage.begin().await.unwrap();
    f.state
        .storage
        .scim()
        .live_group_for_update_in(&mut holder, f.dir.id, Uuid::parse_str(&gid).unwrap())
        .await
        .unwrap()
        .unwrap();
    let release = async {
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        holder.commit().await.unwrap();
    };
    let (a, b, ()) = tokio::join!(
        patch(&f, &gid, add(&u2)),
        patch(&f, &gid, add(&u3)),
        release
    );
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    assert_eq!(b.status, StatusCode::OK, "{}", b.text());
    assert_eq!(member_values(&f, &gid).await, sorted(vec![&u1, &u2, &u3]));
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_patch_with_more_than_1000_operations_is_413_and_changes_nothing() {
    let Some(f) = fx().await else { return };
    let created = group(&f, "Engineers", None, &[]).await;
    let gid = created.json()["id"].as_str().unwrap().to_string();
    let ops = |n: usize| {
        Value::Array(
            (0..n)
                .map(|i| json!({"op": "replace", "path": "displayName", "value": format!("N{i}")}))
                .collect(),
        )
    };
    let res = patch(&f, &gid, ops(1001)).await;
    assert_scim_error(&res, StatusCode::PAYLOAD_TOO_LARGE);
    let shown = get(
        &f.app,
        &format!("/scim/v2/{}/Groups/{gid}", f.dir.id),
        Some(&f.token),
        &ip(),
    )
    .await
    .json();
    assert_eq!(shown["displayName"], "Engineers", "nothing was applied");
    // The limit itself is fine.
    let res = patch(&f, &gid, ops(1000)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["displayName"], "N999");
    f.done().await;
}

/// A group of more than 10,000 stored members still takes a PATCH (the whole rendered document is
/// not a request), while one request may not hand over more than 10,000 members itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_group_with_more_than_10000_stored_members_still_patches_and_a_request_is_capped() {
    let Some(f) = fx().await else { return };
    let created = group(&f, "Everyone", None, &[]).await;
    let gid = created.json()["id"].as_str().unwrap().to_string();
    let pool = super::users_write_tests::pool().await;
    sqlx::query(
        "INSERT INTO scim_users (id, directory_id, user_name, active, link_state, resource) \
         SELECT gen_random_uuid(), $1, 'bulk-' || n, TRUE, 'unlinked', '{}'::jsonb \
           FROM generate_series(1, 10500) n",
    )
    .bind(f.dir.id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO scim_group_members (directory_id, group_id, scim_user_id) \
         SELECT $1, $2, id FROM scim_users WHERE directory_id = $1 AND user_name LIKE 'bulk-%'",
    )
    .bind(f.dir.id)
    .bind(Uuid::parse_str(&gid).unwrap())
    .execute(&pool)
    .await
    .unwrap();

    let extra = user(&f, "extra").await;
    let res = patch(
        &f,
        &gid,
        json!([
            {"op": "replace", "path": "displayName", "value": "Everyone, renamed"},
            {"op": "add", "path": "members", "value": [{"value": extra}]},
        ]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["displayName"], "Everyone, renamed");
    assert_eq!(
        res.json()["members"].as_array().unwrap().len(),
        10_501,
        "nobody was dropped"
    );

    // One request that itself names more than 10,000 members is refused.
    let many: Vec<Value> = (0..10_001)
        .map(|_| json!({"value": Uuid::new_v4()}))
        .collect();
    let res = patch(
        &f,
        &gid,
        json!([{"op": "add", "path": "members", "value": many}]),
    )
    .await;
    assert_scim_error(&res, StatusCode::BAD_REQUEST);
    assert_eq!(res.json()["detail"], "Too many members.");
    f.done().await;
}
