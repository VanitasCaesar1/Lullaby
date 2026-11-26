//! E3c: `PATCH /Users/:id` with the forms Entra and Okta send, in process (see `middleware_tests`).

use axum::http::{Method, StatusCode};
use serde_json::{json, Value};
use uuid::Uuid;

use super::middleware_tests::{assert_scim_error, fx, Fx};

const PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

fn doc(user_name: &str, work: Option<&str>) -> Value {
    let mut d = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": user_name,
        "name": {"givenName": "Old", "familyName": "Rao"},
        "active": true,
    });
    if let Some(w) = work {
        d["emails"] = json!([
            {"type": "work", "value": w, "primary": true},
            {"type": "home", "value": "home@example.invalid"}
        ]);
    }
    d
}

async fn make(f: &Fx, d: Value) -> String {
    let res = f.write(Method::POST, "/Users", Some(d)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.text());
    res.json()["id"].as_str().unwrap().to_string()
}

async fn patch(f: &Fx, id: &str, ops: Value) -> crate::test_support::TestResponse {
    f.write(
        Method::PATCH,
        &format!("/Users/{id}"),
        Some(json!({"schemas": [PATCH_OP], "Operations": ops})),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn entras_capitalised_replace_of_active_with_a_string_false_deactivates() {
    let Some(f) = fx().await else { return };
    let id = make(&f, doc("a@x.in", None)).await;
    let res = patch(
        &f,
        &id,
        json!([{"op": "Replace", "path": "active", "value": "False"}]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(res.json()["active"], false);
    let row = f.row(&id).await;
    assert!(!row.active);
    assert!(row.deactivated_at.is_some());
    // And back, with the lower-case boolean Okta sends.
    let res = patch(
        &f,
        &id,
        json!([{"op": "replace", "path": "active", "value": true}]),
    )
    .await;
    assert_eq!(res.json()["active"], true);
    assert!(f.row(&id).await.deactivated_at.is_none());
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pathless_value_sets_the_nested_field_and_keeps_the_rest() {
    let Some(f) = fx().await else { return };
    let id = make(&f, doc("a@x.in", None)).await;
    let res = patch(
        &f,
        &id,
        json!([{"op": "Add", "value": {"name.givenName": "Asha", "displayName": "Asha Rao"}}]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let body = res.json();
    assert_eq!(
        body["name"],
        json!({"givenName": "Asha", "familyName": "Rao"})
    );
    assert_eq!(body["displayName"], "Asha Rao");
    assert_eq!(f.row(&id).await.display_name.as_deref(), Some("Asha Rao"));
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_patch_path_replaces_only_the_work_address() {
    let Some(f) = fx().await else { return };
    let address = f.email("work");
    let id = make(&f, doc("a@x.in", Some(&address))).await;
    let new = format!("new-{}@elsewhere.example.invalid", Uuid::new_v4().simple());
    let res = patch(
        &f,
        &id,
        json!([{"op": "replace", "path": "emails[type eq \"work\"].value", "value": new}]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    let emails = res.json()["emails"].clone();
    assert_eq!(emails[0]["value"], new);
    assert_eq!(emails[0]["primary"], true);
    assert_eq!(
        emails[1],
        json!({"type": "home", "value": "home@example.invalid"})
    );
    assert_eq!(f.row(&id).await.work_email.as_deref(), Some(new.as_str()));
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn remove_without_a_path_is_400_no_target_and_bad_requests_are_400s() {
    let Some(f) = fx().await else { return };
    let id = make(&f, doc("a@x.in", None)).await;
    for (ops, scim_type) in [
        (json!([{"op": "remove"}]), "noTarget"),
        (
            json!([{"op": "move", "path": "active", "value": true}]),
            "invalidSyntax",
        ),
        (
            json!([{"op": "replace", "path": "emails[", "value": "x"}]),
            "invalidPath",
        ),
        (
            json!([{"op": "replace", "path": "userName"}]),
            "invalidValue",
        ),
        (json!([{"op": "remove", "path": "userName"}]), "mutability"),
        (json!([]), "invalidSyntax"),
    ] {
        let res = patch(&f, &id, ops.clone()).await;
        assert_scim_error(&res, StatusCode::BAD_REQUEST);
        assert_eq!(res.json()["scimType"], scim_type, "{ops}");
    }
    // Nothing was written by the refused ones.
    assert_eq!(f.row(&id).await.user_name, "a@x.in");
    // A patch of a missing or another directory's user is 404.
    let res = patch(
        &f,
        &Uuid::new_v4().to_string(),
        json!([{"op": "replace", "path": "active", "value": false}]),
    )
    .await;
    assert_scim_error(&res, StatusCode::NOT_FOUND);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn okta_activates_and_deactivates_with_a_put_or_a_patch() {
    let Some(f) = fx().await else { return };
    let id = make(&f, doc("okta@x.in", None)).await;
    // PUT with the whole document and active false.
    let mut off = doc("okta@x.in", None);
    off["active"] = json!(false);
    let res = f
        .write(Method::PUT, &format!("/Users/{id}"), Some(off))
        .await;
    assert_eq!(
        (res.status, res.json()["active"].clone()),
        (StatusCode::OK, json!(false))
    );
    // PATCH with the path-less form Okta sends for activation.
    let res = patch(
        &f,
        &id,
        json!([{"op": "replace", "value": {"active": true}}]),
    )
    .await;
    assert_eq!(
        (res.status, res.json()["active"].clone()),
        (StatusCode::OK, json!(true))
    );
    assert!(f.row(&id).await.active);
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_match_key_re_matches_an_unheld_user_and_never_unlinks_a_held_one() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    // Unheld: an address of an existing verified account makes it pending_link.
    let known = f.account(&f.email("known"), true).await;
    let id = make(&f, doc("later@x.in", None)).await;
    assert_eq!(f.row(&id).await.link_state, "unlinked");
    let res = patch(
        &f,
        &id,
        json!([{"op": "add", "path": "emails[type eq \"work\"].value", "value": known.email}]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.text());
    assert_eq!(f.row(&id).await.link_state, "pending_link");

    // Held: authoritative, a created account; the address is then changed and then removed.
    f.set_state("authoritative").await;
    let address = f.email("held");
    let held_id = make(&f, doc("held@x.in", Some(&address))).await;
    let held = f.row(&held_id).await;
    assert_eq!(held.link_state, "created");
    let account = held.user_id.unwrap();
    let res = patch(
        &f,
        &held_id,
        json!([{"op": "replace", "path": "emails[type eq \"work\"].value", "value": known.email}]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK);
    let row = f.row(&held_id).await;
    assert_eq!(
        (row.user_id, row.link_state.as_str()),
        (Some(account), "created")
    );
    let res = patch(
        &f,
        &held_id,
        json!([{"op": "remove", "path": "emails[type eq \"work\"]"}]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK);
    let row = f.row(&held_id).await;
    // The fixture's `home` address is now the only one left, so it is the address matched (the
    // single-address rule); it is not on an approved domain, and the held account stays held.
    assert_eq!(
        (
            row.user_id,
            row.work_email.as_deref(),
            row.link_state.as_str()
        ),
        (Some(account), Some("home@example.invalid"), "created")
    );
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_activation_change_leaves_one_pending_queue_row() {
    let Some(f) = fx().await else { return };
    f.set_state("authoritative").await;
    let id = make(&f, doc("q@x.in", None)).await;
    let base = f.queue_rows().await;
    assert_eq!(base, 1, "the create queued the worker once");
    // A change that is not an activation queues nothing; the pending row already exists anyway.
    patch(
        &f,
        &id,
        json!([{"op": "replace", "path": "active", "value": false}]),
    )
    .await;
    patch(
        &f,
        &id,
        json!([{"op": "replace", "path": "active", "value": true}]),
    )
    .await;
    assert_eq!(
        f.queue_rows().await,
        1,
        "still one pending row for the user"
    );
    // Once the worker has claimed it, the next activation queues a fresh one.
    sqlx::query("UPDATE scim_recompute_queue SET status = 'processing' WHERE directory_id = $1")
        .bind(f.dir.id)
        .execute(&super::users_write_tests::pool().await)
        .await
        .unwrap();
    patch(
        &f,
        &id,
        json!([{"op": "replace", "path": "active", "value": false}]),
    )
    .await;
    assert_eq!(f.queue_rows().await, 1);
    let total: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM scim_recompute_queue WHERE directory_id = $1")
            .bind(f.dir.id)
            .fetch_one(&super::users_write_tests::pool().await)
            .await
            .unwrap();
    assert_eq!(total, 2);
    f.done().await;
}
