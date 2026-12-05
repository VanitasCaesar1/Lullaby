//! E11: whole IdP conversations replayed in process, and the harness server the conformance tools
//! talk to.
//!
//! The Entra and Okta flows are written from Microsoft's and Okta's published SCIM documentation
//! (the request order, bodies and quirks the two documents show), not from captured traffic: the
//! live pass replaces them with captures. Each replays against the real router, database and
//! Redis (see `middleware_tests`).

use axum::http::{Method, StatusCode};
use serde_json::{json, Value};
use uuid::Uuid;

use super::middleware_tests::{fx, get, ip, Fx};
use crate::test_support::TestResponse;

const CORE: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
const PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

fn scim(res: &TestResponse, status: StatusCode) -> Value {
    assert_eq!(res.status, status, "{}", res.text());
    if status != StatusCode::NO_CONTENT {
        assert!(
            res.content_type().starts_with("application/scim+json"),
            "{}",
            res.content_type()
        );
    }
    res.json()
}

async fn q(f: &Fx, path: &str) -> TestResponse {
    get(
        &f.app,
        &format!("/scim/v2/{}{path}", f.dir.id),
        Some(&f.token),
        &ip(),
    )
    .await
}

fn enc(s: &str) -> String {
    urlencoding::encode(s).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_entra_provisioning_cycle() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    let (oid, upn) = (Uuid::new_v4().to_string(), f.email("asha"));

    // 1. "Test connection": a lookup for a random GUID answers an empty 200.
    let probe = q(
        &f,
        &format!(
            "/Users?filter={}",
            enc(&format!("userName eq \"{}\"", Uuid::new_v4()))
        ),
    )
    .await;
    assert_eq!(scim(&probe, StatusCode::OK)["totalResults"], 0);

    // 2. Entra looks the person up by externalId, finds nobody, and creates them.
    let by_oid = q(
        &f,
        &format!("/Users?filter={}", enc(&format!("externalId eq \"{oid}\""))),
    )
    .await;
    assert_eq!(scim(&by_oid, StatusCode::OK)["totalResults"], 0);
    let created = f
        .write(
            Method::POST,
            "/Users",
            Some(json!({
                "schemas": [CORE, ENTERPRISE],
                "externalId": oid, "userName": upn, "active": true, "displayName": "Asha Rao",
                "meta": {"resourceType": "User"},
                "name": {"formatted": "Asha Rao", "familyName": "Rao", "givenName": "Asha"},
                "emails": [{"type": "work", "value": upn, "primary": true}],
                ENTERPRISE: {"department": "Cardiology"}
            })),
        )
        .await;
    let user = scim(&created, StatusCode::CREATED);
    let id = user["id"].as_str().unwrap().to_string();
    assert_eq!(
        user[ENTERPRISE]["department"], "Cardiology",
        "the enterprise extension is kept"
    );

    // 3. Entra's next cycle finds them by externalId (one match) and compares.
    let found = q(
        &f,
        &format!("/Users?filter={}", enc(&format!("externalId eq \"{oid}\""))),
    )
    .await;
    assert_eq!(scim(&found, StatusCode::OK)["Resources"][0]["id"], id);

    // 4. Attribute updates: capitalised ops, a path-less dotted key, a value path.
    let ops = |ops: Value| json!({"schemas": [PATCH_OP], "Operations": ops});
    let r = f.write(Method::PATCH, &format!("/Users/{id}"), Some(ops(json!([
        {"op": "Replace", "path": "displayName", "value": "Asha R. Rao"},
        {"op": "Replace", "value": {"name.givenName": "Ashaa"}},
        {"op": "Replace", "path": "emails[type eq \"work\"].value", "value": f.email("asha2")},
    ])))).await;
    let patched = scim(&r, StatusCode::OK);
    assert_eq!(patched["displayName"], "Asha R. Rao");
    assert_eq!(patched["name"]["givenName"], "Ashaa");
    assert_eq!(patched["name"]["familyName"], "Rao");

    // 5. The account is disabled in Entra: `active` as the string "False".
    let r = f
        .write(
            Method::PATCH,
            &format!("/Users/{id}"),
            Some(ops(
                json!([{"op": "Replace", "path": "active", "value": "False"}]),
            )),
        )
        .await;
    assert_eq!(scim(&r, StatusCode::OK)["active"], false);
    let r = f
        .write(
            Method::PATCH,
            &format!("/Users/{id}"),
            Some(ops(
                json!([{"op": "Replace", "path": "active", "value": "True"}]),
            )),
        )
        .await;
    assert_eq!(scim(&r, StatusCode::OK)["active"], true);

    // 6. A group: lookup by displayName with members excluded, create, add and remove a member.
    let none = q(
        &f,
        &format!(
            "/Groups?excludedAttributes=members&filter={}",
            enc("displayName eq \"Engineers\"")
        ),
    )
    .await;
    assert_eq!(scim(&none, StatusCode::OK)["totalResults"], 0);
    let g = f.write(Method::POST, "/Groups", Some(json!({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "externalId": Uuid::new_v4().to_string(), "displayName": "Engineers", "members": []}))).await;
    let gid = scim(&g, StatusCode::CREATED)["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r = f
        .write(
            Method::PATCH,
            &format!("/Groups/{gid}"),
            Some(ops(
                json!([{"op": "Add", "path": "members", "value": [{"value": id}]}]),
            )),
        )
        .await;
    assert_eq!(scim(&r, StatusCode::OK)["members"][0]["value"], id);
    let r = f
        .write(
            Method::PATCH,
            &format!("/Groups/{gid}"),
            Some(ops(
                json!([{"op": "Remove", "path": format!("members[value eq \"{id}\"]")}]),
            )),
        )
        .await;
    assert!(scim(&r, StatusCode::OK)
        .get("members")
        .and_then(|m| m.as_array())
        .is_none_or(|m| m.is_empty()));
    assert_eq!(
        f.write(Method::DELETE, &format!("/Groups/{gid}"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    // 7. The user is deleted in Entra: DELETE, and then 404.
    assert_eq!(
        f.write(Method::DELETE, &format!("/Users/{id}"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        q(&f, &format!("/Users/{id}")).await.status,
        StatusCode::NOT_FOUND
    );
    // No request of the whole flow was a 5xx.
    let errors = f
        .state
        .storage
        .scim()
        .last_request_errors(f.dir.id, 50)
        .await
        .unwrap();
    assert!(errors.iter().all(|e| e.status < 500), "{errors:?}");
    f.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recorded_okta_provisioning_and_push_groups_cycle() {
    let Some(f) = fx().await else { return };
    f.approve_domain().await;
    let email = f.email("dev");
    let ops = |ops: Value| json!({"schemas": [PATCH_OP], "Operations": ops});

    // 1. Okta's uniqueness check: `userName eq` with a page of 100.
    let r = q(
        &f,
        &format!(
            "/Users?startIndex=1&count=100&filter={}",
            enc(&format!("userName eq \"{email}\""))
        ),
    )
    .await;
    assert_eq!(scim(&r, StatusCode::OK)["totalResults"], 0);

    // 2. Create.
    let r = f.write(Method::POST, "/Users", Some(json!({
        "schemas": [CORE], "userName": email, "name": {"givenName": "Dev", "familyName": "Menon"},
        "emails": [{"primary": true, "value": email, "type": "work"}], "displayName": "Dev Menon", "active": true
    }))).await;
    let user = scim(&r, StatusCode::CREATED);
    let id = user["id"].as_str().unwrap().to_string();

    // 3. Okta mostly uses PUT for profile updates.
    let r = f.write(Method::PUT, &format!("/Users/{id}"), Some(json!({
        "schemas": [CORE], "id": id, "userName": email, "name": {"givenName": "Devan", "familyName": "Menon"},
        "emails": [{"primary": true, "value": email, "type": "work"}], "displayName": "Devan Menon", "active": true
    }))).await;
    assert_eq!(scim(&r, StatusCode::OK)["name"]["givenName"], "Devan");

    // 4. Deactivation by PATCH with the path-less form, then reactivation by PUT.
    let r = f
        .write(
            Method::PATCH,
            &format!("/Users/{id}"),
            Some(ops(json!([{"op": "replace", "value": {"active": false}}]))),
        )
        .await;
    assert_eq!(scim(&r, StatusCode::OK)["active"], false);
    let r = f.write(Method::PUT, &format!("/Users/{id}"), Some(json!({"schemas": [CORE], "userName": email, "emails": [{"primary": true, "value": email, "type": "work"}], "active": true}))).await;
    assert_eq!(scim(&r, StatusCode::OK)["active"], true);

    // 5. Push Groups: create with members, add and remove by value list, rename by PUT, delete.
    let r = f.write(Method::POST, "/Groups", Some(json!({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "displayName": "Okta Engineers", "members": [{"value": id, "display": "Devan Menon"}]}))).await;
    let g = scim(&r, StatusCode::CREATED);
    let gid = g["id"].as_str().unwrap().to_string();
    assert_eq!(g["members"][0]["value"], id);
    let r = f
        .write(
            Method::PATCH,
            &format!("/Groups/{gid}"),
            Some(ops(
                json!([{"op": "remove", "path": "members", "value": [{"value": id}]}]),
            )),
        )
        .await;
    assert!(scim(&r, StatusCode::OK)
        .get("members")
        .and_then(|m| m.as_array())
        .is_none_or(|m| m.is_empty()));
    let r = f
        .write(
            Method::PATCH,
            &format!("/Groups/{gid}"),
            Some(ops(
                json!([{"op": "add", "path": "members", "value": [{"value": id}]}]),
            )),
        )
        .await;
    assert_eq!(
        scim(&r, StatusCode::OK)["members"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let r = f
        .write(
            Method::PUT,
            &format!("/Groups/{gid}"),
            Some(json!({"displayName": "Okta Physicians"})),
        )
        .await;
    let renamed = scim(&r, StatusCode::OK);
    assert_eq!(
        (
            renamed["displayName"].clone(),
            renamed["members"].as_array().map(Vec::len)
        ),
        (json!("Okta Physicians"), Some(1))
    );
    assert_eq!(
        f.write(Method::DELETE, &format!("/Groups/{gid}"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    // Okta never DELETEs users; a retried DELETE is still a 404.
    assert_eq!(
        f.write(Method::DELETE, &format!("/Users/{id}"), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        f.write(Method::DELETE, &format!("/Users/{id}"), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let errors = f
        .state
        .storage
        .scim()
        .last_request_errors(f.dir.id, 50)
        .await
        .unwrap();
    assert!(
        errors.iter().all(|e| e.status < 500 && e.status != 400),
        "{errors:?}"
    );
    f.done().await;
}

/// The server `scim2-cli test` (and a hand-run authentik or validator) talks to: the full router on
/// a loopback port over a `lullaby_test_*` database and Redis, one organization, one directory in
/// `observing` and one token. It prints the base URL and the token, then waits for the file named
/// by `SCIM_HARNESS_STOP` to exist (default: ten minutes). Run it with
/// `cargo test -p lullaby-api --bin lullaby scim_harness_server -- --ignored --nocapture`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "starts a server and waits; run by hand for the conformance tools (site/content/docs/enterprise/scim.mdx)"]
async fn scim_harness_server() {
    let Some(f) = fx().await else {
        panic!("a test database and a redis-server are needed");
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = f.app.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .ok();
    });
    println!("SCIM_BASE_URL=http://{addr}/scim/v2/{}", f.dir.id);
    println!("SCIM_TOKEN={}", f.token);
    let stop = std::env::var("SCIM_HARNESS_STOP").ok();
    for _ in 0..600 {
        if stop
            .as_deref()
            .is_some_and(|p| std::path::Path::new(p).exists())
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    f.done().await;
}

/// What the conformance tool (`scim2-cli test`) found and this build fixed, held in place.
#[tokio::test(flavor = "multi_thread")]
async fn the_conformance_findings_stay_fixed() {
    let Some(f) = fx().await else { return };
    // A schema by id is a Schema resource; a group's displayName is required.
    let res = q(
        &f,
        &format!(
            "/Schemas/{}",
            enc("urn:ietf:params:scim:schemas:core:2.0:Group")
        ),
    )
    .await;
    let schema = scim(&res, StatusCode::OK);
    assert_eq!(
        schema["schemas"][0],
        "urn:ietf:params:scim:schemas:core:2.0:Schema"
    );
    let display = schema["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "displayName")
        .unwrap();
    assert_eq!(display["required"], true);

    // Selecting an extension attribute by its URN, and the extension named in `schemas`.
    let created = f
        .write(
            Method::POST,
            "/Users",
            Some(json!({
                "schemas": [CORE], "userName": "ext@x.in",
                ENTERPRISE: {"department": "ENT", "costCenter": "C1"}
            })),
        )
        .await;
    let id = scim(&created, StatusCode::CREATED)["id"]
        .as_str()
        .unwrap()
        .to_string();
    let one = q(
        &f,
        &format!(
            "/Users/{id}?attributes={}",
            enc(&format!("{ENTERPRISE}:department"))
        ),
    )
    .await;
    let body = scim(&one, StatusCode::OK);
    assert_eq!(body[ENTERPRISE], json!({"department": "ENT"}));
    assert!(body.get("userName").is_none());
    assert!(
        body["schemas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == ENTERPRISE),
        "the extension is named in schemas"
    );
    let without = q(
        &f,
        &format!(
            "/Users/{id}?excludedAttributes={}",
            enc(&format!("{ENTERPRISE}:department"))
        ),
    )
    .await;
    let body = scim(&without, StatusCode::OK);
    assert_eq!(body[ENTERPRISE], json!({"costCenter": "C1"}));
    let whole = q(
        &f,
        &format!("/Users/{id}?excludedAttributes={}", enc(ENTERPRISE)),
    )
    .await;
    assert!(scim(&whole, StatusCode::OK).get(ENTERPRISE).is_none());

    // A group member carries `value`, `$ref` and `type` only; removing the user name is `mutability`.
    let g = f
        .write(
            Method::POST,
            "/Groups",
            Some(json!({"displayName": "G", "members": [{"value": id, "display": "ignored"}]})),
        )
        .await;
    let group = scim(&g, StatusCode::CREATED);
    let member = group["members"][0].as_object().unwrap();
    assert_eq!(
        member
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        ["$ref", "type", "value"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    );
    let r = f.write(Method::PATCH, &format!("/Users/{id}"), Some(json!({"schemas": [PATCH_OP], "Operations": [{"op": "remove", "path": "userName"}]}))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.json()["scimType"], "mutability");
    f.done().await;
}
