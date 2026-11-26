//! The route recorder (Wave 4, R1): every route the router registers is recorded with its
//! class, not only the ones behind `auth_middleware`. No database is needed: the router is built
//! from the default test state and never called.

use std::collections::BTreeSet;

use crate::route_policy::{Recorded, RouteClass};
use crate::test_support::test_state;

fn has(recorded: &[Recorded], class: RouteClass, method: &str, path: &str) -> bool {
    recorded
        .iter()
        .any(|r| r.class == class && r.method == method && r.path == path)
}

#[tokio::test(flavor = "multi_thread")]
async fn recorder_sees_public_admin_and_internal_routes() {
    let (_, recorded) = crate::routes::create_router_recorded(test_state().await);

    // One example per class, taken from the groups that used to register by hand.
    assert!(has(&recorded, RouteClass::Public, "POST", "/login"));
    assert!(has(
        &recorded,
        RouteClass::Public,
        "GET",
        "/.well-known/jwks.json"
    ));
    assert!(has(&recorded, RouteClass::Public, "GET", "/legal/notices"));
    assert!(has(&recorded, RouteClass::Protected, "GET", "/profile"));
    assert!(has(&recorded, RouteClass::Admin, "GET", "/admin/users"));
    assert!(has(
        &recorded,
        RouteClass::Admin,
        "GET",
        "/admin/rights-requests"
    ));
    assert!(has(&recorded, RouteClass::Admin, "GET", "/metrics"));
    assert!(has(&recorded, RouteClass::Admin, "POST", "/clients"));
    assert!(has(
        &recorded,
        RouteClass::Service,
        "POST",
        "/internal/step-up/consume"
    ));
    assert!(has(
        &recorded,
        RouteClass::Service,
        "POST",
        "/internal/organizations"
    ));
    assert!(has(&recorded, RouteClass::Userinfo, "GET", "/userinfo"));

    // A path that answers several methods is recorded once per method, each with its own class.
    for method in ["GET", "DELETE", "PATCH"] {
        assert!(has(
            &recorded,
            RouteClass::Admin,
            method,
            "/admin/users/:id"
        ));
    }
    for method in ["GET", "POST"] {
        assert!(has(&recorded, RouteClass::Public, method, "/authorize"));
    }
    for method in ["POST", "DELETE"] {
        assert!(has(&recorded, RouteClass::Public, method, "/web/session"));
    }

    // Every class has routes; in test builds the developer class has E2a's `_test` routes.
    let classes: BTreeSet<RouteClass> = recorded.iter().map(|r| r.class).collect();
    for class in [
        RouteClass::Protected,
        RouteClass::Public,
        RouteClass::Admin,
        RouteClass::Service,
        RouteClass::Developer,
        RouteClass::Userinfo,
        RouteClass::Setup,
        RouteClass::Scim,
    ] {
        assert!(classes.contains(&class), "no {class:?} route recorded");
    }

    // Nothing is recorded twice, and every path is absolute.
    let unique: BTreeSet<(&str, &str)> = recorded.iter().map(|r| (r.method, r.path)).collect();
    assert_eq!(unique.len(), recorded.len(), "a route is recorded twice");
    assert!(recorded.iter().all(|r| r.path.starts_with('/')));
}

/// The record is only complete if nothing registers around it: `routes.rs` has no raw
/// `.route(` call left, so a new route has to go through a class builder.
#[test]
fn routes_rs_registers_only_through_the_class_builders() {
    let raw: Vec<&str> = include_str!("routes.rs")
        .lines()
        .filter(|l| l.trim_start().starts_with(".route("))
        .collect();
    assert!(raw.is_empty(), "raw route registrations: {raw:?}");
}

/// The client-specific native API of one former first-party app is gone: no OTP challenges under
/// `/v1/mobile-auth`, no hosted passkey enrolment or step-up under `/v1/security`, no `/v1/sessions`
/// list. Sessions, step-up and passkeys are served by the generic routes.
#[tokio::test(flavor = "multi_thread")]
async fn the_removed_native_app_api_is_not_routed() {
    let (_, recorded) = crate::routes::create_router_recorded(test_state().await);
    for r in &recorded {
        assert!(
            !r.path.starts_with("/v1/mobile-auth")
                && !r.path.starts_with("/v1/sessions")
                && !r.path.starts_with("/v1/security/step-up")
                && !r.path.starts_with("/v1/security/passkey-enrollments")
                && !r.path.starts_with("/passkeys/enroll"),
            "{} {} is still routed",
            r.method,
            r.path
        );
    }
    assert!(has(&recorded, RouteClass::Protected, "GET", "/sessions"));
    assert!(has(
        &recorded,
        RouteClass::Protected,
        "POST",
        "/account/step-up"
    ));
    assert!(has(
        &recorded,
        RouteClass::Protected,
        "POST",
        "/2fa/passkey/register/start"
    ));
}
