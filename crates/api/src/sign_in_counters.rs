//! Sign-in counters (`docs/designs/flows-and-contracts.md` §6): two Prometheus counters on the
//! sign-in and account routes, read from `/metrics`.
//!
//! - `lullaby_auth_requests_total{route,outcome,client}`: every request on those routes.
//! - `lullaby_sign_ins_total{route,client}`: the completed sign-ins among them.
//!
//! The labels are bounded by construction, so `/metrics` cannot grow with traffic:
//! - `route` is the matched path pattern of a route that [`ClassedRoutes`](crate::route_policy)
//!   recorded (`/upstream/:provider/token`, never the URL asked for). A request that matched no
//!   route is not counted.
//! - `outcome` is `ok`, `mfa_required`, `password_change_required`, `other` or an
//!   [`ErrorCode`], read from the response extensions where [`ApiError`](crate::error::ApiError)
//!   put it (never the body).
//! - `client` is the `client_id` of a client the operator registered, `dynamic` for a client made
//!   by dynamic registration (`dyn_` prefix), `none` when the request named no client and
//!   `unknown` for an id nobody registered.
//!
//! No user id, identifier, address, user agent or free text is ever a label. A handler that
//! knows its client says so with [`note_client`]; the layer never reads a request body.
//! `[telemetry] sign_in_counters = false` leaves the layer off the router.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    extract::{MatchedPath, Request, State},
    middleware::Next,
    response::Response,
};

use crate::error::ErrorCode;
use crate::route_policy::{Recorded, RouteClass};
use crate::AppState;

/// `client` label of a request that named no client.
pub(crate) const CLIENT_NONE: &str = "none";
/// `client` label of every client made by dynamic registration (RFC 7591).
pub(crate) const CLIENT_DYNAMIC: &str = "dynamic";
/// `client` label of an id that is neither registered nor dynamic.
pub(crate) const CLIENT_UNKNOWN: &str = "unknown";
/// The id `dynamic_register_client` generates starts with this.
const DYNAMIC_PREFIX: &str = "dyn_";
/// A longer id is not looked up: no client can have one.
const MAX_CLIENT_ID_LEN: usize = 128;

/// The 2xx and 3xx outcome of a request.
pub(crate) const OUTCOME_OK: &str = "ok";
/// A 200 that asked for a second factor instead of issuing tokens.
pub(crate) const OUTCOME_MFA_REQUIRED: &str = "mfa_required";
/// A 200 that asked for a new password instead of issuing tokens.
pub(crate) const OUTCOME_PASSWORD_CHANGE: &str = "password_change_required";
/// A 4xx or 5xx answer without an `ErrorCode`.
pub(crate) const OUTCOME_OTHER: &str = "other";

/// Routes whose success issues tokens or a web session, as (method, path). `POST /token` is here
/// for its authorization-code grant only (its handler marks the other grants with
/// [`note_not_a_sign_in`]); `/oauth/token` is the same handler.
pub(crate) const SIGN_IN_ROUTES: &[(&str, &str)] = &[
    ("POST", "/login"),
    ("POST", "/login/mfa"),
    ("POST", "/login/phone"),
    ("POST", "/login/passkey/finish"),
    ("POST", "/login/mfa/passkey/finish"),
    ("POST", "/login/ldap"),
    ("POST", "/otp/verify"),
    ("POST", "/phone/otp/verify"),
    ("POST", "/email/otp/verify"),
    ("POST", "/magic-link/verify"),
    ("POST", "/social/token"),
    ("POST", "/upstream/:provider/token"),
    ("POST", "/register/email/complete"),
    ("POST", "/web/session"),
    ("POST", "/token"),
    ("POST", "/oauth/token"),
];

/// The sign-in and account route families whose requests are counted. A recorded public or
/// protected route is counted when its path is one of these or below one. The route itself is
/// still taken from the record: this only says which recorded routes belong to the groups.
const COUNTED_FAMILIES: &[&str] = &[
    "/login",
    "/register",
    "/otp",
    "/phone",
    "/email/otp",
    "/magic-link",
    "/social",
    "/upstream",
    "/token",
    "/oauth/token",
    "/authorize",
    "/oauth/authorize",
    "/identify",
    "/recovery",
    "/password/reset",
    "/reset-password",
    "/web/session",
    "/sso",
    "/2fa",
    "/passkey",
];

fn in_counted_family(path: &str) -> bool {
    COUNTED_FAMILIES.iter().any(|family| {
        path.strip_prefix(family)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

// ── What a handler tells the layer ──────────────────────────────────────────────────────────

/// What the request ended in, when it was not a plain success.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Step {
    #[default]
    Completed,
    MfaRequired,
    PasswordChange,
    NotASignIn,
}

#[derive(Default)]
struct Tally {
    client: Option<String>,
    step: Step,
}

tokio::task_local! {
    /// The request being counted: set by [`layer`] around the handler, so [`note_client`] and
    /// the `note_*` functions need no argument and do nothing outside a counted request.
    static TALLY: Arc<Mutex<Tally>>;
}

fn with_tally(f: impl FnOnce(&mut Tally)) {
    let _ = TALLY.try_with(|tally| {
        f(&mut tally
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()));
    });
}

/// The `client_id` this request names, as the handler read it. Counted only when the client is
/// registered or dynamic (see [`bucket`]); anything else becomes a bucket.
pub(crate) fn note_client(client_id: Option<&str>) {
    let client = client_id
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(|c| c.chars().take(MAX_CLIENT_ID_LEN + 1).collect::<String>());
    with_tally(|t| t.client = client);
}

/// A second factor is owed: the 200 answer is a challenge, not a sign-in.
pub(crate) fn note_mfa_required() {
    with_tally(|t| t.step = Step::MfaRequired);
}

/// A new password is owed: the 200 answer carries no tokens.
pub(crate) fn note_password_change_required() {
    with_tally(|t| t.step = Step::PasswordChange);
}

/// This success is not a sign-in (`POST /token` with a refresh or machine grant).
pub(crate) fn note_not_a_sign_in() {
    with_tally(|t| t.step = Step::NotASignIn);
}

// ── The counters ────────────────────────────────────────────────────────────────────────────

type RequestKey = (&'static str, &'static str, String);
type SignInKey = (&'static str, String);

/// `lullaby_auth_requests_total{route,outcome,client}`, counted in this process since it started.
static AUTH_REQUESTS: Mutex<BTreeMap<RequestKey, u64>> = Mutex::new(BTreeMap::new());
/// `lullaby_sign_ins_total{route,client}`.
static SIGN_INS: Mutex<BTreeMap<SignInKey, u64>> = Mutex::new(BTreeMap::new());

/// Count one request. A poisoned lock only means another thread panicked while counting.
pub(crate) fn count_request(route: &'static str, outcome: &'static str, client: &str) {
    let mut counts = AUTH_REQUESTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *counts
        .entry((route, outcome, client.to_string()))
        .or_insert(0) += 1;
}

/// Count one completed sign-in.
pub(crate) fn count_sign_in(route: &'static str, client: &str) {
    let mut counts = SIGN_INS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *counts.entry((route, client.to_string())).or_insert(0) += 1;
}

/// The two counters as Prometheus text; empty until something was counted.
pub(crate) fn render(out: &mut String) {
    {
        let counts = AUTH_REQUESTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !counts.is_empty() {
            out.push_str("# HELP lullaby_auth_requests_total Requests on the sign-in and account routes, by route, outcome and client\n");
            out.push_str("# TYPE lullaby_auth_requests_total counter\n");
            for ((route, outcome, client), count) in counts.iter() {
                out.push_str(&format!(
                    "lullaby_auth_requests_total{{route=\"{}\",outcome=\"{}\",client=\"{}\"}} {count}\n",
                    escape(route),
                    escape(outcome),
                    escape(client)
                ));
            }
            out.push('\n');
        }
    }
    let counts = SIGN_INS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !counts.is_empty() {
        out.push_str("# HELP lullaby_sign_ins_total Completed sign-ins, by route and client\n");
        out.push_str("# TYPE lullaby_sign_ins_total counter\n");
        for ((route, client), count) in counts.iter() {
            out.push_str(&format!(
                "lullaby_sign_ins_total{{route=\"{}\",client=\"{}\"}} {count}\n",
                escape(route),
                escape(client)
            ));
        }
        out.push('\n');
    }
}

/// A label value in the Prometheus text format.
fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
pub(crate) fn requests_counted(route: &str, outcome: &str, client: &str) -> u64 {
    let counts = AUTH_REQUESTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    counts
        .iter()
        .filter(|((r, o, c), _)| *r == route && *o == outcome && c == client)
        .map(|(_, n)| *n)
        .sum()
}

#[cfg(test)]
pub(crate) fn sign_ins_counted(route: &str, client: &str) -> u64 {
    let counts = SIGN_INS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    counts
        .iter()
        .filter(|((r, c), _)| *r == route && c == client)
        .map(|(_, n)| *n)
        .sum()
}

/// How many series the two counters hold for `route`.
#[cfg(test)]
pub(crate) fn series_for(route: &str) -> usize {
    let requests = AUTH_REQUESTS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let sign_ins = SIGN_INS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    requests.keys().filter(|(r, _, _)| *r == route).count()
        + sign_ins.keys().filter(|(r, _)| *r == route).count()
}

// ── The client label ────────────────────────────────────────────────────────────────────────

/// How long a registry answer is kept. A client registered or removed shows within this.
const CLIENT_CACHE_TTL: Duration = Duration::from_secs(60);
/// Answers kept; the cache is emptied when it is full, so a flood of ids cannot grow it.
const CLIENT_CACHE_CAP: usize = 1024;

static CLIENT_CACHE: Mutex<Option<HashMap<String, (bool, Instant)>>> = Mutex::new(None);

fn cached(id: &str) -> Option<bool> {
    let cache = CLIENT_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (registered, at) = cache.as_ref()?.get(id)?;
    (at.elapsed() < CLIENT_CACHE_TTL).then_some(*registered)
}

fn remember(id: &str, registered: bool) {
    let mut cache = CLIENT_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let map = cache.get_or_insert_with(HashMap::new);
    if map.len() >= CLIENT_CACHE_CAP {
        map.clear();
    }
    map.insert(id.to_string(), (registered, Instant::now()));
}

/// The label for a client id whose registration is `registered` (`None` is not known yet).
/// Returns `Ok(label)` when it is settled, `Err(())` when the registry must be asked first.
fn bucket(id: Option<&str>, registered: Option<bool>) -> Result<String, ()> {
    let Some(id) = id else {
        return Ok(CLIENT_NONE.to_string());
    };
    if id.starts_with(DYNAMIC_PREFIX) {
        return Ok(CLIENT_DYNAMIC.to_string());
    }
    if id.chars().count() > MAX_CLIENT_ID_LEN {
        return Ok(CLIENT_UNKNOWN.to_string());
    }
    match registered {
        Some(true) => Ok(id.to_string()),
        Some(false) => Ok(CLIENT_UNKNOWN.to_string()),
        None => Err(()),
    }
}

/// The `client` label for what the handler noted: bounded by the clients the operator registered.
async fn client_label(state: &AppState, id: Option<&str>) -> String {
    match bucket(id, id.and_then(cached)) {
        Ok(label) => label,
        Err(()) => {
            let id = id.unwrap_or_default();
            match state.storage.clients().get(id).await {
                Ok(found) => {
                    remember(id, found.is_some());
                    bucket(Some(id), Some(found.is_some())).unwrap_or_default()
                }
                // A registry that cannot be read says nothing about the id.
                Err(_) => CLIENT_UNKNOWN.to_string(),
            }
        }
    }
}

// ── The layer ───────────────────────────────────────────────────────────────────────────────

/// Which routes the layer counts, built from the routes `ClassedRoutes` recorded.
pub(crate) struct Plan {
    state: AppState,
    /// Counted route patterns; the value is the recorded `'static` path used as the label.
    routes: HashMap<&'static str, &'static str>,
    sign_in: HashSet<(&'static str, &'static str)>,
}

impl Plan {
    fn new(
        state: AppState,
        counted: impl IntoIterator<Item = &'static str>,
        sign_in: impl IntoIterator<Item = (&'static str, &'static str)>,
    ) -> Self {
        Self {
            state,
            routes: counted.into_iter().map(|p| (p, p)).collect(),
            sign_in: sign_in.into_iter().collect(),
        }
    }
}

/// The plan for the recorded routes, or `None` when `[telemetry] sign_in_counters` is off (the
/// router then has no counting layer at all).
pub(crate) fn plan(state: &AppState, recorded: &[Recorded]) -> Option<Arc<Plan>> {
    if !state.config.telemetry.sign_in_counters {
        return None;
    }
    let paths: Vec<&'static str> = recorded
        .iter()
        .filter(|r| matches!(r.class, RouteClass::Public | RouteClass::Protected))
        .filter(|r| in_counted_family(r.path))
        .map(|r| r.path)
        .collect();
    let sign_in = recorded
        .iter()
        .filter(|r| SIGN_IN_ROUTES.contains(&(r.method, r.path)))
        .map(|r| (r.method, r.path));
    Some(Arc::new(Plan::new(state.clone(), paths, sign_in)))
}

/// The counting layer: runs the handler with a tally in scope, then counts the answer.
pub(crate) async fn layer(State(plan): State<Arc<Plan>>, request: Request, next: Next) -> Response {
    let Some(route) = request
        .extensions()
        .get::<MatchedPath>()
        .and_then(|matched| plan.routes.get(matched.as_str()).copied())
    else {
        return next.run(request).await;
    };
    let method = request.method().as_str();
    let signs_in = plan
        .sign_in
        .iter()
        .any(|(m, path)| *m == method && *path == route);

    let tally = Arc::new(Mutex::new(Tally::default()));
    let response = TALLY.scope(tally.clone(), next.run(request)).await;

    let (client, step) = {
        let tally = tally
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (tally.client.clone(), tally.step)
    };
    let status = response.status();
    let success = status.is_success();
    let outcome = if success || status.is_redirection() {
        match step {
            Step::MfaRequired => OUTCOME_MFA_REQUIRED,
            Step::PasswordChange => OUTCOME_PASSWORD_CHANGE,
            Step::Completed | Step::NotASignIn => OUTCOME_OK,
        }
    } else {
        response
            .extensions()
            .get::<ErrorCode>()
            .map_or(OUTCOME_OTHER, |code| code.as_str())
    };
    let client = client_label(&plan.state, client.as_deref()).await;
    count_request(route, outcome, &client);
    if signs_in && success && step == Step::Completed {
        count_sign_in(route, &client);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ApiError;
    use crate::test_support::{test_database_url, test_state, test_state_with};
    use axum::{
        body::Body,
        http::{Request as HttpRequest, StatusCode},
        middleware::from_fn_with_state,
        routing::post,
        Router,
    };
    use tower::ServiceExt;

    fn recorded(path: &'static str) -> Vec<Recorded> {
        vec![Recorded {
            class: RouteClass::Public,
            method: "POST",
            path,
        }]
    }

    /// A router whose one route stands in for a sign-in route; `handler` plays the handler.
    fn app<H, T>(plan: Arc<Plan>, path: &'static str, handler: H) -> Router
    where
        H: axum::handler::Handler<T, ()>,
        T: 'static,
    {
        Router::new()
            .route(path, post(handler))
            .layer(from_fn_with_state(plan, layer))
    }

    async fn hit(app: &Router, path: &str) -> StatusCode {
        app.clone()
            .oneshot(
                HttpRequest::post(path)
                    .body(Body::empty())
                    .expect("a request"),
            )
            .await
            .expect("a response")
            .status()
    }

    /// A plan over `path` as a sign-in route, over the real state.
    async fn plan_for(path: &'static str) -> Arc<Plan> {
        let state = test_state().await;
        Arc::new(Plan::new(state, [path], [("POST", path)]))
    }

    #[test]
    fn families_match_whole_segments_only() {
        assert!(in_counted_family("/login"));
        assert!(in_counted_family("/login/mfa/passkey/finish"));
        assert!(in_counted_family("/upstream/:provider/token"));
        assert!(in_counted_family("/2fa/totp/setup"));
        assert!(!in_counted_family("/loginx"));
        assert!(!in_counted_family("/health"));
        assert!(!in_counted_family("/admin/users"));
        assert!(!in_counted_family("/.well-known/jwks.json"));
    }

    #[test]
    fn the_client_label_is_one_of_a_bounded_set() {
        assert_eq!(bucket(None, None).as_deref(), Ok(CLIENT_NONE));
        assert_eq!(
            bucket(Some("dyn_abc123"), None).as_deref(),
            Ok(CLIENT_DYNAMIC)
        );
        assert_eq!(bucket(Some("web"), Some(true)).as_deref(), Ok("web"));
        assert_eq!(
            bucket(Some("whoever"), Some(false)).as_deref(),
            Ok(CLIENT_UNKNOWN)
        );
        assert_eq!(bucket(Some("web"), None), Err(()), "the registry decides");
        let long = "x".repeat(MAX_CLIENT_ID_LEN + 1);
        assert_eq!(
            bucket(Some(&long), Some(true)).as_deref(),
            Ok(CLIENT_UNKNOWN),
            "a too long id is never a label"
        );
    }

    #[test]
    fn rendering_follows_the_prometheus_text_format_and_escapes_values() {
        assert_eq!(escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        count_request("/test-render", OUTCOME_OK, CLIENT_NONE);
        count_sign_in("/test-render", CLIENT_NONE);
        let mut out = String::new();
        render(&mut out);
        assert!(out.contains("# TYPE lullaby_auth_requests_total counter"));
        assert!(out.contains("# TYPE lullaby_sign_ins_total counter"));
        assert!(out.contains(
            "lullaby_auth_requests_total{route=\"/test-render\",outcome=\"ok\",client=\"none\"} "
        ));
        assert!(out.contains("lullaby_sign_ins_total{route=\"/test-render\",client=\"none\"} "));
    }

    /// DB-backed: returns at once when `LULLABY_TEST_DATABASE_URL` is unset.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_completed_sign_in_is_counted_and_a_refused_one_is_counted_by_its_code() {
        if test_database_url().is_none() {
            return;
        }
        const OK: &str = "/test-counters/ok";
        const REFUSED: &str = "/test-counters/refused";
        let ok_app = app(plan_for(OK).await, OK, || async {
            note_client(Some("dyn_one"));
            StatusCode::OK
        });
        assert_eq!(hit(&ok_app, OK).await, StatusCode::OK);
        assert_eq!(requests_counted(OK, "ok", CLIENT_DYNAMIC), 1);
        assert_eq!(sign_ins_counted(OK, CLIENT_DYNAMIC), 1);

        let refused_app = app(plan_for(REFUSED).await, REFUSED, || async {
            note_client(None);
            Err::<StatusCode, _>(ApiError::from_code(ErrorCode::InvalidCode, "No"))
        });
        assert_eq!(hit(&refused_app, REFUSED).await, StatusCode::BAD_REQUEST);
        assert_eq!(
            requests_counted(REFUSED, ErrorCode::InvalidCode.as_str(), CLIENT_NONE),
            1
        );
        assert_eq!(
            sign_ins_counted(REFUSED, CLIENT_NONE),
            0,
            "a refusal is no sign-in"
        );

        // A 4xx without a code is `other`.
        const BARE: &str = "/test-counters/bare";
        let bare_app = app(plan_for(BARE).await, BARE, || async {
            StatusCode::IM_A_TEAPOT
        });
        assert_eq!(hit(&bare_app, BARE).await, StatusCode::IM_A_TEAPOT);
        assert_eq!(requests_counted(BARE, OUTCOME_OTHER, CLIENT_NONE), 1);
    }

    /// DB-backed.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_mfa_challenge_is_not_a_sign_in() {
        if test_database_url().is_none() {
            return;
        }
        const MFA: &str = "/test-counters/mfa";
        let mfa_app = app(plan_for(MFA).await, MFA, || async {
            note_mfa_required();
            StatusCode::OK
        });
        assert_eq!(hit(&mfa_app, MFA).await, StatusCode::OK);
        assert_eq!(requests_counted(MFA, OUTCOME_MFA_REQUIRED, CLIENT_NONE), 1);
        assert_eq!(requests_counted(MFA, OUTCOME_OK, CLIENT_NONE), 0);
        assert_eq!(sign_ins_counted(MFA, CLIENT_NONE), 0);

        const GRANT: &str = "/test-counters/grant";
        let grant_app = app(plan_for(GRANT).await, GRANT, || async {
            note_not_a_sign_in();
            StatusCode::OK
        });
        assert_eq!(hit(&grant_app, GRANT).await, StatusCode::OK);
        assert_eq!(requests_counted(GRANT, OUTCOME_OK, CLIENT_NONE), 1);
        assert_eq!(
            sign_ins_counted(GRANT, CLIENT_NONE),
            0,
            "a refresh is no sign-in"
        );
    }

    /// DB-backed: a flood of distinct client ids and distinct paths adds no series.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_flood_of_client_ids_and_paths_does_not_grow_the_series() {
        if test_database_url().is_none() {
            return;
        }
        const FLOOD: &str = "/test-counters/flood";
        let noted = Arc::new(Mutex::new(String::new()));
        let handler_noted = noted.clone();
        let flood_app = app(plan_for(FLOOD).await, FLOOD, move || {
            let id = handler_noted
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            async move {
                note_client(Some(&id));
                StatusCode::OK
            }
        });
        for i in 0..150 {
            // Half are dynamic-looking, half are ids nobody registered.
            let id = if i % 2 == 0 {
                format!("dyn_{i}")
            } else {
                format!("nobody-{i}")
            };
            *noted
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = id;
            assert_eq!(hit(&flood_app, FLOOD).await, StatusCode::OK);
        }
        assert_eq!(requests_counted(FLOOD, OUTCOME_OK, CLIENT_DYNAMIC), 75);
        assert_eq!(requests_counted(FLOOD, OUTCOME_OK, CLIENT_UNKNOWN), 75);
        // Two client labels, one outcome: two request series and two sign-in series.
        assert_eq!(series_for(FLOOD), 4);

        // Distinct URLs on a route nobody declared match nothing and are not counted.
        let before = AUTH_REQUESTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        for i in 0..100 {
            assert_eq!(
                hit(&flood_app, &format!("/test-counters/flood/{i}")).await,
                StatusCode::NOT_FOUND
            );
        }
        let after = AUTH_REQUESTS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        assert_eq!(before, after, "an unmatched path is no series");
    }

    /// DB-backed: the pattern is the label, not the URL asked for.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_label_is_the_pattern_and_the_setting_off_counts_nothing() {
        if test_database_url().is_none() {
            return;
        }
        const PATTERN: &str = "/test-counters/p/:provider/token";
        let pattern_app = app(plan_for(PATTERN).await, PATTERN, || async {
            StatusCode::OK
        });
        assert_eq!(
            hit(
                &pattern_app,
                "/test-counters/p/someone@example.invalid/token"
            )
            .await,
            StatusCode::OK
        );
        assert_eq!(requests_counted(PATTERN, OUTCOME_OK, CLIENT_NONE), 1);
        let mut out = String::new();
        render(&mut out);
        assert!(
            !out.contains("someone@example.invalid"),
            "no URL in a label"
        );

        // Off: no plan, so no layer on the router.
        let off = test_state_with(|c| c.telemetry.sign_in_counters = false).await;
        assert!(plan(&off, &recorded("/login")).is_none());
        let on = test_state().await;
        assert!(plan(&on, &recorded("/login")).is_some());
        // A route outside the families is not counted even when on.
        let on_plan = plan(&on, &recorded("/health")).expect("on");
        assert!(on_plan.routes.is_empty());
    }

    /// DB-backed: what the layer counts and what signs in are routes the router really records.
    #[tokio::test(flavor = "multi_thread")]
    async fn every_sign_in_route_is_a_recorded_route() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let (_, recorded) = crate::routes::create_router_recorded(state.clone());
        for (method, path) in SIGN_IN_ROUTES {
            assert!(
                recorded
                    .iter()
                    .any(|r| r.method == *method && r.path == *path),
                "{method} {path} is not a registered route"
            );
        }
        let plan = plan(&state, &recorded).expect("on by default");
        for (_, path) in SIGN_IN_ROUTES {
            assert!(plan.routes.contains_key(path), "{path} is not counted");
        }
        assert!(plan.routes.contains_key("/login"));
        assert!(!plan.routes.contains_key("/health"));
        assert!(!plan.routes.contains_key("/admin/users"));
    }

    /// DB-backed: through the real router a refused sign-in counts under its code.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_real_router_counts_a_refused_login() {
        if test_database_url().is_none() {
            return;
        }
        let app = crate::test_support::test_app().await;
        let before: u64 = {
            let counts = AUTH_REQUESTS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            counts
                .iter()
                .filter(|((r, _, _), _)| *r == "/login")
                .map(|(_, n)| *n)
                .sum()
        };
        let res = app
            .clone()
            .oneshot(
                HttpRequest::post("/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"email":"nobody-counters@example.invalid","password":"wrong-password-1","client_id":"dyn_counters"}"#,
                    ))
                    .expect("a request"),
            )
            .await
            .expect("a response");
        assert!(res.status().is_client_error(), "{}", res.status());
        let after: u64 = {
            let counts = AUTH_REQUESTS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            counts
                .iter()
                .filter(|((r, _, _), _)| *r == "/login")
                .map(|(_, n)| *n)
                .sum()
        };
        assert!(after > before, "the refused login was counted");
        let by_code: u64 = ErrorCode::ALL
            .iter()
            .map(|c| requests_counted("/login", c.as_str(), CLIENT_DYNAMIC))
            .sum();
        assert!(
            by_code >= 1,
            "counted under its error code, for the dynamic client"
        );
    }
}
