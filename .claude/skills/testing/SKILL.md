---
name: testing
description: How to write and run tests in treato-auth: the in-process handler harness, DB-backed tests on treato_test_* databases only, concurrency tests for consumes, soft-token WebAuthn tests.
---

# Testing

## Rules
- Every bug fix ships with a test that fails on the old code. Prove it once by reverting the fix locally.
- Never point a test at `.env`, the dev app database or production. `TREATO_TEST_DATABASE_URL` must name a database starting with `treato_test_`; the harness panics otherwise.
- Tests that are skipped when the env var is unset must say so in their first line.

## Handler tests (no server)
`crates/api/src/test_support.rs`:
```rust
let app = test_app().await;                                  // full router, services disabled
let res = request_json(&app, Method::POST, "/login", &json!({...})).await;
assert_eq!(res.status, StatusCode::UNAUTHORIZED);
let body: serde_json::Value = res.json();
```
- `test_state_with(|c| c.security.admin_mfa_required = true)` to tweak config.
- `test_state_with_cache(cache, ..)` to inject a cache (use a disconnected `CacheStore` to simulate an outage).
- Console routes (`/admin/*`, `/clients*`, `/metrics`) and organization routes take the browser-session cookie only. `app_for` puts a shim in front of the router that turns a token-bound request to those paths into the equivalent cookie request (so older tests keep their `Bearer` helpers). To test the cookie path itself use `test_support::browser_session` and `cookie_request`; to send a request unchanged (a bearer on a console route, a foreign `Origin`) add the header `x-test-raw`. Examples: `crates/api/src/web_session_tests.rs`.

## DB-backed tests
- **No local Postgres (founder, 28 Oct 2026).** DB-backed tests use separate `treato_test_dev1`..`3` databases on the DEV Postgres server (port 5433). That is not the dev app database, and never port 5432 (production).
  - The URLs are in `~/.treato-auth-test-db.env` (mode 600, `TREATO_TEST_DATABASE_URL_1..3`). `source` that file; never print it.
  - One database per concurrent agent. Migrations run on connect.
  - Use `--test-threads=2`. The dev server is shared with the dev app database, and one full run at 4+ threads flooded it (112 spurious failures, 28 Oct).
  - If the full run is still too heavy, run it module by module. `sign_in_experience::admin_round_trip…` and `upstream::browser_and_native_flows…` share a settings row and need `--test-threads=1`.
- Create your own rows with unique markers (`*@example.invalid`), clean up with a drop guard, assert deltas rather than absolute counts.
- Pattern: `crates/storage/tests/sessions_queries.rs`.

## OpenFGA
The OpenFGA mirror is behind the `openfga` cargo feature: run its tests with `cargo test -p treato-api --features openfga -- authz`. Tests that write or check tuples run a real OpenFGA, never a stand-in: `crate::openfga_test_server::test_openfga()` starts `openfga run` (memory datastore, preshared key) per test, loads the documented model (`crates/api/src/testdata/openfga_model.json`, from `docs/src/advanced/openfga-model.fga`) and returns `None` without a binary. Binary: `TREATO_TEST_OPENFGA_BIN` or `openfga` on `PATH` (release v1.22.0 from github.com/openfga/openfga; CI installs it). Regenerate the model JSON when the documented model changes.

## Concurrency
For any consume or rotate: spawn two tasks on the same code/token with a barrier, assert exactly one `Ok` and that the loser gets the specific error (reuse, spent, invalid).

## WebAuthn
Use `webauthn-authenticator-rs` soft passkeys to drive full register and login ceremonies against the real `WebAuthnService`; never hand-build `PublicKeyCredential` JSON.

## Run
```bash
cargo test --workspace
source ~/.treato-auth-test-db.env && TREATO_TEST_DATABASE_URL="$TREATO_TEST_DATABASE_URL_1" cargo test -j2 --workspace -- --test-threads=2
cargo test -p treato-api handlers::email_otp     # one module
```
