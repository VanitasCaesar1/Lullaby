---
name: testing
description: How to write and run tests in lullaby: the in-process handler harness, DB-backed tests on lullaby_test_* databases only, concurrency tests for consumes, soft-token WebAuthn tests.
---

# Testing

## Rules
- Every bug fix ships with a test that fails on the old code. Prove it once by reverting the fix locally.
- Never point a test at `.env`, an app database or production. `LULLABY_TEST_DATABASE_URL` must name a database starting with `lullaby_test_`; the harness panics otherwise.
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
- Use a throwaway PostgreSQL (14 or later) and a database named `lullaby_test_*`, for example
  `createdb lullaby_test_lullaby`. Migrations run on connect. Never the app's own database, never production.
- Tests spawn their own `redis-server` (or use `LULLABY_TEST_REDIS_URL`).
- The suite shares one database: use `--test-threads=4` on a small machine. A few tests contend on shared rows when the
  whole suite runs at once; if one fails, re-run it alone before deciding it is broken.
- After editing `migrations/001_baseline.sql` (only before the first real deployment), drop and recreate the test
  database.
- Create your own rows with unique markers (`*@example.invalid`), clean up with a drop guard, assert deltas rather than
  absolute counts.
- Pattern: `crates/storage/tests/sessions_queries.rs`.

## OpenFGA
The OpenFGA mirror is behind the `openfga` cargo feature: run its tests with `cargo test -p lullaby-api --features openfga -- authz`. Tests that write or check tuples run a real OpenFGA, never a stand-in: `crate::openfga_test_server::test_openfga()` starts `openfga run` (memory datastore, preshared key) per test, loads the documented model (`crates/api/src/testdata/openfga_model.json`, from `docs/src/advanced/openfga-model.fga`) and returns `None` without a binary. Binary: `LULLABY_TEST_OPENFGA_BIN` or `openfga` on `PATH` (release v1.22.0 from github.com/openfga/openfga; CI installs it). Regenerate the model JSON when the documented model changes.

## Concurrency
For any consume or rotate: spawn two tasks on the same code/token with a barrier, assert exactly one `Ok` and that the loser gets the specific error (reuse, spent, invalid).

## WebAuthn
Use `webauthn-authenticator-rs` soft passkeys to drive full register and login ceremonies against the real `WebAuthnService`; never hand-build `PublicKeyCredential` JSON.

## Run
```bash
cargo test --workspace
LULLABY_TEST_DATABASE_URL=postgres://localhost/lullaby_test_lullaby LULLABY_REQUIRE_DB=1 cargo test --workspace -- --test-threads=4
cargo test -p lullaby-api handlers::email_otp     # one module
```

## End to end
`scripts/smoke.sh` runs the real binary against a fresh `lullaby_test_*` database and drives sign-up, sign-in, the
first Owner, OAuth with PKCE, refresh, revocation and a machine client with curl
(`docs/src/contributing/development.md`).
