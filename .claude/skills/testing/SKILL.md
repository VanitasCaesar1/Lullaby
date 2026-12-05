---
name: testing
description: How to write and run tests in lullaby: the in-process handler harness, DB-backed tests on lullaby_test_* databases only, concurrency tests for consumes, soft-token WebAuthn tests, the Playwright browser suite for the hosted pages.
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
The OpenFGA mirror is behind the `openfga` cargo feature: run its tests with `cargo test -p lullaby-api --features openfga -- authz`. Tests that write or check tuples run a real OpenFGA, never a stand-in: `crate::openfga_test_server::test_openfga()` starts `openfga run` (memory datastore, preshared key) per test, loads the documented model (`crates/api/src/testdata/openfga_model.json`, from `deploy/openfga/model.fga`) and returns `None` without a binary. Binary: `LULLABY_TEST_OPENFGA_BIN` or `openfga` on `PATH` (release v1.22.0 from github.com/openfga/openfga; CI installs it). Regenerate the model JSON when the documented model changes.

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
(`site/content/docs/contributing/development.mdx`).

## Browser suite (`web/e2e`)
Read "The browser suite" in `site/content/docs/contributing/development.mdx` first. In short:
- Run it from `web/`: `npm run e2e` (WebKit desktop, the default; a Mac without Chrome has only WebKit, do not install
  other browsers), `E2E_MATRIX=pr npm run e2e`, and `E2E_MATRIX=full npm run e2e` (all six projects, in CI or in the
  public Playwright Linux container). Needs `target/debug/lullaby` built, Postgres (`E2E_PG`, default
  `postgres://localhost`), `redis-server`, and a database name that starts with `lullaby_test_` (the suite makes its own).
- A hosted-page change adds or updates a browser test. Specs live in `web/e2e/flows/`; steps are found through
  `fixtures/hosted.ts` (accessible names in English until `data-lx-step` exists), never a CSS class.
- Each test gets its own identity (`identity`, `another(label)`, `account()`), its own `X-Real-IP` and its own OAuth
  request (`app.request()`, `app.returned()`). Codes and links the server emails or texts are read from the capture
  server (`mailbox`). Authenticator codes: `fixtures/totp.ts` (one enrol and one sign-in per account without waiting).
- Designed but unbuilt behaviour: `waitsFor('<item>', '<what>')` (a `test.fail`); it must name the item of
  `docs/designs/flows-and-contracts.md`. `E2E_SHOW_GAPS=1` shows why it fails.
- Flaky: a person marks it `test.fixme` with an issue link; a release needs no `test.fixme` on a test titled `CUJ <n>: ...`.
- Do not change a test to match a regression: if the page changed on purpose, change the test and say why.
