# Development

How the repository is laid out, how to build and test it, and the end-to-end smoke test. The rules every change follows
are in [Rust rules](rust-rules.md) and [Security testing](security-testing.md).

## Layout

| Path | What |
|---|---|
| `crates/common` (`lullaby-common`) | configuration, shared types, errors, audit keys |
| `crates/auth` (`lullaby-core`) | JWT, passwords, TOTP, WebAuthn, SAML, OTP services, SMS and email providers |
| `crates/storage` (`lullaby-storage`) | PostgreSQL repositories (sqlx) and the cache |
| `crates/api` (`lullaby-api`, binary `lullaby`) | Axum handlers, routes, middleware, workers, the in-process test harness |
| `migrations/` | `001_baseline.sql` (the schema and its seed rows) and later numbered changes, embedded and applied at start-up |
| `web/` | the React app: hosted sign-in, account pages, admin console; built into `static/` |
| `packages/auth-client` | `@lullaby/auth-client`, the TypeScript client generated from the OpenAPI document |
| `docs/` | this book (`mdbook build docs`) |
| `deploy/` | the example Docker Compose stack |
| `scripts/` | `smoke.sh` (end-to-end smoke test), `e2e.sh` (the TypeScript client against a server), `security_checks.sh` |

## Build and check

```bash
cargo build --workspace --all-targets
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p lullaby-api --all-targets --features openfga -- -D warnings
cargo audit
cd web && npm ci && npm run typecheck && npm test && npm run build
cd packages/auth-client && npm ci && npm run build && npm test
mdbook build docs
```

`npm run build` in `web/` writes `static/`. Only `static/index.html` and the hand-written files there are tracked; the
built assets are not.

## Tests

Most tests run in process (`crates/api/src/test_support.rs`: `test_app`, `send`, `request_json`) and need nothing. The
database-backed ones need a throwaway PostgreSQL database whose name starts with `lullaby_test_` (any other name is
refused) and start their own `redis-server`:

```bash
createdb lullaby_test_lullaby
LULLABY_TEST_DATABASE_URL=postgres://localhost/lullaby_test_lullaby LULLABY_REQUIRE_DB=1 \
  cargo test --workspace --no-fail-fast
```

| Variable | Meaning |
|---|---|
| `LULLABY_TEST_DATABASE_URL` | the test database; without it DB-backed tests return early |
| `LULLABY_REQUIRE_DB=1` | fail instead of skipping when the database is missing |
| `LULLABY_TEST_REDIS_URL`, `LULLABY_REQUIRE_REDIS` | use an existing Redis instead of spawning one |
| `LULLABY_TEST_OPENFGA_BIN` | an `openfga` binary for the `--features openfga` tests |
| `UPDATE_OPENAPI=1` | rewrite `packages/auth-client/openapi.json` from the code |

The whole suite shares one database; on a small machine add `-- --test-threads=4`. After editing
`001_baseline.sql` (allowed only until the first deployment that applied it), drop and recreate the test database.

## Smoke test

`scripts/smoke.sh` is the end-to-end proof that a real server works the way this book says. It builds the binary,
creates a fresh database, starts a private `redis-server` and the server on loopback with the `log` SMS and email
providers and generated keys, and drives it with curl:

1. `/health`, OIDC discovery and the JWKS;
2. email sign-up (`/register/email/*`, codes read from the log provider's output) and email-code sign-in;
3. `lullaby grant-owner` for the new account, the console's cookie session (`POST /web/session`) and an admin API call
   (`POST /clients`), and the refusal of a bearer token on a console route;
4. the authorization code flow with PKCE as the hosted page drives it: `GET /authorize` (redirect to the hosted
   sign-in), sign-in for the app, `POST /authorize` with the bearer, the code exchange at `/token` (access, refresh and
   ID tokens; the nonce; a spent code refused), `/userinfo`, refresh with rotation, introspection and revocation;
5. a client-credentials token for a machine client declared in `[[clients]]`, calling `GET /internal/users/:id`, and
   the refusals for a missing scope and a wrong secret.

```bash
LULLABY_SMOKE_DATABASE_URL=postgres://localhost/lullaby_test_smoke scripts/smoke.sh
```

It needs cargo, curl, jq, openssl, `redis-server`, and `createdb`/`dropdb`. `SMOKE_PORT`, `SMOKE_REDIS_PORT`,
`SMOKE_SKIP_BUILD=1` and `SMOKE_KEEP=1` (keep the work directory with the config and the server log) are optional.
Everything it started is stopped and the database dropped at the end, pass or fail. Because it signs in to the console
without enrolling a second factor, it runs with `ADMIN_MFA_REQUIRED=false`; MFA, passkeys, SSO and SCIM are covered by
the in-process tests, not by the smoke test.

## The TypeScript client against a server

`scripts/e2e.sh` starts the server and runs `packages/auth-client`'s round trip against it (identify, password
sign-in, refresh, logout, the code routes' refusals). It opens `POST /register` for `.invalid` test accounts with
`AUTH_ENABLE_UNVERIFIED_REGISTER=1`.
