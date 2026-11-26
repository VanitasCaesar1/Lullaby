# Quick start

Run Lullaby locally, sign up, make yourself the console Owner and connect an app. Two ways to run it: Docker Compose
(PostgreSQL, Redis and Lullaby in containers) or Cargo (you provide PostgreSQL and Redis).

## Option A: Docker Compose

Needs Docker with Compose v2.

```bash
git clone https://github.com/VanitasCaesar1/Lullaby.git
cd Lullaby
cp .env.example .env          # set POSTGRES_PASSWORD; the rest works for a local try-out
docker compose -f deploy/docker-compose.yml --env-file .env up --build
```

The first build compiles the Rust workspace and the web app, which takes several minutes. The server then answers on
`http://localhost:3005`. The example `.env` uses the `log` email provider, so sign-in codes appear in the server log:

```bash
docker compose -f deploy/docker-compose.yml logs -f lullaby | grep "log provider"
```

The `.env.example` sets `LULLABY_ALLOW_INSECURE=1` because the container listens on `0.0.0.0` with an
`http://localhost` issuer; remove it, and set the values the server asks for, before exposing it anywhere
([Configuration](configuration.md#production-checklist)).

## Option B: Cargo

Needs Rust 1.95 or later, Node 22 (for the web app), PostgreSQL 14 or later, Redis 6 or later (or Dragonfly), and the
SAML build dependencies (see [Installation](installation.md)).

```bash
git clone https://github.com/VanitasCaesar1/Lullaby.git
cd Lullaby
(cd web && npm ci && npm run build)     # builds the hosted pages into static/
createdb lullaby
export DATABASE_URL=postgres://localhost/lullaby
export REDIS_URL=redis://127.0.0.1:6379
export EMAIL_PROVIDER=log EMAIL_FROM=no-reply@example.com
cargo run --release --bin lullaby
```

Run it from the repository root: it reads `config.toml` there and serves `static/` beside it (`LULLABY_CONFIG`
names another file). Migrations run at start-up. On `127.0.0.1` the production checks do not apply, and missing keys are generated into `keys/`.

## Check that it runs

```bash
curl http://localhost:3005/health
curl http://localhost:3005/.well-known/openid-configuration
curl http://localhost:3005/.well-known/jwks.json
```

## Create an account and the first Owner

Open `http://localhost:3005/` and sign up with your email address (the code is in the log), or do it with the API:

```bash
curl -X POST localhost:3005/register/email/start -H 'content-type: application/json' \
  -d '{"email":"you@example.com"}'                       # answers {"signup_token": ...}
curl -X POST localhost:3005/register/email/verify -H 'content-type: application/json' \
  -d '{"signup_token":"<token>","code":"<code from the log>"}'
curl -X POST localhost:3005/register/email/password -H 'content-type: application/json' \
  -d '{"signup_token":"<token>","password":"<a strong password>"}'
curl -X POST localhost:3005/register/email/complete -H 'content-type: application/json' \
  -d '{"signup_token":"<token>","name":"Your Name"}'     # answers tokens
```

Then make that account the console Owner. The command runs on the server host, with the server's configuration and
database, and is the only way to create the first Owner:

```bash
./target/release/lullaby grant-owner you@example.com
# or, with Compose:
docker compose -f deploy/docker-compose.yml exec lullaby /app/lullaby grant-owner you@example.com
```

The account must have a verified email address. Sign in at `http://localhost:3005/dashboard`. The console asks an
administrator to enrol a second factor (an authenticator app or a passkey) and to sign in with it; see
[Admin console](../advanced/admin-console.md).

## Connect an app

Create an OAuth client in the console (**Applications**), or declare it in `config.toml` so it exists at every boot:

```toml
[[clients]]
id = "my-web"
name = "My web app"
type = "confidential"
secret_env = "MY_WEB_CLIENT_SECRET"     # 32+ bytes, in the environment
redirect_uris = ["http://localhost:3000/api/auth/callback"]
scopes = ["openid", "profile", "email", "offline_access"]
first_party = true                      # skip the consent screen
```

Point your OIDC library at the issuer (`http://localhost:3005`); it finds every endpoint through discovery. The
[developer guide](../guides/developer-guide.md) walks through the authorization code flow with PKCE, and
[Web applications](../guides/web-apps.md), [Mobile apps](../guides/mobile.md) and
[Desktop apps](../guides/desktop.md) cover each kind of client.

## See the whole flow

`scripts/smoke.sh` starts a real server against a throwaway database and drives every step above with curl, plus the
code exchange, refresh, revocation and a machine client: see [Development](../contributing/development.md#smoke-test).
