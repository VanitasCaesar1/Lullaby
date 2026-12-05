# Contributing to Lullaby

Thanks for helping. This page covers setting up, the checks a pull request has to pass, and the parts of the repo that
follow their own rules. Lullaby is an identity service: other people's sign-ins depend on it, so changes come with
tests and a reason.

## Set up

You need Rust 1.95 or later, Node 22, PostgreSQL 14 or later and Redis 6 or later (or Dragonfly), plus the libraries
SAML links against.

```sh
# macOS
brew install pkg-config libxml2 libxmlsec1 postgresql redis
# Debian and Ubuntu: the apt-get line in Dockerfile

cargo build --workspace --all-targets
(cd web && npm ci && npm run build)
```

A Mac binary that links the system libxml2 next to Homebrew's crashes with SIGSEGV; `.cargo/config.toml` prevents
that, so build from the repository root. Running the server locally: the
[quick start](site/content/docs/getting-started/quick-start.mdx).

## What is where

| Path                      | What it is                                                                          |
| ------------------------- | ----------------------------------------------------------------------------------- |
| `crates/api`              | `lullaby-api`, the `lullaby` binary: handlers, routes, middleware, workers, test harness |
| `crates/auth`             | `lullaby-core`: JWT, passwords, TOTP, WebAuthn, SAML, codes, SMS and email providers |
| `crates/common`           | `lullaby-common`: configuration, shared types, errors, audit keys                    |
| `crates/storage`          | `lullaby-storage`: PostgreSQL repositories (sqlx) and the cache                      |
| `migrations`              | `001_baseline.sql` and numbered changes after it, applied at start-up               |
| `web`                     | The React app: hosted sign-in, account pages and the admin console                  |
| `packages/auth-client`    | `@lullaby/auth-client`, generated from the OpenAPI document                         |
| `contracts`               | The public names integrators can depend on, checked in CI                           |
| `site`                    | The website; its docs are `site/content/docs`, and `docs/designs` holds design docs |
| `deploy`, `scripts`       | The example Docker Compose stack; `smoke.sh` and `e2e.sh`                           |

## Checks

CI (`.github/workflows/ci.yml`) runs these on every push and pull request. Run the ones your change touches before you
open it:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p lullaby-api --all-targets --features openfga -- -D warnings

# database-backed tests: the database name must start with lullaby_test_
createdb lullaby_test_lullaby
LULLABY_TEST_DATABASE_URL=postgres://localhost/lullaby_test_lullaby LULLABY_REQUIRE_DB=1 \
  cargo test --workspace -- --test-threads=4

# the web app
cd web && npm ci && npm run typecheck && npm test && npm run check:design && npm run check:contracts && npm run build

# the TypeScript client
cd packages/auth-client && npm ci && npm run build && npm test
cd site && npm ci && npm run build      # the website and docs; fails on a page that is not valid MDX
```

For a change to a route or behaviour people rely on end to end, also run the smoke test, and for a change to a hosted
page or a sign-in flow, the browser suite (WebKit by default; it needs Postgres and Redis):

```sh
LULLABY_SMOKE_DATABASE_URL=postgres://localhost/lullaby_test_smoke scripts/smoke.sh
cd web && npm run e2e
```

Tests refuse any database whose name does not start with `lullaby_test_`. Never point them at a real database.
[Development](site/content/docs/contributing/development.mdx) explains every variable and what each suite starts.

## Public names are a promise

Integrators build on Lullaby's error codes, authorize parameters, webhook events and payloads, headers, token claims,
scopes, discovery fields, custom-CSS names, design tokens, metrics, hosted page paths, `@lullaby/auth-client` exports
and the operations in the OpenAPI documents. `contracts/` lists each of them, and
[compatibility](site/content/docs/reference/compatibility.mdx) is the promise.

- Adding one: add it in the code, then regenerate its list and read the diff. Never edit a list by hand to make a check
  pass.

  ```sh
  UPDATE_CONTRACTS=1 cargo test -p lullaby-api contracts_tests   # most lists
  UPDATE_OPENAPI=1 cargo test -p lullaby-api openapi             # a documented route
  UPDATE_DOCS=1 cargo test -p lullaby-api docs_tests             # an error code
  ```

- Removing or renaming one needs an entry in `contracts/deprecations.toml` first and a line in the changelog's
  Deprecated section. From 1.0 it also needs a major release and 90 days.
- A change to how a sign-in flow behaves updates its definition in `web/src/flows` and adds or changes a browser test
  in `web/e2e/flows`.

## Rules that are easy to miss

- Nothing in the repository is specific to one company, product, country or provider. Names, sign-in methods, message
  providers, clients, retention periods and compliance clocks are configuration.
- Secrets are read from the environment only. `config.toml` names variables with `*_env` keys and never holds a value.
  Never commit a `.env` file.
- Rust follows [the Rust rules](site/content/docs/contributing/rust-rules.mdx). Changes to handlers, middleware,
  auth or storage go through [security testing](site/content/docs/contributing/security-testing.mdx).
- UI work in `web/` or the emails follows the design system in `site/content/docs/design/`. The agent skill
  `.claude/skills/auth-ui/SKILL.md` is generated from it: change the pages and run `node scripts/gen-agent-skill.mjs`.
- Behaviour changes update the matching page in `site/content/docs`, and every user-visible change adds a line to
  the Unreleased section of `CHANGELOG.md`. [RELEASING.md](RELEASING.md#the-changelog) says which section a line
  belongs in.

## Pull requests

- One change per pull request: a feature, a fix, a refactor, a docs change or a dependency bump. Split a branch that
  holds two.
- Each commit builds and passes the checks. The subject says what changed; the body says why, and how you tested it.
- The description says what you ran and what you could not check. The template asks for both.
- A test that failed before the fix comes with every bug fix.

## Commits and AI tools

Commits carry your own Git identity. If an AI tool helped, you are still the author and answer for the change. Do not
add an AI tool as a `Co-authored-by` trailer, and do not add a "Generated with" line to commits, pull request
descriptions or issues. Human co-authors are welcome. CI runs `scripts/check-attribution.sh` on every pull request;
run it yourself with `scripts/check-attribution.sh` before you push.

Security problems are not reported in issues or pull requests: see [SECURITY.md](SECURITY.md).

[AGENTS.md](AGENTS.md) is the same ground in short form for coding agents, and `.claude/skills/` holds their
checklists.

## Licence

Lullaby is licensed under the Apache License 2.0. Contributions are accepted under the same licence, as described in
section 5 of the [licence](https://www.apache.org/licenses/LICENSE-2.0). There is no CLA to sign.
