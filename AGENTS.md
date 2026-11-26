---
inclusion: always
---

# Lullaby

Rust (Axum + PostgreSQL + Dragonfly) self-hostable identity service: phone OTP, email OTP, passwords, OAuth 2.0 + PKCE, passkeys (WebAuthn), social login, SSO. Apps connect to it over OAuth 2.0 and OpenID Connect; keep public endpoint shapes stable.

Plan: `docs/PLAN.md`. Rules: `docs/RUST_RULES.md`. Skills: `.claude/skills/` (also listed for Cursor and opencode).

## Project structure

- `crates/api/` — Axum handlers, routes, middleware, `test_support.rs` harness
- `crates/auth/` — JWT, passwords, TOTP, WebAuthn, OTP services, SMS/email providers
- `crates/common/` — config, types, errors
- `crates/storage/` — PostgreSQL repositories (sqlx) and cache
- `migrations/` — `001_baseline.sql` (the whole schema and its seed rows) plus numbered changes after it, applied at boot; see `docs/src/reference/database.md`
- `web/` — SolidJS Universal Login, account and admin pages, built into `static/`
- `docs/` — plan, rules, audits, compliance inputs

## Commands

```bash
cargo build --workspace --all-targets
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                       # unit + in-process handler tests
LULLABY_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:55432/lullaby_test_s0 cargo test --workspace   # DB-backed tests
cargo audit
cd web && npm ci && npm run build
```

Build prerequisites (SAML, `samael` with libxmlsec1): pkg-config, OpenSSL, libxml2, libxmlsec1 and libclang. macOS: `brew install pkg-config libxml2 libxmlsec1`. Debian: the `apt-get install` line in `Dockerfile`. A Mac test binary that links the system libxml2 next to Homebrew's crashes with SIGSEGV; `.cargo/config.toml` prevents that.

## Repo rules

1. Work on `main`. No branches, worktrees or PRs. Run `git branch --show-current` before committing.
2. One task per commit. Stage only the paths the task touched (`git add <paths>`, never `-A`). Commit message: what was broken, what changed, how it was tested.
3. Never push and never deploy unless the founder asks. Pushing `main` deploys dev; prod is a manual Dokploy deploy by the founder.
4. Never run anything against prod. Never run tests against the dev database; tests only accept databases named `lullaby_test_*`.
5. Secrets live in Dokploy env vars. Nothing in `.env*` is committed; do not print env files.
6. Before any UI work in `web/`, read `.claude/skills/auth-ui/SKILL.md`.
7. Definition of done: CI gates green locally, a test that failed before the fix, reviewed diff, docs updated when behaviour changes.

## Working with agents

- Load the skill that matches the task before starting: `repo-workflow` for any change, `rust-rules` for Rust, `testing` for tests, `security-review` before committing anything in handlers, middleware, auth or storage, `auth-ui` for `web/`.
- Haiku for mechanical work, Sonnet for handlers and storage, Opus only to review security-sensitive diffs. Workers get disjoint file ownership.

## Conventions kept from before

- Clients: mobile apps hold tokens directly; web apps use the BFF pattern with httpOnly cookies.
- Always revoke the refresh token (not the access token) on logout, with `token_type_hint: 'refresh_token'`.
