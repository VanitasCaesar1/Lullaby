---
name: repo-workflow
description: How any change lands in lullaby. Load before editing, committing or running anything in this repo.
---

# Repo workflow

## Before you start
1. `git branch --show-current` must print `main` (or the branch you were asked to use). If not, stop and say so.
2. `git fetch origin && git log --oneline main..origin/main`: if origin has commits you lack, merge them first. A migration number someone else used must never be reused or renumbered locally; sqlx refuses to boot on a changed checksum of an applied version. Add new migrations above the highest version on origin (the baseline is `001`; see `site/content/docs/reference/database.mdx`).
3. `git status --short`: note files that are already modified and are not yours. Never stage, stash or reset them.
4. Check `ROADMAP.md` for what is planned near the task; say so if the task conflicts with it.
5. Load the other skills the task needs: `rust-rules`, `testing`, `security-review`, `auth-ui`.

## While you work
- Touch only the files the task names. If the fix needs another file, say so in your report instead of editing it.
- Keep `cargo build --workspace --all-targets` green between edits.
- No `cargo update`. If a dependency is needed, add it to the manifest with a one-line reason and let the lockfile change follow in the same commit.
- Do not print `.env*` files or secrets.
- **Public names live in `contracts/`.** If the change adds or alters an error code, authorize parameter, webhook event or payload field, header, claim, scope, discovery field, CSS part or page id, design token, metric, hosted page path, auth-client export or documented route, regenerate its list (`UPDATE_CONTRACTS=1 cargo test -p lullaby-api contracts_tests`; `UPDATE_OPENAPI=1` for routes; `UPDATE_DOCS=1` for error codes; `UPDATE_CONTRACTS=1 npm run check:contracts` in `web/` for tokens) and read the diff. A removal or split needs a `contracts/deprecations.toml` entry first (`contracts/README.md`, "The lifecycle"); the checks refuse it otherwise.
- **Error codes are never renamed after 1.0.** Choose the code once; add a new one only for a new situation (or one that used to answer 5xx).
- **A flow change updates the flow and the browser suite.** Edit the definition in `web/src/flows`, then add or update the spec in `web/e2e/flows` (`cd web && npm run e2e`; the `testing` skill says how). From 1.0 a behaviour change ships behind a named switch unless it is a security fix or makes the flow match its definition.
- **Say it in the changelog.** Put the change under Unreleased in `CHANGELOG.md`: Breaking (a name, shape or status changed), Behaviour (a flow acts differently), Deprecated (with its `deprecations.toml` entry), Changed, Fixed or Added.

## Before you commit
Run, in order, and all must pass:
```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
If the task touched storage, also run the DB-backed tests against a throwaway `lullaby_test_*` database, with
`LULLABY_REQUIRE_DB=1` so a test that finds no database fails instead of passing as a skip:
```bash
LULLABY_TEST_DATABASE_URL=postgres://localhost/lullaby_test_lullaby LULLABY_REQUIRE_DB=1 cargo test --workspace -- --test-threads=4
```
If the task changed a route or behaviour people rely on end to end, run `scripts/smoke.sh` too
(`site/content/docs/contributing/development.mdx`).
If the task touched `web/`, also run `cd web && npm run typecheck && npm test` (Vitest, `web/vitest.config.ts`).
If the task touched `web/src/flows`, `web/src/pages/auth` or a route those pages call, also run the browser suite: `cd web && npm run e2e`. If it touched a public name (above), run `cargo test -p lullaby-api contracts_tests` and `cargo test -p lullaby-api docs_tests` (one command each), and `cd web && npm run check:contracts`.
When you chain gates and a commit in one shell command, make every gate a hard stop. Use one line per gate ending in `|| exit 1`; do not rely on `set -e` inside `&&`/`;` lists (a failing command inside an `&&` list does not trigger `set -e`), and never end a gate in `| head` or `| grep` (the pipeline's status is the last command's). Pattern:
```bash
cargo fmt --all --check || exit 1
cargo clippy --workspace --all-targets -- -D warnings || exit 1
cargo test --workspace || exit 1
```

## Commit
- One task, one commit. `git add <exact paths>`; never `git add -A` or `git add .`.
- Message: a plain title saying what changed; body with what was broken, what changed, how it was tested; use the Git identity of the person you work for. No AI author or co-author: no `Co-authored-by` trailer for an AI, and no "Generated with" line in commits, pull request descriptions or issues (`scripts/check-attribution.sh` checks it).
- Never push or deploy unless asked. Never touch production.

## Report
Commit hash and title; files changed; the test that proves it; anything left undone and why; follow-ups you noticed but did not do.
