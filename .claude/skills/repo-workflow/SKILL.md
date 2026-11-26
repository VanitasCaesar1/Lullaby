---
name: repo-workflow
description: How any change lands in lullaby. Load before editing, committing or running anything in this repo.
---

# Repo workflow

## Before you start
1. `git branch --show-current` must print `main` (or the branch you were asked to use). If not, stop and say so.
2. `git fetch origin && git log --oneline main..origin/main`: if origin has commits you lack, merge them first. A migration number someone else used must never be reused or renumbered locally; sqlx refuses to boot on a changed checksum of an applied version. Add new migrations above the highest version on origin (the baseline is `001`; see `docs/src/reference/database.md`).
3. `git status --short`: note files that are already modified and are not yours. Never stage, stash or reset them.
4. Check `ROADMAP.md` for what is planned near the task; say so if the task conflicts with it.
5. Load the other skills the task needs: `rust-rules`, `testing`, `security-review`, `auth-ui`.

## While you work
- Touch only the files the task names. If the fix needs another file, say so in your report instead of editing it.
- Keep `cargo build --workspace --all-targets` green between edits.
- No `cargo update`. If a dependency is needed, add it to the manifest with a one-line reason and let the lockfile change follow in the same commit.
- Do not print `.env*` files or secrets.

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
(`docs/src/contributing/development.md`).
If the task touched `web/`, also run `cd web && npm run typecheck && npm test` (Vitest, `web/vitest.config.ts`).
When you chain gates and a commit in one shell command, make every gate a hard stop. Use one line per gate ending in `|| exit 1`; do not rely on `set -e` inside `&&`/`;` lists (a failing command inside an `&&` list does not trigger `set -e`), and never end a gate in `| head` or `| grep` (the pipeline's status is the last command's). Pattern:
```bash
cargo fmt --all --check || exit 1
cargo clippy --workspace --all-targets -- -D warnings || exit 1
cargo test --workspace || exit 1
```

## Commit
- One task, one commit. `git add <exact paths>`; never `git add -A` or `git add .`.
- Message: a plain title saying what changed; body with what was broken, what changed, how it was tested; add the co-author trailer your tool requires.
- Never push or deploy unless asked. Never touch production.

## Report
Commit hash and title; files changed; the test that proves it; anything left undone and why; follow-ups you noticed but did not do.
