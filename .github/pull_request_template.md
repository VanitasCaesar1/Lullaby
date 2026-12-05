<!-- One change per pull request. If this branch holds two, split it. See CONTRIBUTING.md. -->

## What and why

<!-- What this changes and why. Link the issue: Fixes #123. If it is stacked on or must merge after another PR, say so here. -->

## Checked

<!-- The commands you ran, and where. Delete the lines that do not apply. -->

- [ ] `cargo fmt --all --check` and `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace` with `LULLABY_TEST_DATABASE_URL` and `LULLABY_REQUIRE_DB=1`
- [ ] `cd web && npm run typecheck && npm test && npm run check:design && npm run check:contracts`
- [ ] `cd web && npm run e2e` (hosted pages and flows)
- [ ] `scripts/smoke.sh`
- [ ] `cd packages/auth-client && npm run build && npm test`
- [ ] A test that failed before this change

## Not verified

<!-- Anything you could not check, for example "not against a live Entra tenant". Write "Nothing" if so. -->

## Contracts, docs and changelog

- [ ] A new or changed public name is regenerated in `contracts/` (`UPDATE_CONTRACTS=1`, `UPDATE_OPENAPI=1`, `UPDATE_DOCS=1`), and a removal has its `contracts/deprecations.toml` entry
- [ ] A flow change updates `web/src/flows` and `web/e2e/flows`
- [ ] Behaviour people will notice updates the matching page in `site/content/docs`
- [ ] `CHANGELOG.md` has a line under Unreleased
- [ ] Changes to handlers, middleware, auth or storage went through the security review checklist
