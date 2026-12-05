# Releasing

The owner runs these steps. A release is a git tag, a multi-arch container image on GitHub Container Registry and,
when it changed, `@lullaby/auth-client` on npm.

## One-time setup

1. GitHub Actions must be able to run on the repository (the release workflow builds the image).
2. Keep private vulnerability reporting on (Settings, Code security), so [SECURITY.md](SECURITY.md) works.
3. For npm: create the `@lullaby` organisation (or rename the package under a scope you own first), turn on two-factor
   authentication, and add an `NPM_TOKEN` secret allowed to publish it.

## Every release

```sh
# 1. A clean tree on main with CI green, including the e2e-full browser matrix.
git status --short                 # must print nothing

# 2. Set one version everywhere: Cargo.toml, Cargo.lock, web/package.json and its lockfile.
scripts/set-version.sh 0.2.0

# 3. In CHANGELOG.md, turn "## Unreleased" into "## 0.2.0 - YYYY-MM-DD" and start a new empty "## Unreleased" above it.
#    Add an upgrade note for any migration that moves data or any wire-format change, and check that every removal has
#    its contracts/deprecations.toml entry.

# 4. The gates in AGENTS.md: the database-backed suite, fmt, clippy, the web checks and scripts/smoke.sh.
#    Also, at release time:
cargo audit
(cd web && npm audit --omit=dev)
(cd packages/auth-client && npm audit --omit=dev)

# 5. Commit, tag and push the tag.
git commit -am "Release 0.2.0"
git tag -s v0.2.0 -m v0.2.0
git push origin main v0.2.0
```

`.github/workflows/release.yml` then checks that the tag matches the version and the changelog, that the commit passed
the full browser matrix and that no critical-journey spec is skipped, and pushes `ghcr.io/vanitascaesar1/lullaby` as
`:0.2.0`, `:0.2` and, for a stable release, `:latest`, with a build provenance attestation.

## The changelog

`CHANGELOG.md` follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) with Lullaby's own section names, and
[Semantic Versioning](https://semver.org/).

- Every user-visible change adds a line under `## Unreleased` in the pull request that makes it. Write what a person
  running or integrating Lullaby will notice, not how the code changed.
- Put the line in the section that fits:
  - **Breaking**: a public name is removed or changed in a way that breaks integrators, or an upgrade needs action.
  - **Behaviour**: an existing flow acts differently, including a security fix. A security fix gets an advisory line here.
  - **Deprecated**: a public name will be removed. It also needs its entry in `contracts/deprecations.toml`.
  - **Changed**: something works differently in a way that breaks nobody.
  - **Fixed**: a bug is fixed.
  - **Added**: a new feature or public name.
- At release time `## Unreleased` becomes `## x.y.z - YYYY-MM-DD` (step 3 above), and a new empty `## Unreleased` goes
  above it. The release workflow looks for a heading that starts with `## x.y.z`.
- Changes to the repository's own process need no entry: CI, issue and pull request templates, and docs about
  contributing.

## `@lullaby/auth-client`

The client has its own version in `packages/auth-client/package.json`. When the OpenAPI document or the client changed,
bump it, then run the **auth-client (manual)** workflow: first as a dry run, then with `publish` ticked.

## After a release

Check that `docker pull ghcr.io/vanitascaesar1/lullaby:0.2.0` works and that the image's `/version` answers the new
version, then publish the GitHub release with the changelog section as its notes. How operators upgrade:
[site/content/docs/getting-started/upgrading.mdx](site/content/docs/getting-started/upgrading.mdx).
