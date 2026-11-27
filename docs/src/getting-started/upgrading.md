# Upgrading

## Versions

Each release has one semantic version, set in the workspace `Cargo.toml` and carried by `web/package.json`
(`scripts/set-version.sh` sets both; a test fails if they differ). A running server says which it is:

```bash
curl https://id.example.com/version
# {"version":"0.1.0","revision":"39f24fa..."}
```

`GET /health/detailed` reports the same `version` and `revision`. What changed in each release, and anything to do
when upgrading to it, is in `CHANGELOG.md`. Before 1.0 a minor version (0.x → 0.y) may change a wire format; the
changelog says so under **Changed**.

Images are published to `ghcr.io/vanitascaesar1/lullaby` for `linux/amd64` and `linux/arm64`, tagged with the version
(`0.2.0`), the minor line (`0.2`) and, for a stable release, `latest`. Pin a version in production, never `latest`.
Each image carries the OCI labels `org.opencontainers.image.version`, `.revision` and `.created`:

```bash
docker inspect --format '{{ index .Config.Labels "org.opencontainers.image.version" }}' ghcr.io/vanitascaesar1/lullaby:0.2.0
```

## What happens on upgrade

The database schema lives in numbered SQL files (`migrations/`, see [Database and migrations](../reference/database.md))
compiled into the binary. **At boot, before it serves anything, the server applies every file the database has not
seen yet**, in order, and records each in `_sqlx_migrations`. There is no separate migrate step. Migrations are
append-only: a released file never changes (the server refuses to start if an applied file's checksum differs), and a
new release only adds files.

Several instances can start at once: the migrator takes a PostgreSQL advisory lock, so one applies the files while the
others wait, then all start. A rolling deploy therefore runs old and new instances side by side for a moment against
the new schema; a release whose migration cannot work that way says so in the changelog.

## Upgrading, step by step

1. **Read the changelog** for every version between yours and the target.
2. **Back up the database** (and keep your `SECRETS_MASTER_KEYS`: a backup restored without the keys it was sealed
   with loses every TOTP secret, backup code and stored provider or SSO secret):

   ```bash
   pg_dump --format=custom --no-owner "$DATABASE_URL" > lullaby-$(date +%Y%m%d-%H%M).dump
   ```

   A managed database's snapshot is as good. Check the dump is not empty.
3. **Deploy the new image** (`ghcr.io/vanitascaesar1/lullaby:<version>`) with the same configuration. Watch the log
   for `Database migrations applied successfully`, then check `GET /version` and `GET /health/detailed`.
4. **Check sign-in** end to end (an app's sign-in, the console) before you drop the backup.

Redis or Dragonfly holds only short-lived state (codes, ceremonies, rate limits); it needs no backup and no migration.
People in the middle of a sign-in during the deploy may have to start it again.

## Rolling back

An older binary refuses to start against a database that has a migration it does not know
(`migration N was previously applied but is missing`). That is deliberate: the old code would misread the new schema.
So a rollback is one of:

- **Restore the backup** taken in step 2, then deploy the previous image. Everything written since the upgrade is
  lost; for an identity service that means sign-ups, password changes, enrolled factors and sessions of that window
  (people sign in again).

  ```bash
  pg_restore --clean --if-exists --no-owner --dbname "$DATABASE_URL" lullaby-YYYYMMDD-HHMM.dump
  ```

- **Undo the new migrations by hand**, keeping the data. Every migration file starts with a comment saying how to
  roll it back (for example `004_management_keys.sql`: `DROP TABLE management_keys;` then delete version 4 from
  `_sqlx_migrations`). Apply those in reverse order inside a transaction, then deploy the previous image. Do this only
  when the changelog does not mark the migration as one that moves data.

If the new release booted but misbehaves and applied no migration (the changelog lists none for it), deploying the
previous image is enough.

## Making a release

For maintainers:

1. `scripts/set-version.sh 0.2.0` (Cargo.toml, Cargo.lock, `web/package.json` and its lockfile).
2. Move the **Unreleased** notes in `CHANGELOG.md` under `## 0.2.0 (<date>)`, with an **Upgrading** note for any
   migration that moves data or any wire-format change.
3. Run the gates in `AGENTS.md` (the full database-backed suite, fmt, clippy, the web checks, `scripts/smoke.sh`).
4. Commit, then tag and push the tag: `git tag -s v0.2.0 -m v0.2.0 && git push origin v0.2.0`.
   `.github/workflows/release.yml` checks the tag against the version and the changelog, builds the multi-arch image
   (running the same checks inside the build) and pushes it with a provenance attestation.

The image carries no licence label until the project's licence is decided (see `ROADMAP.md`); decide it before the
first public tag.
