# Database and migrations

Lullaby keeps its data in PostgreSQL. The schema lives in `migrations/` as plain SQL files, which
the server embeds at build time and applies at startup (sqlx's migrator). It records every applied
file in the `_sqlx_migrations` table, so each file runs once per database.

## The baseline

`migrations/001_baseline.sql` creates the whole schema of this release: every table, index,
constraint, function and trigger, grouped by area (accounts, sign-in protection, second factors,
recovery, applications and tokens, organizations, roles and scopes, enterprise SSO, SCIM, audit
and webhooks, privacy, the authorization mirror). It ends with the rows the service needs to run:

- the single-row state that writers lock or bump (audit chain head, signing-key and SAML-key
  epochs, the authorization mirror switch);
- the hosted sign-in settings (`sign_in_experience`);
- the global role `admin`, and the organization role template `owner`, `admin`, `member` with its
  five `org:` scopes;
- the scopes an organization's API keys may hold (`events:read`, `org:members:read`);
- the `account` and `marketing` consent notices;
- one retention policy per class of data.

Operators change roles, scopes, retention and the sign-in experience from the console afterwards,
not by editing the baseline.

## Adding a migration

1. Add the next numbered file next to the baseline: `002_<what_it_does>.sql`, then `003_...`.
   Numbers only go up; never reuse one.
2. Write it so it applies to a database built from every earlier file. Use `IF NOT EXISTS` where it
   helps, and say in a comment at the top how to roll it back by hand.
3. Never edit a file once it has been applied anywhere: the server refuses to start when the
   checksum of an applied file changes.
4. Run the DB-backed tests against a fresh `lullaby_test_*` database (see `AGENTS.md`); they build
   the schema from the files in order.

Seed data a new feature needs goes in its own migration, like the schema change it belongs to.
