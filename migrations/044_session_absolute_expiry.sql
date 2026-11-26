-- Session lifetimes per kind of client (plan decision D5, step W1.3 in
-- docs/designs/identity-authorization-program.md). A session now ends at an idle deadline
-- (refreshed on each use) or an absolute deadline after sign-in, whichever comes first:
-- browser apps 1 h idle and 24 h in all, apps on a person's own phone 30 d idle and 90 d in all.
-- The lifetimes live in code (`treato_common::SessionLifetime`).
--
-- `absolute_expires_at` is set only here, for sessions that exist when this runs: each keeps
-- its current expiry as its absolute deadline, so the change signs nobody out. A session
-- created afterwards leaves it NULL and its deadline is `created_at` plus its class lifetime.
--
-- Rollback note: roll the code back first, then
--   ALTER TABLE sessions DROP COLUMN absolute_expires_at;

ALTER TABLE sessions ADD COLUMN absolute_expires_at TIMESTAMPTZ;

UPDATE sessions SET absolute_expires_at = expires_at;
