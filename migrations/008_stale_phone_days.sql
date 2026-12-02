-- How many days a phone number may go unused before a code to it alone stops granting access to its
-- login (docs/src/concepts/sign-in-methods.md, "A number unused for a long time"; design
-- docs/designs/dormant-phone-sign-in.md). NULL, the default, turns the rule off.
--
-- Roll back by hand: ALTER TABLE sign_in_experience DROP COLUMN stale_phone_days; then delete
-- version 8 from _sqlx_migrations.

ALTER TABLE sign_in_experience ADD COLUMN IF NOT EXISTS stale_phone_days smallint;
