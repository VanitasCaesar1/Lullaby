-- The brand contract (docs/designs/design-system.md, Phase 3; docs/src/design/branding.md).
--
-- Each brand layer keeps the colour scales generated from it when it was saved (`scales`: the inputs and the
-- 12-step accent and grey scales, light and dark), so a page or an email never computes them. `contract_version`
-- is the custom-CSS contract the layer was saved under: 1 accepts today's free-form CSS with warnings, 2 accepts
-- only the public part selectors. A layer moves to 2 when it is saved with CSS that passes it.
--
-- Roll back by hand: ALTER TABLE branding_settings DROP COLUMN scales, DROP COLUMN contract_version;
-- ALTER TABLE client_branding DROP COLUMN scales, DROP COLUMN contract_version;
-- ALTER TABLE organizations DROP COLUMN branding_scales; then delete version 7 from _sqlx_migrations.

ALTER TABLE branding_settings
    ADD COLUMN IF NOT EXISTS scales jsonb,
    ADD COLUMN IF NOT EXISTS contract_version integer NOT NULL DEFAULT 1;

ALTER TABLE client_branding
    ADD COLUMN IF NOT EXISTS scales jsonb,
    ADD COLUMN IF NOT EXISTS contract_version integer NOT NULL DEFAULT 1;

ALTER TABLE organizations
    ADD COLUMN IF NOT EXISTS branding_scales jsonb;
