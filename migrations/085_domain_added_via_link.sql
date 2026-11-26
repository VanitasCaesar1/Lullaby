-- Enterprise SSO phase D, D6: which setup link added a domain row.
--
-- The setup-link portal may delete only a domain row that its own link added and that is still
-- unverified; an owner's rows, and anything verified, stay out of its reach. `added_via_link` is
-- the link's id (no foreign key: the row, and the audit story, must outlive an erased link row).
-- NULL for every row that exists today and for every row an owner or admin adds.
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the old code
-- never reads the column), then
--   ALTER TABLE domain_verifications DROP COLUMN IF EXISTS added_via_link;
-- and remove 085 from _sqlx_migrations.

ALTER TABLE domain_verifications ADD COLUMN IF NOT EXISTS added_via_link UUID;
