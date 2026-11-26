-- The organization an anchored step-up proof was anchored for
-- (docs/designs/enterprise-sso-scim.md §A.9, §A.17, commit A19).
--
-- `sso_link_remove` (and `sso_link_allow`, `sso_session_widen`) are minted only by a passkey or an
-- authenticator app that is anchored for the organization the request names: a factor the
-- organization's IdP could not have influenced. The proof row did not say which organization, so a proof
-- minted for organization X could be spent to remove the link of organization Y. `anchor_org_id`
-- records it at the mint; the removal of the link of Y spends only a proof with `anchor_org_id = Y`.
--
-- NULL for every proof of a purpose that is not anchored, and for a proof minted before this migration
-- (those live ten minutes at most and are refused by the removal).
--
-- Rollback note (manual; migrations are append-only): the old code ignores the column. Roll the code
-- back, then
--   ALTER TABLE health_step_up_proofs DROP COLUMN anchor_org_id;
-- and remove 070 from _sqlx_migrations.

ALTER TABLE health_step_up_proofs ADD COLUMN anchor_org_id UUID;
