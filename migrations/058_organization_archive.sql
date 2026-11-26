-- Migration 058: organizations are archived, never deleted (Wave 2).
--
-- A Treato ID organization id IS backendgo's `clinics.id`. Deleting the row cascaded away the
-- members, roles, invitations, domains and SSO configuration for good; the `authz_org_changed`
-- trigger and the OpenFGA sync then dropped every `clinic:<id>` tuple, so the clinic's patient
-- records became unreachable (and Indian medical-records rules require them to be kept); and it
-- failed with a foreign-key error when the organization had an impersonation session. So
-- `DELETE /organizations/:id` now sets `status = 'archived'` (the status column and its CHECK
-- exist since 026): seats are removed by the existing trigger and sync (an archived
-- organization holds no seat), and `POST /admin/organizations/:id/restore` sets it back.
--
-- These two columns say when and by whom. `archived_by` has no foreign key on purpose: it is a
-- record of who acted, it must survive the deletion of that account, and a foreign key would
-- make deleting that user fail.
--
-- Organizations that are already 'archived' get `archived_at = updated_at`, the best date known.
--
-- ROLLBACK (manual; migrations are append-only):
--   ALTER TABLE organizations DROP COLUMN archived_at, DROP COLUMN archived_by;

ALTER TABLE organizations
    ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS archived_by UUID;

UPDATE organizations SET archived_at = updated_at WHERE status = 'archived' AND archived_at IS NULL;
