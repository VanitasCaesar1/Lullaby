-- Migration 059: deleting a user must not fail on the tables that point at users(id).
--
-- BUG. `DELETE /admin/users/:id` answered 500 for anyone who ever took part in an
-- impersonation: `impersonation_sessions.impersonator_id` and `.target_user_id`, and the legacy
-- `impersonation_logs.admin_id` and `.target_user_id`, are `REFERENCES users(id)` with no ON
-- DELETE, so the delete was refused by the foreign key. Five more tables had the same default
-- (`credential_changes`, `recovery_attempts`, `recovery_contacts.contact_user_id`,
-- `account_merges.survivor_id`, `identity_redirects.new_id`).
--
-- RULE, by what the table is.
--
--   Audit history that must outlive the person (impersonation_sessions, impersonation_logs):
--     the foreign key is dropped and the id column stays. Nothing is set to NULL and nothing is
--     moved: the row still says which administrator impersonated which account, by id, and the
--     console list already shows the email as empty once the account is gone (LEFT JOIN in
--     `get_impersonation_logs_with_emails`). A session still open when either account is
--     deleted is ended by the trigger below (`end_reason = 'account_deleted'`), so no token
--     keeps an impersonation alive after its account is gone. `impersonation_sessions.org_id`
--     keeps its foreign key on purpose: organizations are archived, never deleted, and the
--     constraint makes a hand-run delete of one that has impersonation history fail loudly.
--
--   Rows that belong to the person (credential_changes, recovery_attempts): ON DELETE CASCADE,
--     the same rule the erasure job applies (`erasure::ERASED_TABLES` deletes both). They hold
--     the old and new values of the person's credentials.
--
--   Rows that only point at the person (recovery_contacts.contact_user_id): ON DELETE SET NULL.
--     The owner's contact row stays; it keeps the phone number and name the owner typed.
--
--   Merge bookkeeping (account_merges.survivor_id, identity_redirects.new_id): ON DELETE
--     CASCADE. A merge row carries the donor's whole former account (`donor_snapshot`), and a
--     redirect to an account that no longer exists is useless; both go with the survivor. The
--     merge itself stays in `audit_logs` (User.Merge.*), which has no foreign key.
--
-- ROLLBACK (manual; migrations are append-only):
--   DROP TRIGGER end_impersonations_on_user_delete ON users;
--   DROP FUNCTION end_impersonations_on_user_delete();
--   ALTER TABLE impersonation_sessions ADD CONSTRAINT impersonation_sessions_impersonator_id_fkey
--     FOREIGN KEY (impersonator_id) REFERENCES users(id);   (fails while orphan ids exist)
--   (and the same for the other constraints, with their original no-action rule)

ALTER TABLE impersonation_sessions DROP CONSTRAINT IF EXISTS impersonation_sessions_impersonator_id_fkey;
ALTER TABLE impersonation_sessions DROP CONSTRAINT IF EXISTS impersonation_sessions_target_user_id_fkey;
ALTER TABLE impersonation_logs DROP CONSTRAINT IF EXISTS impersonation_logs_admin_id_fkey;
ALTER TABLE impersonation_logs DROP CONSTRAINT IF EXISTS impersonation_logs_target_user_id_fkey;

ALTER TABLE credential_changes DROP CONSTRAINT IF EXISTS credential_changes_user_id_fkey;
ALTER TABLE credential_changes
    ADD CONSTRAINT credential_changes_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE recovery_attempts DROP CONSTRAINT IF EXISTS recovery_attempts_user_id_fkey;
ALTER TABLE recovery_attempts
    ADD CONSTRAINT recovery_attempts_user_id_fkey
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE recovery_contacts DROP CONSTRAINT IF EXISTS recovery_contacts_contact_user_id_fkey;
ALTER TABLE recovery_contacts
    ADD CONSTRAINT recovery_contacts_contact_user_id_fkey
    FOREIGN KEY (contact_user_id) REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE account_merges DROP CONSTRAINT IF EXISTS account_merges_survivor_id_fkey;
ALTER TABLE account_merges
    ADD CONSTRAINT account_merges_survivor_id_fkey
    FOREIGN KEY (survivor_id) REFERENCES users(id) ON DELETE CASCADE;

ALTER TABLE identity_redirects DROP CONSTRAINT IF EXISTS identity_redirects_new_id_fkey;
ALTER TABLE identity_redirects
    ADD CONSTRAINT identity_redirects_new_id_fkey
    FOREIGN KEY (new_id) REFERENCES users(id) ON DELETE CASCADE;

-- An impersonation still open when either account is deleted ends with the account.
CREATE OR REPLACE FUNCTION end_impersonations_on_user_delete() RETURNS TRIGGER AS $$
BEGIN
    UPDATE impersonation_sessions
       SET ended_at = NOW(), end_reason = 'account_deleted'
     WHERE ended_at IS NULL
       AND (impersonator_id = OLD.id OR target_user_id = OLD.id);
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS end_impersonations_on_user_delete ON users;
CREATE TRIGGER end_impersonations_on_user_delete
    BEFORE DELETE ON users
    FOR EACH ROW EXECUTE FUNCTION end_impersonations_on_user_delete();
