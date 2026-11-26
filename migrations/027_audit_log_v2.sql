-- Audit log v2 (docs/PLAN.md Phase 4 item 4, part A; docs/LOGTO_GAP.md section 1 row `logs`).
--
-- What changes
--   audit_logs                 + key, actor, targets, context, organization_id, result, error,
--                              metadata, prev_hash, hash. All nullable: every current reader
--                              (`SELECT *` into the old row struct, /admin/audit, /admin/audit/export,
--                              /account/activity) keeps working and no column is dropped.
--                              key      Logto-style dotted key, e.g. 'User.Suspended',
--                                       'Interaction.SignIn.Verification.PhoneVerificationCode.Submit'.
--                              actor    {"type": "user"|"admin"|"system"|"client", "id": ..., "name"?: ...}
--                              targets  [{"type": ..., "id": ..., "name"?: ...}]
--                              context  {"ip", "user_agent", "request_id", "client_id", "session_id", "location"?}
--                              result   'success' | 'error'
--                              prev_hash/hash  tamper-evident chain, sha256(prev_hash || canonical_json(row)).
--   audit_chain_head           one row. Writers lock it (FOR UPDATE) so the chain is linear;
--                              it holds the hash and timestamp of the newest chained row.
--
-- Backfill (idempotent: only rows with key IS NULL)
--   key      from the existing `action` value; an unknown action becomes 'Legacy.<action>'.
--            The mapping below is the same table as `AuditAction::key()` in
--            crates/common/src/audit.rs; a DB test keeps them equal.
--   result   'error' for login_failed, otp_failed and mfa_failed.
--   actor    {"type":"user","id":<user_id>} (admin-only actions get type "admin").
--   context  {"ip", "user_agent"} from ip_address and user_agent, NULL when both are empty.
--   Backfilled rows are NOT hashed: they predate the chain (hash IS NULL) and `verify_chain`
--   reports them as `unchained`.
--
-- Rollback note (roll the code back first; nothing outside this feature reads these objects):
--   DROP TABLE audit_chain_head;
--   DROP INDEX idx_audit_key, idx_audit_org_ts, idx_audit_actor_id, idx_audit_targets, idx_audit_ts_id;
--   ALTER TABLE audit_logs DROP COLUMN key, DROP COLUMN actor, DROP COLUMN targets,
--              DROP COLUMN context, DROP COLUMN organization_id, DROP COLUMN result,
--              DROP COLUMN error, DROP COLUMN metadata, DROP COLUMN prev_hash, DROP COLUMN hash;

ALTER TABLE audit_logs
    ADD COLUMN IF NOT EXISTS key TEXT,
    ADD COLUMN IF NOT EXISTS actor JSONB,
    ADD COLUMN IF NOT EXISTS targets JSONB,
    ADD COLUMN IF NOT EXISTS context JSONB,
    ADD COLUMN IF NOT EXISTS organization_id UUID,
    ADD COLUMN IF NOT EXISTS result TEXT,
    ADD COLUMN IF NOT EXISTS error TEXT,
    ADD COLUMN IF NOT EXISTS metadata JSONB,
    ADD COLUMN IF NOT EXISTS prev_hash BYTEA,
    ADD COLUMN IF NOT EXISTS hash BYTEA;

CREATE INDEX IF NOT EXISTS idx_audit_key ON audit_logs (key);
CREATE INDEX IF NOT EXISTS idx_audit_org_ts ON audit_logs (organization_id, timestamp DESC)
    WHERE organization_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_audit_actor_id ON audit_logs ((actor->>'id'));
CREATE INDEX IF NOT EXISTS idx_audit_targets ON audit_logs USING GIN (targets);
CREATE INDEX IF NOT EXISTS idx_audit_ts_id ON audit_logs (timestamp, id);

CREATE TABLE IF NOT EXISTS audit_chain_head (
    id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    last_hash BYTEA,
    last_timestamp TIMESTAMPTZ,
    last_id UUID
);
INSERT INTO audit_chain_head (id) VALUES (TRUE) ON CONFLICT (id) DO NOTHING;

UPDATE audit_logs SET
    key = CASE action
        WHEN 'login' THEN 'Interaction.SignIn.Submit'
        WHEN 'login_failed' THEN 'Interaction.SignIn.Submit'
        WHEN 'logout' THEN 'Session.SignOut'
        WHEN 'logout_all' THEN 'Session.SignOutAll'
        WHEN 'password_changed' THEN 'User.Password.Updated'
        WHEN 'password_reset_requested' THEN 'Interaction.ForgotPassword.Create'
        WHEN 'password_reset_completed' THEN 'Interaction.ForgotPassword.Submit'
        WHEN 'account_created' THEN 'User.Created'
        WHEN 'account_deleted' THEN 'User.Deleted'
        WHEN 'account_suspended' THEN 'User.Suspended'
        WHEN 'account_reactivated' THEN 'User.Reactivated'
        WHEN 'account_merge_initiated' THEN 'User.Merge.Initiated'
        WHEN 'account_merge_completed' THEN 'User.Merge.Completed'
        WHEN 'email_verification_sent' THEN 'User.Email.VerificationSent'
        WHEN 'email_verified' THEN 'User.Email.Verified'
        WHEN 'otp_verified' THEN 'Interaction.SignIn.Verification.PhoneVerificationCode.Submit'
        WHEN 'otp_failed' THEN 'Interaction.SignIn.Verification.PhoneVerificationCode.Submit'
        WHEN 'totp_enabled' THEN 'User.Mfa.Totp.Enabled'
        WHEN 'totp_disabled' THEN 'User.Mfa.Totp.Disabled'
        WHEN 'passkey_added' THEN 'User.Passkey.Added'
        WHEN 'passkey_removed' THEN 'User.Passkey.Removed'
        WHEN 'backup_codes_regenerated' THEN 'User.Mfa.BackupCode.Regenerated'
        WHEN 'backup_code_used' THEN 'Interaction.SignIn.Verification.BackupCode.Submit'
        WHEN 'mfa_failed' THEN 'Interaction.SignIn.Verification.Mfa.Submit'
        WHEN 'profile_updated' THEN 'User.Profile.Updated'
        WHEN 'email_changed' THEN 'User.Email.Changed'
        WHEN 'phone_changed' THEN 'User.Phone.Changed'
        WHEN 'avatar_changed' THEN 'User.Avatar.Changed'
        WHEN 'session_revoked' THEN 'Session.Revoked'
        WHEN 'app_revoked' THEN 'Grant.Revoked'
        WHEN 'token_issued' THEN 'Token.Issued'
        WHEN 'token_revoked' THEN 'Token.Revoked'
        WHEN 'consent_granted' THEN 'Grant.Consent.Granted'
        WHEN 'oauth_client_created' THEN 'Application.Created'
        WHEN 'oauth_client_deleted' THEN 'Application.Deleted'
        WHEN 'oauth_client_secret_rotated' THEN 'Application.Secret.Rotated'
        WHEN 'oauth_client_dynamic_registered' THEN 'Application.DynamicRegistered'
        WHEN 'device_trusted' THEN 'TrustedDevice.Created'
        WHEN 'device_removed' THEN 'TrustedDevice.Deleted'
        WHEN 'device_authorized' THEN 'Grant.DeviceCode.Authorized'
        WHEN 'api_key_created' THEN 'ApiKey.Created'
        WHEN 'api_key_revoked' THEN 'ApiKey.Revoked'
        WHEN 'org_switched' THEN 'Organization.Switched'
        WHEN 'group_created' THEN 'Group.Created'
        WHEN 'group_deleted' THEN 'Group.Deleted'
        WHEN 'group_member_added' THEN 'Group.Membership.Added'
        WHEN 'group_member_removed' THEN 'Group.Membership.Removed'
        WHEN 'organization_child_created' THEN 'Organization.Child.Created'
        WHEN 'organization_member_roles_changed' THEN 'Organization.Membership.Updated'
        WHEN 'organization_invitation_created' THEN 'Organization.Invitation.Created'
        WHEN 'organization_invitation_accepted' THEN 'Organization.Invitation.Accepted'
        WHEN 'organization_invitation_revoked' THEN 'Organization.Invitation.Revoked'
        WHEN 'organization_jit_changed' THEN 'Organization.Jit.Updated'
        WHEN 'data_exported' THEN 'User.Data.Exported'
        WHEN 'role_changed' THEN 'User.Role.Updated'
        WHEN 'sign_in_experience_updated' THEN 'SignInExperience.Updated'
        WHEN 'organization_mfa_required_changed' THEN 'Organization.MfaRequirement.Updated'
        WHEN 'admin_user_viewed' THEN 'Admin.User.Viewed'
        WHEN 'admin_impersonation' THEN 'Admin.Impersonation'
        WHEN 'suspicious_login' THEN 'Security.SuspiciousLogin.Detected'
        ELSE 'Legacy.' || action
    END,
    result = CASE WHEN action IN ('login_failed', 'otp_failed', 'mfa_failed') THEN 'error' ELSE result END,
    actor = jsonb_build_object(
        'type',
        CASE WHEN action IN ('admin_user_viewed', 'admin_impersonation', 'role_changed',
                             'sign_in_experience_updated', 'organization_mfa_required_changed')
             THEN 'admin' ELSE 'user' END,
        'id', user_id::text),
    context = CASE WHEN ip_address = '' AND user_agent = '' THEN NULL ELSE
        jsonb_strip_nulls(jsonb_build_object(
            'ip', NULLIF(ip_address, ''),
            'user_agent', NULLIF(user_agent, ''))) END
WHERE key IS NULL;
