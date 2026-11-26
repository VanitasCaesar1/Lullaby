-- 099: queue a person for the SCIM recompute worker when they STOP being an owner, from one place.
--
-- The directory skips an owner (`owner_id`, or an `owner` role row). A person who stops being one
-- (a co-owner demoted in the console's member-roles editor, an SSO role change, a backendgo seat
-- write, a transfer of ownership) must be looked at again, or an inactive former owner keeps the
-- seat until the daily pass. Migration 098's note named the writers one by one and two were missed
-- (`write_member_roles` and `mirror_legacy_role`). Every writer passes through these rows, so the
-- database does it: a trigger on the two places the exemption is stored.
--
-- `scim_enqueue_account(org, user)` queues the account's directory person in every directory of the
-- organization that decides seats (authoritative, or paused from authoritative: the worker holds the
-- row until the resume): the live person holding the account, else the latest soft-deleted
-- one (a DELETE while exempt leaves no live row; the worker suspends the seat through the deleted
-- one). At most one pending row per person (`uq_scim_recompute_pending`). Rows are chosen
-- `FOR NO KEY UPDATE SKIP LOCKED`, never waiting: a person whose row a SCIM request, the SSO first
-- link (a plain UPDATE of the row) or the worker holds is left to that holder, which queues the
-- person itself; the stronger lock also skips the SSO link's update, which `FOR KEY SHARE` did not,
-- so the two cannot deadlock on the pending row. Known gap (re-check of cb520a8, m1): if that
-- holder is a SCIM request that then FAILS and rolls back, its own enqueue goes too and nobody
-- queues the person until the next directory write or owner change. A request to an authoritative directory always queues its own person
-- (a profile-only PATCH too), and the worker reads the exemption only after locking the seat row,
-- which the writer of the role rows holds, so it waits for the writer and sees the new answer.
--
-- The triggers queue without asking whether the person is still exempt (the other owner row, or
-- `owner_id`, may keep them so): the worker decides, and does nothing to an exempt person.
--
-- Roll back:
--   DROP TRIGGER IF EXISTS scim_owner_role_dropped ON organization_member_roles;
--   DROP TRIGGER IF EXISTS scim_owner_id_changed ON organizations;
--   DROP FUNCTION IF EXISTS scim_owner_role_dropped(), scim_owner_id_changed(),
--       scim_enqueue_account(uuid, uuid);

CREATE OR REPLACE FUNCTION scim_enqueue_account(p_org UUID, p_user UUID) RETURNS BIGINT AS $$
DECLARE
    added BIGINT;
BEGIN
    WITH picked AS (
        SELECT DISTINCT ON (su.directory_id) su.directory_id, su.id
          FROM scim_users su JOIN scim_directories d ON d.id = su.directory_id
         WHERE d.organization_id = p_org AND su.user_id = p_user
           AND (d.state = 'authoritative' OR (d.state = 'paused' AND d.resume_state = 'authoritative'))
         ORDER BY su.directory_id, (su.deleted_at IS NULL) DESC, su.updated_at DESC, su.id),
    locked AS (
        SELECT s.directory_id, s.id FROM scim_users s
         WHERE (s.directory_id, s.id) IN (SELECT directory_id, id FROM picked)
           FOR NO KEY UPDATE SKIP LOCKED),
    queued AS (
        INSERT INTO scim_recompute_queue (directory_id, scim_user_id)
        SELECT directory_id, id FROM locked
        ON CONFLICT (scim_user_id) WHERE status = 'pending' DO NOTHING
        RETURNING 1)
    SELECT COUNT(*) INTO added FROM queued;
    RETURN added;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION scim_owner_role_dropped() RETURNS TRIGGER AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM roles r WHERE r.id = OLD.role_id AND r.name = 'owner') THEN
        PERFORM scim_enqueue_account(OLD.organization_id, OLD.user_id);
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS scim_owner_role_dropped ON organization_member_roles;
CREATE TRIGGER scim_owner_role_dropped
    AFTER DELETE ON organization_member_roles
    FOR EACH ROW EXECUTE FUNCTION scim_owner_role_dropped();

CREATE OR REPLACE FUNCTION scim_owner_id_changed() RETURNS TRIGGER AS $$
BEGIN
    IF OLD.owner_id IS NOT NULL THEN
        PERFORM scim_enqueue_account(OLD.id, OLD.owner_id);
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS scim_owner_id_changed ON organizations;
CREATE TRIGGER scim_owner_id_changed
    AFTER UPDATE OF owner_id ON organizations
    FOR EACH ROW WHEN (OLD.owner_id IS DISTINCT FROM NEW.owner_id)
    EXECUTE FUNCTION scim_owner_id_changed();
