-- 098: queue every person of every directory that decides seats (authoritative, or paused from
-- authoritative) once for the recompute worker.
--
-- Until 2 Nov 2026 the directory also skipped manual administrators ("exempt"); it now skips only
-- owners (founder: owners only, as Slack and Okta do). A manual admin the directory had deactivated
-- or never listed was left alone then and has a seat now only until the worker looks again, so the
-- deploy itself ends an exemption without a write that queues anyone. This queues them all. The
-- worker only reads and acts per person, so it is safe to run for people nothing changes for; the
-- one-pending-row index keeps it to a row each however often it runs, and a directory that is
-- observing or paused queues everyone at its switch or resume.
--
-- One row per account: the live person holding it, else the account's latest soft-deleted person (a
-- person the directory DELETEd while exempt, or a manual admin it deleted before the change, has no
-- live row; the worker suspends the seat through the deleted one). The choice is the one
-- `scim_enqueue_account` (099) makes. A person nobody holds (no account) is queued only while live.
-- Limit: a deleted person is kept 30 days (`scim_deleted_resources`, migration 094); one deleted
-- longer ago has no row left to queue, and keeps the seat until an owner changes or removes it.
--
-- Roll back: nothing to undo; to drop what this queued while it still waits,
--   DELETE FROM scim_recompute_queue WHERE status = 'pending' AND attempts = 0;
INSERT INTO scim_recompute_queue (directory_id, scim_user_id)
SELECT DISTINCT ON (u.directory_id, COALESCE(u.user_id, u.id)) u.directory_id, u.id
  FROM scim_users u
  JOIN scim_directories d ON d.id = u.directory_id
 WHERE (d.state = 'authoritative' OR (d.state = 'paused' AND d.resume_state = 'authoritative'))
   AND (u.deleted_at IS NULL OR u.user_id IS NOT NULL)
 ORDER BY u.directory_id, COALESCE(u.user_id, u.id), (u.deleted_at IS NULL) DESC, u.updated_at DESC, u.id
ON CONFLICT (scim_user_id) WHERE status = 'pending' DO NOTHING;
