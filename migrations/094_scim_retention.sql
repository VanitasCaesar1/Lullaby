-- Enterprise SSO phase E, E9: retention classes for directory sync (SCIM) data.
--
-- `scim_deleted_resources`: a directory user or group the IdP deleted stays as a tombstone (its
-- document emptied at once) so a retried DELETE answers 404 and nothing is hard-deleted at the
-- IdP's say-so; the daily task removes the row this many days after `deleted_at`. The row of an
-- erased account is scrubbed by the erasure itself and goes with it.
-- `scim_request_errors`: the owner's console lists the last failed requests of a directory
-- (method, route, status, kind: no attribute value, no address, no token); older rows go.
--
-- Same rules as migrations 034, 043 and 087: a class that already has a row is never overwritten
-- (ON CONFLICT DO NOTHING); 0 keeps the data forever; neither class is under the one-year floor
-- (that floor is for `audit_log` and `login_history`).
--
-- Rollback note: roll the code back first, then
--   DELETE FROM retention_policies WHERE data_class IN ('scim_deleted_resources', 'scim_request_errors');

INSERT INTO retention_policies (data_class, retain_days, legal_basis, notes) VALUES
    ('scim_deleted_resources', 30,
     'DPDP Act 2023 s.8(7): a person the organization''s identity provider removed from its directory; the tombstone answers a retried delete and is no longer needed after this period',
     'Days after the directory user or group was deleted. Nothing is deleted before the identity provider asks.'),
    ('scim_request_errors', 30,
     'DPDP Act 2023 s.8(7): a short troubleshooting record of failed directory requests (method, route, status and kind only, no attribute value, address or token), needed to help the owner fix an identity provider mapping',
     'Days after the failed request.')
ON CONFLICT (data_class) DO NOTHING;
