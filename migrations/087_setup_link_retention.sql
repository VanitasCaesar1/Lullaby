-- Enterprise SSO phase D, D9a: a retention class for the contact addresses of setup links.
--
-- A setup link names one outside person's email address (an IT contact with no Treato account):
-- personal data that has served its purpose once the link is over. The `setup_links` class scrubs
-- `contact_email` (sets it NULL and stamps `contact_scrubbed_at`) on a link this many days after
-- it was revoked, completed or expired (the daily task revokes every expired link, so
-- `revoked_at` always exists). The row itself, with its ids and counters, stays for the audit
-- story. Account erasure does not reach it (a contact has no account); a platform-admin route
-- scrubs an address on request.
--
-- Same rules as migrations 034, 036 and 043: a class that already has a row is never overwritten
-- (ON CONFLICT DO NOTHING); 0 keeps the data forever; the class is not under the one-year floor,
-- so it may be set to any value from 0 to 36500.
--
-- Rollback note: roll the code back first, then
--   DELETE FROM retention_policies WHERE data_class = 'setup_links';
-- Addresses already scrubbed do not come back.

INSERT INTO retention_policies (data_class, retain_days, legal_basis, notes) VALUES
    ('setup_links', 30,
     'DPDP Act 2023 s.8(7): the address of an IT contact who has no account, given to carry out the customer''s setup request; purpose served once the link is over',
     'Days after the link was revoked, completed or expired. The row stays; only the address is removed.')
ON CONFLICT (data_class) DO NOTHING;
