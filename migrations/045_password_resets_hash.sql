-- Password-reset links are stored as a hash, not as the token that was emailed (P2 item 21 in
-- docs/audits/flows-server-2026-10-25.md; plan step W1.4). Same hash as `one_time_tokens`
-- (migration 029): hex SHA-256 of the token, computed by Postgres. Rows already there are
-- hashed in place, so a link sent before the deploy keeps working until it expires (1 h).
--
-- Rollback note: not reversible (the tokens are not kept). Rolling the code back leaves pending
-- reset links unusable; people ask for a new one.

ALTER TABLE password_resets RENAME COLUMN token TO token_hash;

UPDATE password_resets SET token_hash = encode(sha256(convert_to(token_hash, 'UTF8')), 'hex');
