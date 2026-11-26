-- IdP key changes and their carry-over, and one spelling of an OIDC issuer in a link key
-- (docs/designs/enterprise-sso-scim.md, Phase B, commit B4).
--
-- A link matches only under the connection's current IdP key (`saml|<entity id>|attr:X` or
-- `nameid`, `oidc|<issuer>|<client id>`). When an approval changes the key, the old links stay in
-- place and dormant, and the approval writes one row here: `sso_key_changes`. An owner can then
-- copy the links of chosen classes to the new key, once (`carried_at`, `carried_by`, `carried`).
-- At most one change per organization is open (`carried_at IS NULL`): a second key change closes
-- the open one as superseded, removing the connection closes it as removed, and neither can be
-- carried afterwards. `carried` holds what was done: `{"classes": [...], "copied": {...}}` for a
-- carry-over, `{"closed": "superseded"}` or `{"closed": "removed"}` for the other two.
--
-- The OIDC callback keyed a link on the issuer of the ID token and the configuration only
-- trimmed the issuer typed in, so an issuer configured with a trailing `/` never matched its own
-- links. Both now use one normalisation (trim, strip trailing `/`), and this migration rewrites the
-- stored keys of `sso_links` and `sso_link_pending` the same way. A link whose rewritten key would
-- duplicate another link of the organization (same subject, or same account) is deleted and
-- counted in a NOTICE.
--
-- Rollback note (manual; migrations are append-only): roll the code back first. The old code
-- ignores the table:
--   DROP TABLE sso_key_changes;
-- and remove 075 from _sqlx_migrations. The rewritten keys are not restored: an issuer that was
-- configured with a trailing slash matched no link before and still matches none.

CREATE TABLE sso_key_changes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    old_idp_key     TEXT NOT NULL,
    new_idp_key     TEXT NOT NULL,
    version         BIGINT NOT NULL,
    approved_by     UUID,
    approved_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    carried_at      TIMESTAMPTZ,
    carried_by      UUID,
    carried         JSONB
);

CREATE UNIQUE INDEX uq_sso_key_changes_open
    ON sso_key_changes (organization_id) WHERE carried_at IS NULL;
CREATE INDEX idx_sso_key_changes_org ON sso_key_changes (organization_id, approved_at DESC);

DO $$
DECLARE
    dropped BIGINT := 0;
    n BIGINT;
    -- `oidc|<issuer ending in />|<client id>`: neither part holds `|`.
    slashed CONSTANT TEXT := '^oidc\|[^|]*/\|[^|]*$';
BEGIN
    -- A link under a slashed key that duplicates one under the stripped key of the same
    -- organization (same subject or same account) is the older spelling of a link that exists.
    DELETE FROM sso_links l
     USING sso_links k
     WHERE l.idp_key ~ slashed
       AND k.organization_id = l.organization_id
       AND k.idp_key = regexp_replace(l.idp_key, '^(oidc\|[^|]*[^/|])/+(\|[^|]*)$', '\1\2')
       AND (k.subject = l.subject OR k.user_id = l.user_id);
    GET DIAGNOSTICS n = ROW_COUNT;
    dropped := dropped + n;

    -- Two slashed spellings of one issuer (`x/` and `x//`) that would meet: keep one row per
    -- subject and one per account.
    DELETE FROM sso_links l
     USING (SELECT ctid AS row_id,
                   row_number() OVER (
                       PARTITION BY organization_id,
                           regexp_replace(idp_key, '^(oidc\|[^|]*[^/|])/+(\|[^|]*)$', '\1\2'),
                           subject
                       ORDER BY linked_at, ctid) AS rn
              FROM sso_links WHERE idp_key ~ slashed) d
     WHERE l.ctid = d.row_id AND d.rn > 1;
    GET DIAGNOSTICS n = ROW_COUNT;
    dropped := dropped + n;
    DELETE FROM sso_links l
     USING (SELECT ctid AS row_id,
                   row_number() OVER (
                       PARTITION BY organization_id,
                           regexp_replace(idp_key, '^(oidc\|[^|]*[^/|])/+(\|[^|]*)$', '\1\2'),
                           user_id
                       ORDER BY linked_at, ctid) AS rn
              FROM sso_links WHERE idp_key ~ slashed) d
     WHERE l.ctid = d.row_id AND d.rn > 1;
    GET DIAGNOSTICS n = ROW_COUNT;
    dropped := dropped + n;

    UPDATE sso_links
       SET idp_key = regexp_replace(idp_key, '^(oidc\|[^|]*[^/|])/+(\|[^|]*)$', '\1\2')
     WHERE idp_key ~ slashed;
    UPDATE sso_link_pending
       SET idp_key = regexp_replace(idp_key, '^(oidc\|[^|]*[^/|])/+(\|[^|]*)$', '\1\2')
     WHERE idp_key ~ slashed;

    RAISE NOTICE 'sso_links: % duplicate link(s) of a slashed OIDC issuer removed', dropped;
END $$;
