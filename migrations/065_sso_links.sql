-- SSO links and managed accounts (docs/designs/enterprise-sso-scim.md §A.4, commit A6).
--
-- An SSO link says: subject S at IdP key K is account A in organization O. Sign-in finds the
-- account by link, not by e-mail address. A link implies no seat. `idp_key` is
-- `saml|<idp entity id>|attr:<attribute>` or `saml|<idp entity id>|nameid` or
-- `oidc|<issuer>|<client id>`; `|` never appears inside a part (such a connection is skipped
-- here and refused at sign-in). `name_id_format` is set only when the subject is a SAML NameID.
-- `managed_by_org_id` marks an account an organization's SSO (or, later, SCIM) created.
--
-- The copy: every membership that carries an SSO identity today becomes a link, with
-- `linked_via = 'migrated'`, through the connection the organization has now:
--   * SAML: the key follows the connection's id attribute (else the NameID); the subject is the
--     stored external id, trimmed.
--   * OIDC: the stored external id is `<issuer> <sub>`; only rows whose issuer is the
--     connection's current issuer are copied, with the prefix removed. A row from an old
--     issuer is left out: its subjects mean nothing to the issuer now trusted.
--   * Privileged accounts are not copied (owner_id of any organization, an Owner or Admin seat
--     in any organization, any global role, any console role other than `user`): they prove
--     themselves on their next SSO sign-in.
-- Skipped rows are counted in a NOTICE. ON CONFLICT DO NOTHING keeps the first of two
-- memberships that claim one subject.
--
-- Rollback note (manual; migrations are append-only): the old build ignores both objects and
-- keeps signing people in through `organization_members.sso_identity`, which this release still
-- writes. Before redeploying it:
--   DROP TABLE sso_links;
--   ALTER TABLE users DROP COLUMN managed_by_org_id;
-- then remove 065 from _sqlx_migrations.

CREATE TABLE sso_links (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    idp_key TEXT NOT NULL,
    subject TEXT NOT NULL,
    name_id_format TEXT,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    linked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    linked_via TEXT NOT NULL
        CHECK (linked_via IN ('proof', 'email_code', 'provisioned', 'directory', 'migrated', 'carried')),
    PRIMARY KEY (organization_id, idp_key, subject),
    UNIQUE (organization_id, idp_key, user_id)
);
CREATE INDEX idx_sso_links_user ON sso_links (user_id);

ALTER TABLE users
    ADD COLUMN managed_by_org_id UUID REFERENCES organizations(id) ON DELETE SET NULL;

DO $$
DECLARE
    candidates BIGINT;
    privileged BIGINT;
    unusable BIGINT;
    copied BIGINT;
BEGIN
    CREATE TEMP TABLE sso_link_candidates ON COMMIT DROP AS
    WITH seats AS (
        SELECT om.organization_id, om.user_id,
               om.sso_identity->>'provider_type' AS provider,
               om.sso_identity->>'external_id' AS external_id,
               o.sso_config AS cfg
          FROM organization_members om
          JOIN organizations o ON o.id = om.organization_id
          JOIN users u ON u.id = om.user_id
         WHERE om.sso_identity IS NOT NULL
           AND o.sso_config IS NOT NULL
           AND u.status <> 'deleted'
    ), keyed AS (
        SELECT s.organization_id, s.user_id,
               CASE
                 WHEN s.provider = 'saml' AND s.cfg->>'type' = 'saml' THEN
                   'saml|' || (s.cfg->>'idp_entity_id') || '|' ||
                   CASE WHEN nullif(btrim(s.cfg->'attribute_mapping'->>'id'), '') IS NOT NULL
                        THEN 'attr:' || btrim(s.cfg->'attribute_mapping'->>'id')
                        ELSE 'nameid' END
                 WHEN s.provider = 'oidc' AND s.cfg->>'type' = 'oidc' THEN
                   'oidc|' || (s.cfg->>'issuer') || '|' || (s.cfg->>'client_id')
               END AS idp_key,
               CASE
                 WHEN s.provider = 'saml' AND s.cfg->>'type' = 'saml' THEN btrim(s.external_id)
                 WHEN s.provider = 'oidc' AND s.cfg->>'type' = 'oidc'
                      AND starts_with(s.external_id, (s.cfg->>'issuer') || ' ')
                   THEN substr(s.external_id, length(s.cfg->>'issuer') + 2)
               END AS subject,
               CASE
                 WHEN s.provider = 'saml' AND s.cfg->>'type' = 'saml'
                      AND nullif(btrim(s.cfg->'attribute_mapping'->>'id'), '') IS NULL
                   THEN CASE s.cfg->>'name_id_format'
                          WHEN 'email_address' THEN 'emailAddress'
                          ELSE s.cfg->>'name_id_format' END
               END AS name_id_format,
               s.cfg,
               (EXISTS (SELECT 1 FROM organizations x WHERE x.owner_id = s.user_id)
                OR EXISTS (SELECT 1 FROM organization_members m
                            WHERE m.user_id = s.user_id AND m.role IN ('owner', 'admin'))
                OR EXISTS (SELECT 1 FROM user_global_roles g WHERE g.user_id = s.user_id)
                OR EXISTS (SELECT 1 FROM users r WHERE r.id = s.user_id AND r.role <> 'user')
               ) AS is_privileged
          FROM seats s
    )
    SELECT k.*,
           (k.idp_key IS NOT NULL AND k.subject IS NOT NULL AND k.subject <> ''
            -- a `|` inside a part would make two different keys one string
            AND (CASE WHEN k.idp_key LIKE 'saml|%'
                      THEN k.cfg->>'idp_entity_id' NOT LIKE '%|%'
                           AND coalesce(k.cfg->'attribute_mapping'->>'id', '') NOT LIKE '%|%'
                      ELSE k.cfg->>'issuer' NOT LIKE '%|%' AND k.cfg->>'client_id' NOT LIKE '%|%'
                 END)
           ) AS usable
      FROM keyed k;

    SELECT count(*), count(*) FILTER (WHERE is_privileged),
           count(*) FILTER (WHERE NOT is_privileged AND NOT usable)
      INTO candidates, privileged, unusable
      FROM sso_link_candidates;

    INSERT INTO sso_links (organization_id, idp_key, subject, name_id_format, user_id, linked_via)
    SELECT organization_id, idp_key, subject, name_id_format, user_id, 'migrated'
      FROM sso_link_candidates
     WHERE usable AND NOT is_privileged
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS copied = ROW_COUNT;

    RAISE NOTICE 'sso_links copy: % memberships with an SSO identity, % copied, % privileged (not copied), % unusable (old issuer, no subject or a "|" in the key), % lost a conflict',
        candidates, copied, privileged, unusable, candidates - copied - privileged - unusable;
END $$;
