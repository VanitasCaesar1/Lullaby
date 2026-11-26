-- A verified domain belongs to exactly one organization (domain verification, Phase 4 item 7).
--
-- SAML sign-in, auto-join by e-mail domain and invitations trust `domain_verifications.verified`,
-- and the verify endpoint now sets it from a real DNS or HTTP check. Two organizations must
-- never both hold a verified row for the same domain, however their requests interleave, so the
-- database enforces it: the first row to be verified wins and the other gets a unique violation
-- (the API answers 409 `domain_claimed_elsewhere`). `organization_jit_domains` already has the
-- same rule (migration 024).
--
-- Before the index: the verify endpoint used to be a stub that never verified anything, so no
-- duplicates are expected. If any exist (rows verified by hand), all but the earliest verified
-- row per domain are set back to unverified, the "first verifier wins" rule of migration 024,
-- so the index can be built. Those organizations verify again.
--
-- Rollback note: `DROP INDEX IF EXISTS uq_domain_verifications_verified;` undoes the index.
-- Rows demoted above are not restored (none expected). Roll the code back first or the old
-- code simply loses the 409; nothing else reads the index.

UPDATE domain_verifications dv
SET verified = FALSE, verified_at = NULL
WHERE dv.verified
  AND EXISTS (
      SELECT 1 FROM domain_verifications o
      WHERE o.verified
        AND o.id <> dv.id
        AND lower(o.domain) = lower(dv.domain)
        AND (COALESCE(o.verified_at, o.created_at), o.created_at, o.id)
          < (COALESCE(dv.verified_at, dv.created_at), dv.created_at, dv.id)
  );

CREATE UNIQUE INDEX IF NOT EXISTS uq_domain_verifications_verified
    ON domain_verifications (lower(domain)) WHERE verified;
