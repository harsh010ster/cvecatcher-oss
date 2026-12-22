-- triage decisions (snooze, accepted risk, not affected) follow the package VERSION. A decision made on
-- yaml@1.0 must not hide the same advisory on yaml@2.0; it still covers every manifest and file of the repo holding
-- that version. The key becomes (advisory_id, package_key, package_version, target_id). Assignments are unchanged
-- (not version-bound).
--
-- Existing rows are kept. package_version is filled here from the finding the decision was made on (finding_id) when
-- that finding's body is stored in plaintext. Rows whose finding is encrypted (body_enc) stay NULL here and are filled
-- by PgTriageStore.resolveLegacyVersions() on first use (it decrypts through the FindingRepository); a row whose
-- finding no longer exists gets '' there: kept as history, covering no version.
--
-- The owner role is subject to FORCE ROW LEVEL SECURITY, so the backfill lifts FORCE inside one DO block (one
-- transaction) and restores it, as platform_core_0990 does.

ALTER TABLE finding_suppressions ADD COLUMN IF NOT EXISTS package_version TEXT;

DO $$
BEGIN
  ALTER TABLE findings NO FORCE ROW LEVEL SECURITY;
  ALTER TABLE finding_suppressions NO FORCE ROW LEVEL SECURITY;
  -- body is dropped by platform_core_0990 once every workspace is encrypted: then there is nothing to read here.
  IF EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'findings' AND column_name = 'body') THEN
    EXECUTE $q$
      UPDATE finding_suppressions s
         SET package_version = f.body->'asset'->>'version'
        FROM findings f
       WHERE f.tenant_id = s.tenant_id AND f.id = s.finding_id
         AND s.package_version IS NULL AND f.body IS NOT NULL AND f.body->'asset'->>'version' IS NOT NULL
    $q$;
  END IF;
  ALTER TABLE findings FORCE ROW LEVEL SECURITY;
  ALTER TABLE finding_suppressions FORCE ROW LEVEL SECURITY;
END $$;

-- At most one open decision per (advisory, package, version, target). Before this migration there was at most one per
-- (advisory, package, target), so the backfill cannot clash; NULL versions never conflict.
DROP INDEX IF EXISTS finding_suppressions_open;
CREATE UNIQUE INDEX IF NOT EXISTS finding_suppressions_open_v
  ON finding_suppressions (tenant_id, advisory_id, package_key, target_id, package_version) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS finding_suppressions_key_v
  ON finding_suppressions (tenant_id, advisory_id, package_key, target_id, package_version, created_at);
CREATE INDEX IF NOT EXISTS finding_suppressions_unversioned
  ON finding_suppressions (tenant_id) WHERE package_version IS NULL;
