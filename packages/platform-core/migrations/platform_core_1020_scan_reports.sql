-- one saved report per completed scan of a repository (store/scan-reports.ts). The report is a
-- snapshot: the findings the scan matched with their status at that moment, the coverage line and what could not be
-- checked. The body names packages and the repository, so it is customer-confidential: it is stored sealed with the
-- workspace's data key (body_enc, WP-119 field encryption) whenever a KMS is configured; plaintext `body` only without
-- one (backfillPlatformCoreFields encrypts those rows). Plain columns hold ids, times and counts only.
-- Retention: rows older than the plan's history (default 90 days) are deleted by PgScanReportRepository.prune.

CREATE TABLE IF NOT EXISTS scan_reports (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  check_id TEXT NOT NULL,
  scanned_at TIMESTAMPTZ NOT NULL,
  revision TEXT,
  found_count INTEGER NOT NULL CHECK (found_count >= 0),
  open_count INTEGER NOT NULL CHECK (open_count >= 0),
  body JSONB,
  body_enc BYTEA,
  enc_key_version INTEGER,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT scan_reports_body_one_form CHECK ((body IS NULL) <> (body_enc IS NULL))
);
-- Newest first (the Reports list, per repository) and the retention sweep.
CREATE INDEX IF NOT EXISTS scan_reports_time ON scan_reports (tenant_id, scanned_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS scan_reports_target_time ON scan_reports (tenant_id, target_id, scanned_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS scan_reports_sweep ON scan_reports (scanned_at);
-- Backfill and re-encryption scans.
CREATE INDEX IF NOT EXISTS scan_reports_plaintext ON scan_reports (tenant_id, id) WHERE body IS NOT NULL;
CREATE INDEX IF NOT EXISTS scan_reports_enc_key_version ON scan_reports (tenant_id, enc_key_version) WHERE enc_key_version IS NOT NULL;

ALTER TABLE scan_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON scan_reports
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- UPDATE: a retried snapshot replaces its row, and re-encryption. DELETE: retention and workspace deletion.
REVOKE ALL ON scan_reports FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON scan_reports TO vc_app;
