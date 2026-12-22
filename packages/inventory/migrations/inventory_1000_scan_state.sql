-- WP-128: scan progress per target (counts and our own failure messages only) and per-repository scan settings.
CREATE TABLE IF NOT EXISTS scan_progress (
  tenant_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  stage TEXT NOT NULL CHECK (stage IN ('queued','fetching','reading','matching','done','failed')),
  done_count INTEGER CHECK (done_count >= 0),
  total_count INTEGER CHECK (total_count >= 0),
  packages INTEGER CHECK (packages >= 0),
  skipped_fixtures INTEGER CHECK (skipped_fixtures >= 0),
  reason TEXT CHECK (length(reason) <= 300),
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, target_id)
);
ALTER TABLE scan_progress ENABLE ROW LEVEL SECURITY;
ALTER TABLE scan_progress FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON scan_progress
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON scan_progress FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON scan_progress TO vc_app;

CREATE TABLE IF NOT EXISTS repo_scan_settings (
  tenant_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  include_test_fixtures BOOLEAN NOT NULL DEFAULT false,
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, target_id)
);
ALTER TABLE repo_scan_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE repo_scan_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON repo_scan_settings
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON repo_scan_settings FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON repo_scan_settings TO vc_app;
