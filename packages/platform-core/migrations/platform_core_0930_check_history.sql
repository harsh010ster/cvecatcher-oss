-- WP-124 (contracts v0.12 CheckRecord): one row per check of a target (a scan, or a daily re-match), quiet ones
-- included, so the repository timeline is exact: what was new, fixed and got more urgent in each check.
-- `state` is the comparison base for the NEXT check (finding ids still matched, which of them are exploited, their EPSS):
-- detect reads it back, never the API. Finding ids only: no package names, no source code, no personal data.
-- Retention: rows older than the plan's history (default 90 days) are deleted by PgCheckHistoryRepository.prune.

CREATE TABLE IF NOT EXISTS check_history (
  tenant_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  check_id TEXT NOT NULL,
  checked_at TIMESTAMPTZ NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('scan','daily-match')),
  revision TEXT,
  open_count INTEGER NOT NULL CHECK (open_count >= 0),
  exploited_count INTEGER NOT NULL CHECK (exploited_count >= 0),
  new_finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  fixed_finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  escalated_finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
  state JSONB,
  PRIMARY KEY (tenant_id, target_id, check_id)
);
-- Newest first per target (timeline, previous check) and the retention sweep.
CREATE INDEX IF NOT EXISTS check_history_target_time ON check_history (tenant_id, target_id, checked_at DESC, check_id DESC);
CREATE INDEX IF NOT EXISTS check_history_time ON check_history (checked_at);

ALTER TABLE check_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE check_history FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON check_history
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- UPDATE: a retried record() of the same check replaces its row. DELETE: retention and workspace deletion.
REVOKE ALL ON check_history FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON check_history TO vc_app;
