-- each workspace sets its own due dates per priority (store/due-policy.ts). One row per workspace:
-- days from first seen (or the KEV date) until a finding is due; NULL = no due date for that priority. Exploited
-- findings always have a due date. No row = the deployment's default policy. Numbers only: nothing confidential.

CREATE TABLE IF NOT EXISTS due_policies (
  tenant_id TEXT NOT NULL PRIMARY KEY,
  exploited_days INTEGER NOT NULL CHECK (exploited_days BETWEEN 1 AND 3650),
  critical_days INTEGER CHECK (critical_days BETWEEN 1 AND 3650),
  high_days INTEGER CHECK (high_days BETWEEN 1 AND 3650),
  medium_days INTEGER CHECK (medium_days BETWEEN 1 AND 3650),
  low_days INTEGER CHECK (low_days BETWEEN 1 AND 3650),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE due_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE due_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON due_policies
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- UPDATE: a changed policy replaces the row. DELETE: workspace deletion.
REVOKE ALL ON due_policies FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON due_policies TO vc_app;
