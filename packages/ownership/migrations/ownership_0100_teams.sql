-- WP-14: teams (tenant data plane). Owned by packages/ownership (see contracts TABLE_OWNERS).
-- No FK to tenants: that table is migrated by platform-core and tenants are managed there.
CREATE TABLE IF NOT EXISTS teams (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  name TEXT NOT NULL,
  channels JSONB NOT NULL DEFAULT '{}'::jsonb,
  on_call_slack_group TEXT,
  notify_threshold TEXT NOT NULL CHECK (notify_threshold IN ('critical', 'high', 'medium', 'low')),
  department TEXT CHECK (department IN ('engineering', 'it', 'security', 'other')),
  is_default BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

-- At most one default team per tenant.
CREATE UNIQUE INDEX IF NOT EXISTS teams_one_default_per_tenant ON teams (tenant_id) WHERE is_default;

ALTER TABLE teams ENABLE ROW LEVEL SECURITY;
ALTER TABLE teams FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON teams
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

GRANT SELECT, INSERT, UPDATE, DELETE ON teams TO vc_app;
