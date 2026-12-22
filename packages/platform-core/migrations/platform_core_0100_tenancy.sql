-- WP-01 tenancy / store. Tables copied verbatim from packages/contracts/schema/schema.sql.
-- `tenants` is not RLS-protected and is not granted to vc_app: only db.admin() reads/writes it.
-- Every other table is tenant-scoped with RLS (ENABLE + FORCE) and granted to vc_app.

CREATE TABLE tenants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  region TEXT NOT NULL CHECK (region IN ('eu','us')),
  ai_provider TEXT NOT NULL DEFAULT 'disabled',
  ai_token_budget INTEGER NOT NULL DEFAULT 0,
  retention JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE entitlements (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  product TEXT NOT NULL CHECK (product IN ('detect','watch','fix','comply','vendor')),
  expires_at TIMESTAMPTZ,
  trial BOOLEAN NOT NULL DEFAULT false,
  PRIMARY KEY (tenant_id, product)
);

CREATE TABLE findings (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  advisory_id TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  team_id TEXT NOT NULL,
  state TEXT NOT NULL,
  priority_score INTEGER NOT NULL,
  priority_tier TEXT NOT NULL,
  body JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX findings_state ON findings (tenant_id, state);
CREATE INDEX findings_team ON findings (tenant_id, team_id, state);

CREATE TABLE notification_refs (
  tenant_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  ref JSONB NOT NULL,
  PRIMARY KEY (tenant_id, finding_id, provider)
);

-- ---------------------------------------------------------------- RLS
ALTER TABLE entitlements ENABLE ROW LEVEL SECURITY;
ALTER TABLE entitlements FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON entitlements
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE findings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON findings
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE notification_refs ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_refs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON notification_refs
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- ---------------------------------------------------------------- grants
-- DELETE on findings is for retention pruning (RetentionPolicy.findingsDays).
GRANT SELECT, INSERT, UPDATE, DELETE ON entitlements TO vc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON findings TO vc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON notification_refs TO vc_app;
