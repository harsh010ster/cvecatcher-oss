-- 2026-12-04: when a person last opened "Assigned to me" (the menu badge counts assignments made after it).
-- A person is a personal_refs id. Owned by packages/ownership (contracts TABLE_OWNERS).
CREATE TABLE IF NOT EXISTS assignment_seen (
  tenant_id TEXT NOT NULL,
  member_ref TEXT NOT NULL,
  seen_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, member_ref)
);

ALTER TABLE assignment_seen ENABLE ROW LEVEL SECURITY;
ALTER TABLE assignment_seen FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON assignment_seen
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

GRANT SELECT, INSERT, UPDATE, DELETE ON assignment_seen TO vc_app;
