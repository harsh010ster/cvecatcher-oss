-- 2026-12-04: who is in which team (hosted People page). A person is referenced only by a personal_refs id
-- (member_ref), never by e-mail or name. Owned by packages/ownership (contracts TABLE_OWNERS).
CREATE TABLE IF NOT EXISTS team_members (
  tenant_id TEXT NOT NULL,
  team_id TEXT NOT NULL,
  member_ref TEXT NOT NULL,
  added_by TEXT NOT NULL,
  added_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, team_id, member_ref)
);

CREATE INDEX IF NOT EXISTS team_members_by_member ON team_members (tenant_id, member_ref);

ALTER TABLE team_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE team_members FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON team_members
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

GRANT SELECT, INSERT, DELETE ON team_members TO vc_app;
