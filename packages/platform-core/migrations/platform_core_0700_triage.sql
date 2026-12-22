-- WP-94 triage: suppressions (snooze, accepted risk, not affected) and assignments, both with history.
-- Decisions are keyed on (advisory_id, package_key, target_id), not on the finding id, so a rescan that recreates the
-- finding (new asset id, new owning team) keeps the decision. `finding_id` records the finding the decision was made on.
-- No foreign key to findings: findings can be pruned (retention) or recreated while the decision must survive.
-- Rows are never deleted by the app: ending a suppression sets ended_at (history), assignments are append-only.
-- `reason` is free text written by a person; it never goes to logs, audit data or VEX documents.

CREATE TABLE IF NOT EXISTS finding_suppressions (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  -- Insertion order: breaks ties between decisions taken in the same millisecond.
  seq BIGINT GENERATED ALWAYS AS IDENTITY,
  finding_id TEXT NOT NULL,
  advisory_id TEXT NOT NULL,
  package_key TEXT NOT NULL,
  target_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('snooze','accepted-risk','not-affected')),
  until TIMESTAMPTZ,
  justification TEXT CHECK (justification IN (
    'component_not_present','vulnerable_code_not_present','vulnerable_code_not_in_execute_path',
    'vulnerable_code_cannot_be_controlled_by_adversary','inline_mitigations_already_exist')),
  reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  ended_at TIMESTAMPTZ,
  ended_by TEXT,
  ended_reason TEXT CHECK (ended_reason IN ('unsuppressed','replaced')),
  PRIMARY KEY (tenant_id, id),
  CHECK (kind <> 'not-affected' OR (justification IS NOT NULL AND until IS NULL)),
  CHECK (kind = 'not-affected' OR (justification IS NULL AND until IS NOT NULL)),
  CHECK ((ended_at IS NULL) = (ended_reason IS NULL))
);
-- At most one open decision per key (an expired snooze stays open until replaced or unsuppressed; readers treat it as inactive).
CREATE UNIQUE INDEX IF NOT EXISTS finding_suppressions_open
  ON finding_suppressions (tenant_id, advisory_id, package_key, target_id) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS finding_suppressions_key
  ON finding_suppressions (tenant_id, advisory_id, package_key, target_id, created_at);

CREATE TABLE IF NOT EXISTS finding_assignments (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  seq BIGINT GENERATED ALWAYS AS IDENTITY,
  finding_id TEXT NOT NULL,
  advisory_id TEXT NOT NULL,
  package_key TEXT NOT NULL,
  target_id TEXT NOT NULL,
  -- Both NULL = unassigned. user_id is a user id / personal_refs id, never an email or name.
  team_id TEXT,
  user_id TEXT,
  assigned_by TEXT NOT NULL,
  assigned_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS finding_assignments_key
  ON finding_assignments (tenant_id, advisory_id, package_key, target_id, assigned_at);

ALTER TABLE finding_suppressions ENABLE ROW LEVEL SECURITY;
ALTER TABLE finding_suppressions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON finding_suppressions
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE finding_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE finding_assignments FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON finding_assignments
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- DELETE is granted only so a failed not-affected transition can roll back its just-written row, and for retention.
REVOKE ALL ON finding_suppressions FROM PUBLIC;
REVOKE ALL ON finding_assignments FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON finding_suppressions TO vc_app;
GRANT SELECT, INSERT, DELETE ON finding_assignments TO vc_app;
