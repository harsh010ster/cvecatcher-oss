-- the "scan done" e-mail. One row per repository whose scan a person asked for (added it, or pressed
-- "Try again"), written by the API's add and retry routes and removed by the API's scan-done sweep once that scan
-- finished (mail sent), failed (nothing sent) or waited too long. A newer request for the same repository replaces the
-- older one. Global like the other e-mail stores: the sweep reads across workspaces (db.withPublic), so no tenant RLS;
-- reached only through PgScanDoneRequestStore in this package. Workspace deletion removes the rows
-- (platform-core WORKSPACE_ERASURE_PLAN); rows never live longer than the sweep's wait limit (2 days).
CREATE TABLE IF NOT EXISTS scan_done_requests (
  tenant_id TEXT NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
  target_id TEXT NOT NULL CHECK (length(target_id) BETWEEN 1 AND 200),
  user_id TEXT NOT NULL CHECK (length(user_id) BETWEEN 1 AND 200),
  reason TEXT NOT NULL CHECK (reason IN ('added', 'retry')),
  requested_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, target_id)
);
CREATE INDEX IF NOT EXISTS scan_done_requests_at ON scan_done_requests (requested_at);

GRANT SELECT, INSERT, UPDATE, DELETE ON scan_done_requests TO vc_app;
