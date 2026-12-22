-- WP-109 trust and deletion: self-service deletion requests, signed deletion receipts, the deletion ledger, the
-- per-workspace "what we read" log and retention of data from disconnected Git sources.

-- ---------------------------------------------------------------- erasure_requests
-- Global (a request outlives its workspace): no tenant RLS, reached only through PgErasureRequestStore as vc_app.
-- tenant_id / user_id are cleared when the run completes; only subject_hash (HMAC) stays.
CREATE TABLE IF NOT EXISTS erasure_requests (
  id TEXT PRIMARY KEY,
  scope TEXT NOT NULL CHECK (scope IN ('workspace', 'account')),
  tenant_id TEXT,
  user_id TEXT,
  subject_hash TEXT NOT NULL CHECK (subject_hash ~ '^[0-9a-f]{64}$'),
  -- personal_refs-style pseudonymous id of the person who asked (never an email or name).
  requested_by TEXT NOT NULL,
  -- user id to email about the request (the requester); cleared on completion.
  notify_user_id TEXT,
  requested_at TIMESTAMPTZ NOT NULL,
  execute_after TIMESTAMPTZ NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'cancelled', 'running', 'completed', 'failed')),
  cancelled_at TIMESTAMPTZ,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ,
  receipt_id TEXT,
  attempts INTEGER NOT NULL DEFAULT 0
);
-- At most one open request per subject.
CREATE UNIQUE INDEX IF NOT EXISTS erasure_requests_open ON erasure_requests (subject_hash) WHERE status IN ('pending', 'running');
CREATE INDEX IF NOT EXISTS erasure_requests_due ON erasure_requests (execute_after) WHERE status IN ('pending', 'running');
GRANT SELECT, INSERT, UPDATE ON erasure_requests TO vc_app;

-- ---------------------------------------------------------------- erasure_receipts
-- Signed receipts (Ed25519). The body holds hashes, table names, counts and timestamps only. Downloadable with the
-- unguessable token mailed to the requester (stored as sha256). Kept 400 days, then pruned.
CREATE TABLE IF NOT EXISTS erasure_receipts (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  body JSONB NOT NULL,
  signature TEXT NOT NULL,
  key_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL
);
GRANT SELECT, INSERT, DELETE ON erasure_receipts TO vc_app;

-- ---------------------------------------------------------------- erasure_ledger
-- What was deleted, as HMAC(subject) and a timestamp. Production keeps a second copy OUTSIDE the database backups
-- (FileDeletionLedger on separate storage); after any restore the ledger is re-applied (reapplyLedger) so a restored
-- backup never brings deleted data back. Append-only for vc_app.
CREATE TABLE IF NOT EXISTS erasure_ledger (
  subject_kind TEXT NOT NULL CHECK (subject_kind IN ('workspace', 'account')),
  subject_hash TEXT NOT NULL CHECK (subject_hash ~ '^[0-9a-f]{64}$'),
  erased_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (subject_kind, subject_hash)
);
GRANT SELECT, INSERT ON erasure_ledger TO vc_app;

-- ---------------------------------------------------------------- repo_access_log
-- "What we read": one row per file (or checkout) fetched from a customer's repository. Tenant data: RLS (FORCE).
-- path is the repository-relative path; full_checkout marks a whole-tree checkout (Fix only).
CREATE TABLE IF NOT EXISTS repo_access_log (
  tenant_id TEXT NOT NULL CHECK (tenant_id <> ''),
  id BIGSERIAL NOT NULL,
  at TIMESTAMPTZ NOT NULL,
  provider TEXT NOT NULL,
  repo TEXT NOT NULL,
  path TEXT NOT NULL,
  commit_ref TEXT,
  purpose TEXT NOT NULL CHECK (purpose IN ('inventory', 'fix', 'ownership')),
  file_class TEXT NOT NULL CHECK (file_class IN ('dependency', 'ownership', 'checkout', 'other')),
  outcome TEXT NOT NULL CHECK (outcome IN ('read', 'denied', 'missing')),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX IF NOT EXISTS repo_access_log_at ON repo_access_log (tenant_id, at DESC, id DESC);
ALTER TABLE repo_access_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE repo_access_log FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON repo_access_log
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, DELETE ON repo_access_log TO vc_app;
GRANT USAGE ON SEQUENCE repo_access_log_id_seq TO vc_app;

-- ---------------------------------------------------------------- disconnected_sources
-- A Git connection that was removed (or a GitHub App uninstalled): refreshing stops at once; the data of its repos is
-- deleted at delete_after unless reconnected. warned_at: the "will be deleted" email was sent.
CREATE TABLE IF NOT EXISTS disconnected_sources (
  tenant_id TEXT NOT NULL CHECK (tenant_id <> ''),
  connection_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  account TEXT NOT NULL,
  target_ids JSONB NOT NULL,
  disconnected_at TIMESTAMPTZ NOT NULL,
  delete_after TIMESTAMPTZ NOT NULL,
  warned_at TIMESTAMPTZ,
  status TEXT NOT NULL CHECK (status IN ('pending', 'reconnected', 'deleted')),
  resolved_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, connection_id, disconnected_at)
);
CREATE INDEX IF NOT EXISTS disconnected_sources_due ON disconnected_sources (delete_after) WHERE status = 'pending';
ALTER TABLE disconnected_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE disconnected_sources FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON disconnected_sources
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON disconnected_sources TO vc_app;

-- The retention sweep lists due rows across workspaces: ids and times only, through this function (same pattern as
-- git_connection_route). Runs as vc_retention_sweeper (BYPASSRLS, SELECT on these columns only).
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vc_retention_sweeper') THEN
    CREATE ROLE vc_retention_sweeper NOLOGIN BYPASSRLS;
  END IF;
END $$;
GRANT USAGE ON SCHEMA public TO vc_retention_sweeper;
GRANT SELECT (tenant_id, connection_id, disconnected_at, delete_after, warned_at, status) ON disconnected_sources TO vc_retention_sweeper;

CREATE OR REPLACE FUNCTION disconnected_sources_due(p_until TIMESTAMPTZ, p_limit INTEGER)
RETURNS TABLE (tenant_id TEXT, connection_id TEXT, disconnected_at TIMESTAMPTZ, delete_after TIMESTAMPTZ, warned_at TIMESTAMPTZ)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
AS $$
  SELECT d.tenant_id, d.connection_id, d.disconnected_at, d.delete_after, d.warned_at
  FROM public.disconnected_sources d
  WHERE d.status = 'pending' AND d.delete_after <= p_until
  ORDER BY d.delete_after
  LIMIT least(greatest(p_limit, 1), 1000)
$$;
ALTER FUNCTION disconnected_sources_due(TIMESTAMPTZ, INTEGER) OWNER TO vc_retention_sweeper;
REVOKE ALL ON FUNCTION disconnected_sources_due(TIMESTAMPTZ, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION disconnected_sources_due(TIMESTAMPTZ, INTEGER) TO vc_app;
