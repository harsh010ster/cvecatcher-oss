-- WP-129 customer cross-check: our findings vs the repo's own open Dependabot alerts (hosted, opt-in per workspace).
-- Tenant data: RLS (ENABLE + FORCE) on tenant_id, grants to vc_app.
-- Stored per row: ecosystem, package, version (NULL = Dependabot does not say and our inventory has no such package),
-- advisory id, repo-relative manifest path and verdict. Never alert bodies, summaries, URLs, logins or source code.

-- Opt-in switch per workspace (no row = off).
CREATE TABLE detect_crosscheck_settings (
  tenant_id   TEXT        PRIMARY KEY,
  enabled     BOOLEAN     NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

-- One run = one comparison of one target (repo) at one time. status: ok | truncated | not-permitted | disabled | not-found.
CREATE TABLE detect_crosscheck_runs (
  tenant_id    TEXT        NOT NULL,
  target_id    TEXT        NOT NULL,
  run_id       TEXT        NOT NULL,
  recorded_at  TIMESTAMPTZ NOT NULL,
  status       TEXT        NOT NULL CHECK (status IN ('ok', 'truncated', 'not-permitted', 'disabled', 'not-found')),
  PRIMARY KEY (tenant_id, target_id, run_id)
);
CREATE INDEX detect_crosscheck_runs_latest_idx ON detect_crosscheck_runs (tenant_id, target_id, recorded_at DESC, run_id DESC);

CREATE TABLE detect_crosscheck_rows (
  tenant_id      TEXT NOT NULL,
  target_id      TEXT NOT NULL,
  run_id         TEXT NOT NULL,
  ecosystem      TEXT NOT NULL CHECK (length(ecosystem) <= 40),
  package        TEXT NOT NULL CHECK (length(package) <= 300),
  version        TEXT          CHECK (version IS NULL OR length(version) <= 200),
  advisory_id    TEXT NOT NULL CHECK (length(advisory_id) <= 100),
  manifest_path  TEXT NOT NULL DEFAULT '' CHECK (length(manifest_path) <= 1000),
  verdict        TEXT NOT NULL CHECK (verdict IN ('both', 'only-dependabot', 'only-cvecatcher')),
  PRIMARY KEY (tenant_id, target_id, run_id, ecosystem, package, advisory_id, manifest_path),
  FOREIGN KEY (tenant_id, target_id, run_id) REFERENCES detect_crosscheck_runs (tenant_id, target_id, run_id) ON DELETE CASCADE
);

ALTER TABLE detect_crosscheck_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE detect_crosscheck_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON detect_crosscheck_settings
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE detect_crosscheck_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE detect_crosscheck_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON detect_crosscheck_runs
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE detect_crosscheck_rows ENABLE ROW LEVEL SECURITY;
ALTER TABLE detect_crosscheck_rows FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON detect_crosscheck_rows
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- DELETE: opting out erases the workspace's rows; retention prunes old runs.
GRANT SELECT, INSERT, UPDATE, DELETE ON detect_crosscheck_settings TO vc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON detect_crosscheck_runs TO vc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON detect_crosscheck_rows TO vc_app;

-- ---------------------------------------------------------------- cross-tenant aggregate (platform learning loop)
-- The only cross-tenant reads. Over the LATEST run with status ok/truncated of every target recorded in
-- [since, until) of a workspace that is still opted in, they return counts per ecosystem and miss clusters
-- (only-dependabot rows by ecosystem, package, advisory id and manifest BASENAME) with the number of workspaces.
-- They never return tenant ids, target ids, run ids, versions or full paths. Cells seen in fewer than
-- `min_workspaces` workspaces (never fewer than 3) are withheld here, in SQL, and windows shorter than 7 days return
-- nothing, so one workspace's numbers cannot be isolated by narrow windows; they never leave the database.
-- They run as vc_crosscheck_rollup (BYPASSRLS, SELECT on these tables only); vc_app may only EXECUTE them.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vc_crosscheck_rollup') THEN
    CREATE ROLE vc_crosscheck_rollup NOLOGIN BYPASSRLS;
  END IF;
END $$;
GRANT USAGE ON SCHEMA public TO vc_crosscheck_rollup;
GRANT SELECT ON detect_crosscheck_settings, detect_crosscheck_runs, detect_crosscheck_rows TO vc_crosscheck_rollup;

CREATE FUNCTION detect_crosscheck_recall_rollup(since TIMESTAMPTZ, until TIMESTAMPTZ, min_workspaces INTEGER)
RETURNS TABLE (ecosystem TEXT, workspaces BIGINT, targets BIGINT, both_rows BIGINT, only_dependabot BIGINT, only_cvecatcher BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
AS $$
  WITH latest AS (
    SELECT DISTINCT ON (r.tenant_id, r.target_id) r.tenant_id, r.target_id, r.run_id
    FROM detect_crosscheck_runs r
    JOIN detect_crosscheck_settings s ON s.tenant_id = r.tenant_id AND s.enabled
    WHERE r.recorded_at >= since AND r.recorded_at < until AND until - since >= INTERVAL '7 days' AND r.status IN ('ok', 'truncated')
    ORDER BY r.tenant_id, r.target_id, r.recorded_at DESC, r.run_id DESC
  )
  SELECT x.ecosystem, count(DISTINCT x.tenant_id), count(DISTINCT (x.tenant_id, x.target_id)),
         count(*) FILTER (WHERE x.verdict = 'both'),
         count(*) FILTER (WHERE x.verdict = 'only-dependabot'),
         count(*) FILTER (WHERE x.verdict = 'only-cvecatcher')
  FROM detect_crosscheck_rows x
  JOIN latest l ON l.tenant_id = x.tenant_id AND l.target_id = x.target_id AND l.run_id = x.run_id
  GROUP BY x.ecosystem
  HAVING count(DISTINCT x.tenant_id) >= GREATEST(min_workspaces, 3)
$$;
ALTER FUNCTION detect_crosscheck_recall_rollup(TIMESTAMPTZ, TIMESTAMPTZ, INTEGER) OWNER TO vc_crosscheck_rollup;
REVOKE ALL ON FUNCTION detect_crosscheck_recall_rollup(TIMESTAMPTZ, TIMESTAMPTZ, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION detect_crosscheck_recall_rollup(TIMESTAMPTZ, TIMESTAMPTZ, INTEGER) TO vc_app;

CREATE FUNCTION detect_crosscheck_miss_rollup(since TIMESTAMPTZ, until TIMESTAMPTZ, min_workspaces INTEGER, max_rows INTEGER)
RETURNS TABLE (ecosystem TEXT, package TEXT, advisory_id TEXT, basename TEXT, workspaces BIGINT, targets BIGINT, rows_n BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
AS $$
  WITH latest AS (
    SELECT DISTINCT ON (r.tenant_id, r.target_id) r.tenant_id, r.target_id, r.run_id
    FROM detect_crosscheck_runs r
    JOIN detect_crosscheck_settings s ON s.tenant_id = r.tenant_id AND s.enabled
    WHERE r.recorded_at >= since AND r.recorded_at < until AND until - since >= INTERVAL '7 days' AND r.status IN ('ok', 'truncated')
    ORDER BY r.tenant_id, r.target_id, r.recorded_at DESC, r.run_id DESC
  )
  SELECT x.ecosystem, x.package, x.advisory_id, regexp_replace(x.manifest_path, '^.*/', '') AS basename,
         count(DISTINCT x.tenant_id), count(DISTINCT (x.tenant_id, x.target_id)), count(*)
  FROM detect_crosscheck_rows x
  JOIN latest l ON l.tenant_id = x.tenant_id AND l.target_id = x.target_id AND l.run_id = x.run_id
  WHERE x.verdict = 'only-dependabot'
  GROUP BY 1, 2, 3, 4
  HAVING count(DISTINCT x.tenant_id) >= GREATEST(min_workspaces, 3)
  ORDER BY 5 DESC, 6 DESC, 7 DESC, 1, 2, 3, 4
  LIMIT GREATEST(LEAST(max_rows, 100), 1)
$$;
ALTER FUNCTION detect_crosscheck_miss_rollup(TIMESTAMPTZ, TIMESTAMPTZ, INTEGER, INTEGER) OWNER TO vc_crosscheck_rollup;
REVOKE ALL ON FUNCTION detect_crosscheck_miss_rollup(TIMESTAMPTZ, TIMESTAMPTZ, INTEGER, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION detect_crosscheck_miss_rollup(TIMESTAMPTZ, TIMESTAMPTZ, INTEGER, INTEGER) TO vc_app;
