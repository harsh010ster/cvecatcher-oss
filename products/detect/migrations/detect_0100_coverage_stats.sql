-- WP-71 coverage-gap telemetry. Written by detect in the same activity that audits detect.coverage_gaps.
-- Tenant data: RLS (ENABLE + FORCE) on tenant_id, grants to vc_app.
-- Only counts, ecosystem keys, gap kinds and file BASENAMES are stored: never a path, package name, repo name,
-- version, gap detail text or source revision.
-- A scan is one SBOM (scan_id = sbom id); recording the same SBOM again (lifecycle rounds, activity retries) replaces
-- its counts and keeps its first recorded_at, so the trend has one point per SBOM.

CREATE TABLE detect_coverage_scans (
  tenant_id    TEXT        NOT NULL,
  target_id    TEXT        NOT NULL,
  scan_id      TEXT        NOT NULL,
  recorded_at  TIMESTAMPTZ NOT NULL,
  total        INTEGER     NOT NULL CHECK (total >= 0),
  checked      INTEGER     NOT NULL CHECK (checked >= 0),
  PRIMARY KEY (tenant_id, target_id, scan_id)
);
CREATE INDEX detect_coverage_scans_latest_idx ON detect_coverage_scans (tenant_id, target_id, recorded_at DESC, scan_id DESC);

-- Per scan and ecosystem key (an Ecosystem, "pkg:<purl type>" or "cpe", as in CoverageSummary.byEcosystem).
CREATE TABLE detect_coverage_ecosystems (
  tenant_id  TEXT    NOT NULL,
  target_id  TEXT    NOT NULL,
  scan_id    TEXT    NOT NULL,
  ecosystem  TEXT    NOT NULL,
  total      INTEGER NOT NULL CHECK (total >= 0),
  checked    INTEGER NOT NULL CHECK (checked >= 0),
  PRIMARY KEY (tenant_id, target_id, scan_id, ecosystem),
  FOREIGN KEY (tenant_id, target_id, scan_id) REFERENCES detect_coverage_scans (tenant_id, target_id, scan_id) ON DELETE CASCADE
);

-- Per scan, gap kind, ecosystem key ('' = none) and file basename ('' = none):
-- entries = number of CoverageGap entries, components = sum of their counts.
CREATE TABLE detect_coverage_gaps (
  tenant_id   TEXT    NOT NULL,
  target_id   TEXT    NOT NULL,
  scan_id     TEXT    NOT NULL,
  kind        TEXT    NOT NULL,
  ecosystem   TEXT    NOT NULL DEFAULT '',
  basename    TEXT    NOT NULL DEFAULT '' CHECK (basename !~ '[/\\]' AND length(basename) <= 100),
  entries     INTEGER NOT NULL CHECK (entries >= 0),
  components  INTEGER NOT NULL CHECK (components >= 0),
  PRIMARY KEY (tenant_id, target_id, scan_id, kind, ecosystem, basename),
  FOREIGN KEY (tenant_id, target_id, scan_id) REFERENCES detect_coverage_scans (tenant_id, target_id, scan_id) ON DELETE CASCADE
);

ALTER TABLE detect_coverage_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE detect_coverage_scans FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON detect_coverage_scans
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE detect_coverage_ecosystems ENABLE ROW LEVEL SECURITY;
ALTER TABLE detect_coverage_ecosystems FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON detect_coverage_ecosystems
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

ALTER TABLE detect_coverage_gaps ENABLE ROW LEVEL SECURITY;
ALTER TABLE detect_coverage_gaps FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON detect_coverage_gaps
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- DELETE is for retention pruning and re-recording a scan.
GRANT SELECT, INSERT, UPDATE, DELETE ON detect_coverage_scans TO vc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON detect_coverage_ecosystems TO vc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON detect_coverage_gaps TO vc_app;

-- ---------------------------------------------------------------- cross-tenant view (platform admin)
-- The only cross-tenant read: gap kinds, ecosystem keys and basenames over the LATEST scan of every target, with the
-- number of tenants and targets they occur in. It never returns tenant ids, target ids or scan ids. Basenames seen
-- in fewer than `min_tenants` tenants are collapsed into '*' so a file name unique to one customer cannot leak.
-- It runs as vc_coverage_rollup (BYPASSRLS, SELECT on these three tables only); vc_app may only EXECUTE it.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vc_coverage_rollup') THEN
    CREATE ROLE vc_coverage_rollup NOLOGIN BYPASSRLS;
  END IF;
END $$;
GRANT USAGE ON SCHEMA public TO vc_coverage_rollup;
GRANT SELECT ON detect_coverage_scans, detect_coverage_gaps TO vc_coverage_rollup;

CREATE FUNCTION detect_coverage_gap_rollup(min_tenants INTEGER)
RETURNS TABLE (kind TEXT, ecosystem TEXT, basename TEXT, tenants BIGINT, targets BIGINT, entries BIGINT, components BIGINT)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
AS $$
  WITH latest AS (
    SELECT DISTINCT ON (s.tenant_id, s.target_id) s.tenant_id, s.target_id, s.scan_id
    FROM detect_coverage_scans s
    ORDER BY s.tenant_id, s.target_id, s.recorded_at DESC, s.scan_id DESC
  ), g AS (
    SELECT g.tenant_id, g.target_id, g.kind, g.ecosystem, g.basename, g.entries, g.components
    FROM detect_coverage_gaps g
    JOIN latest l ON l.tenant_id = g.tenant_id AND l.target_id = g.target_id AND l.scan_id = g.scan_id
  ), spread AS (
    SELECT g.kind, g.ecosystem, g.basename, count(DISTINCT g.tenant_id) AS n
    FROM g GROUP BY g.kind, g.ecosystem, g.basename
  ), safe AS (
    SELECT g.tenant_id, g.target_id, g.kind, g.ecosystem,
           CASE WHEN g.basename <> '' AND sp.n < GREATEST(min_tenants, 1) THEN '*' ELSE g.basename END AS basename,
           g.entries, g.components
    FROM g JOIN spread sp ON sp.kind = g.kind AND sp.ecosystem = g.ecosystem AND sp.basename = g.basename
  )
  SELECT safe.kind, safe.ecosystem, safe.basename,
         count(DISTINCT safe.tenant_id), count(DISTINCT (safe.tenant_id, safe.target_id)),
         sum(safe.entries)::BIGINT, sum(safe.components)::BIGINT
  FROM safe
  GROUP BY safe.kind, safe.ecosystem, safe.basename
$$;
ALTER FUNCTION detect_coverage_gap_rollup(INTEGER) OWNER TO vc_coverage_rollup;
REVOKE ALL ON FUNCTION detect_coverage_gap_rollup(INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION detect_coverage_gap_rollup(INTEGER) TO vc_app;
