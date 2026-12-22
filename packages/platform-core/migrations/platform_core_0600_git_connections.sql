-- WP-90 Git host connections (contracts v0.8 GitConnection). Tenant data: RLS (ENABLE + FORCE) on tenant_id.
-- The credential itself is never stored here: secret_ref names a tenant_secrets entry (KMS-encrypted).
-- host = '' for the provider's public cloud (so the unique key works); otherwise the normalised base URL.

CREATE TABLE IF NOT EXISTS git_connections (
  tenant_id  TEXT        NOT NULL CHECK (tenant_id <> ''),
  id         TEXT        NOT NULL CHECK (id ~ '^gc_[A-Za-z0-9_-]{8,64}$'),
  provider   TEXT        NOT NULL CHECK (provider IN ('github','gitlab','bitbucket','azure-devops','gitea','generic')),
  host       TEXT        NOT NULL DEFAULT '' CHECK (length(host) <= 2048),
  auth       TEXT        NOT NULL CHECK (auth IN ('app','oauth','token','deploy-key')),
  account    TEXT        NOT NULL CHECK (length(account) BETWEEN 1 AND 512),
  secret_ref TEXT        NOT NULL CHECK (secret_ref <> '' AND length(secret_ref) <= 256),
  created_at TIMESTAMPTZ NOT NULL,
  created_by TEXT        NOT NULL CHECK (created_by <> ''),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, provider, host, account)
);
CREATE INDEX IF NOT EXISTS git_connections_route_idx ON git_connections (provider, host, account);

ALTER TABLE git_connections ENABLE ROW LEVEL SECURITY;
ALTER TABLE git_connections FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON git_connections
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON git_connections FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON git_connections TO vc_app;

-- ---------------------------------------------------------------- webhook routing (cross-tenant, ids only)
-- A host webhook names the provider account (installation, group, workspace) but not our tenant. This function is the
-- only cross-tenant read: it returns tenant id and connection id for one exact (provider, host, account), nothing
-- else, and nothing when more than one workspace connected the same account (the caller cannot tell them apart).
-- It runs as vc_git_router (BYPASSRLS, SELECT on the five key columns only); vc_app may only EXECUTE it.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vc_git_router') THEN
    CREATE ROLE vc_git_router NOLOGIN BYPASSRLS;
  END IF;
END $$;
GRANT USAGE ON SCHEMA public TO vc_git_router;
GRANT SELECT (tenant_id, id, provider, host, account) ON git_connections TO vc_git_router;

CREATE OR REPLACE FUNCTION git_connection_route(p_provider TEXT, p_account TEXT, p_host TEXT)
RETURNS TABLE (tenant_id TEXT, connection_id TEXT)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp
AS $$
  WITH hits AS (
    SELECT c.tenant_id, c.id FROM public.git_connections c
    WHERE c.provider = p_provider AND c.account = p_account AND c.host = coalesce(p_host, '')
    LIMIT 2
  )
  SELECT h.tenant_id, h.id FROM hits h WHERE (SELECT count(*) FROM hits) = 1
$$;
ALTER FUNCTION git_connection_route(TEXT, TEXT, TEXT) OWNER TO vc_git_router;
REVOKE ALL ON FUNCTION git_connection_route(TEXT, TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION git_connection_route(TEXT, TEXT, TEXT) TO vc_app;
