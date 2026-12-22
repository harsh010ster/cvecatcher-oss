-- WP-101 (contract request 2): on a fresh database platform_core_0800 runs before `targets` exists, so the grant for
-- webhook routing by repository (git_repo_route, owned by vc_git_router) and its index live here. Idempotent; same SQL
-- as REPO_ROUTE_ACCESS_SQL in packages/platform-core/src/git/connection-store.ts.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vc_git_router') THEN
    GRANT SELECT (tenant_id, id, kind, ref, provider, host, active) ON public.targets TO vc_git_router;
  END IF;
END $$;
CREATE INDEX IF NOT EXISTS targets_repo_route_idx ON public.targets (lower(ref)) WHERE kind = 'repo' AND active;
