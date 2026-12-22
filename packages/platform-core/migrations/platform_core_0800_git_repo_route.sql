-- WP-101: webhook routing by repository, for connections whose provider account is a PERSON (OAuth / personal token
-- listing "every repo I can read" on GitLab, Gitea, Bitbucket). Those connections are stored per user, so any number of
-- workspaces can connect the same host; a host webhook then names the repository, not one of our accounts.
--
-- git_repo_route(provider, host, repo) is the only cross-tenant read of `targets`: it returns tenant id and target id of
-- every ACTIVE repo target with that exact provider (NULL = github), host ('' = the provider's public cloud) and ref
-- (case-insensitive), and nothing else. It runs as vc_git_router (BYPASSRLS, created by platform_core_0600, SELECT on the
-- key columns only); vc_app may only EXECUTE it.
--
-- `targets` belongs to the inventory package, whose migrations run AFTER platform_core's. plpgsql resolves the table at
-- call time, so the function can be created here; the column grant (and the lookup index) is applied by the DO block
-- below when the table already exists (every database upgraded from an earlier release), and otherwise by
-- `ensureRepoRouteAccess(db)` (platform-core git/connection-store.ts) after all migrations ran.
-- TODO(integrator): an `inventory_0700_*` migration with the same DO block makes fresh databases need no extra call.

CREATE OR REPLACE FUNCTION git_repo_route(p_provider TEXT, p_host TEXT, p_repo TEXT)
RETURNS TABLE (tenant_id TEXT, target_id TEXT)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp
AS $$
BEGIN
  IF p_provider IS NULL OR p_repo IS NULL OR p_repo = '' OR length(p_repo) > 512 OR length(coalesce(p_host, '')) > 2048 THEN
    RETURN;
  END IF;
  RETURN QUERY
    SELECT t.tenant_id, t.id
    FROM public.targets t
    WHERE t.kind = 'repo'
      AND t.active
      AND coalesce(t.provider, 'github') = p_provider
      AND rtrim(lower(coalesce(t.host, '')), '/') = rtrim(lower(coalesce(p_host, '')), '/')
      AND lower(t.ref) = lower(p_repo)
    ORDER BY t.tenant_id, t.id
    LIMIT 1000;
END
$$;
ALTER FUNCTION git_repo_route(TEXT, TEXT, TEXT) OWNER TO vc_git_router;
REVOKE ALL ON FUNCTION git_repo_route(TEXT, TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION git_repo_route(TEXT, TEXT, TEXT) TO vc_app;

DO $$ BEGIN
  IF to_regclass('public.targets') IS NOT NULL THEN
    GRANT SELECT (tenant_id, id, kind, ref, provider, host, active) ON public.targets TO vc_git_router;
    CREATE INDEX IF NOT EXISTS targets_repo_route_idx ON public.targets (lower(ref)) WHERE kind = 'repo' AND active;
  END IF;
END $$;
