-- WP-121: webhook routing by repository matches a KEYED digest. targets.ref_route used to be sha256(lower(ref)), which
-- anyone holding a database copy could recompute for a guessed repository name. Writers now store
--   ref_route         = HMAC-SHA256(routing key, lower(ref))        computed in the app (kms/route-key.ts), never in SQL
--   ref_route_version = the routing-key version                       (inventory_0920 adds the column)
-- The routing key is wrapped by the KMS master key in tenant_keys (reserved scope `platform:repo-route`); the database
-- never sees it unwrapped, and these functions never see a repository name.
--
-- git_repo_route_hashed(provider, host, routes) returns tenant id and target id of every ACTIVE repo target with that
-- exact provider (NULL = github), host ('' = public cloud) and a keyed ref_route equal to one of `routes` (the digests of
-- the current and previous key version, at most 4). Same owner (vc_git_router), SECURITY DEFINER, ids only, and grants
-- as git_repo_route. The old git_repo_route(provider, host, repo) keeps working for rows the rehash job has not reached
-- (sha256 or plaintext ref); inventory_0990_drop_plaintext drops it once git_repo_route_pending(NULL) reports zero.
--
-- `targets` belongs to inventory, whose migrations run after these: plpgsql resolves the table and columns at call time.

CREATE OR REPLACE FUNCTION git_repo_route_hashed(p_provider TEXT, p_host TEXT, p_routes BYTEA[])
RETURNS TABLE (tenant_id TEXT, target_id TEXT)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp
AS $$
BEGIN
  IF p_provider IS NULL OR p_routes IS NULL OR cardinality(p_routes) = 0 OR cardinality(p_routes) > 4
     OR length(coalesce(p_host, '')) > 2048
     OR EXISTS (SELECT 1 FROM unnest(p_routes) r WHERE r IS NULL OR length(r) <> 32) THEN
    RETURN;
  END IF;
  RETURN QUERY
    SELECT t.tenant_id, t.id
    FROM public.targets t
    WHERE t.kind = 'repo'
      AND t.active
      AND t.ref_route_version IS NOT NULL
      AND t.ref_route = ANY (p_routes)
      AND coalesce(t.provider, 'github') = p_provider
      AND rtrim(lower(coalesce(t.host, '')), '/') = rtrim(lower(coalesce(p_host, '')), '/')
    ORDER BY t.tenant_id, t.id
    LIMIT 1000;
END
$$;
ALTER FUNCTION git_repo_route_hashed(TEXT, TEXT, BYTEA[]) OWNER TO vc_git_router;
REVOKE ALL ON FUNCTION git_repo_route_hashed(TEXT, TEXT, BYTEA[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION git_repo_route_hashed(TEXT, TEXT, BYTEA[]) TO vc_app;

-- Repo targets (any workspace, active or not) whose route is not keyed with routing-key version >= p_version; with
-- p_version NULL, those not keyed at all (old sha256 or no route). A count only: the gate for rotating the routing key
-- again and for the drop migration.
CREATE OR REPLACE FUNCTION git_repo_route_pending(p_version INTEGER)
RETURNS BIGINT
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp
AS $$
BEGIN
  RETURN (SELECT count(*) FROM public.targets t
          WHERE t.kind = 'repo' AND (t.ref_route_version IS NULL OR (p_version IS NOT NULL AND t.ref_route_version < p_version)));
END
$$;
ALTER FUNCTION git_repo_route_pending(INTEGER) OWNER TO vc_git_router;
REVOKE ALL ON FUNCTION git_repo_route_pending(INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION git_repo_route_pending(INTEGER) TO vc_app;
