-- WP-121: targets.ref_route becomes HMAC-SHA256(routing key, lower(ref)), computed by the app (platform-core
-- kms/route-key.ts); ref_route_version names the routing-key version. NULL = not keyed yet: the old sha256(lower(ref))
-- digest, or no digest at all (a workspace without KMS). rehashRepoRoutes (store.ts) moves rows to the current version.
-- Webhook routing reads the column through git_repo_route_hashed (platform_core_0920, owned by vc_git_router).
ALTER TABLE targets ADD COLUMN IF NOT EXISTS ref_route_version INTEGER;
-- Rehash scan: repo targets not on the current routing-key version.
CREATE INDEX IF NOT EXISTS targets_ref_route_version_idx ON targets (tenant_id, ref_route_version) WHERE kind = 'repo';
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'vc_git_router') THEN
    GRANT SELECT (ref_route_version) ON public.targets TO vc_git_router;
  END IF;
END $$;
