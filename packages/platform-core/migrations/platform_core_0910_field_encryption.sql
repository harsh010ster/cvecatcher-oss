-- WP-119: customer-confidential columns encrypted with the workspace's own data key (kms/field-cipher.ts).
-- Rollout: ciphertext columns are added NEXT to the plaintext ones. Stores write ciphertext (and NULL the plaintext)
-- whenever a KMS is configured, read both forms, and the backfill job (backfillPlatformCoreFields) encrypts old rows in
-- batches of 500. platform_core_0990_drop_plaintext drops the plaintext columns once the backfill reports zero left.
--
-- findings: body -> body_enc (AES-256-GCM, AAD = tenant|findings|body|id). The lookups that read inside body move to:
--   ecosystem                (plaintext: an ecosystem name such as "npm" identifies no customer)
--   package_hmac             blind index of ecosystem + package name   (findWatching, watchedPackages)
--   target_ref_hmac          blind index of the repository ref         (findByRemediation)
--   remediation_branch_hmac  blind index of the fix branch             (findByRemediation)
--   remediation_id_hmac      blind index of the pull request id        (findByRemediation)
-- Blind index = HMAC-SHA256 under a per-workspace key derived from the workspace's data key.
ALTER TABLE findings ALTER COLUMN body DROP NOT NULL;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS body_enc BYTEA;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS enc_key_version INTEGER;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS ecosystem TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS package_hmac BYTEA;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS target_ref_hmac BYTEA;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS remediation_branch_hmac BYTEA;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS remediation_id_hmac BYTEA;
ALTER TABLE findings ADD CONSTRAINT findings_body_one_form CHECK ((body IS NULL) <> (body_enc IS NULL)) NOT VALID;
CREATE INDEX IF NOT EXISTS findings_watch_enc ON findings (tenant_id, state, ecosystem, package_hmac) WHERE package_hmac IS NOT NULL;
CREATE INDEX IF NOT EXISTS findings_target_ref_hmac ON findings (tenant_id, target_ref_hmac) WHERE target_ref_hmac IS NOT NULL;
-- Backfill and re-encryption scans.
CREATE INDEX IF NOT EXISTS findings_plaintext ON findings (tenant_id, id) WHERE body IS NOT NULL;
CREATE INDEX IF NOT EXISTS findings_enc_key_version ON findings (tenant_id, enc_key_version) WHERE enc_key_version IS NOT NULL;

-- finding_suppressions: reason (free text written by a person) -> reason_enc.
ALTER TABLE finding_suppressions ALTER COLUMN reason DROP NOT NULL;
ALTER TABLE finding_suppressions ADD COLUMN IF NOT EXISTS reason_enc BYTEA;
ALTER TABLE finding_suppressions ADD COLUMN IF NOT EXISTS enc_key_version INTEGER;
ALTER TABLE finding_suppressions ADD CONSTRAINT finding_suppressions_reason_one_form CHECK ((reason IS NULL) <> (reason_enc IS NULL)) NOT VALID;
CREATE INDEX IF NOT EXISTS finding_suppressions_plaintext ON finding_suppressions (tenant_id, id) WHERE reason IS NOT NULL;

-- Webhook routing by repository (WP-101) is the one cross-workspace lookup of targets.ref, so a per-workspace blind
-- index cannot serve it. inventory_0900 adds targets.ref_route = sha256(lower(ref)) for repo targets (unkeyed: see
-- docs/trust/encryption.md for what that does and does not protect); the function matches it, and still matches the
-- plaintext ref of rows the backfill has not reached yet. Same signature, owner and grants as platform_core_0800.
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
      AND (t.ref_route = sha256(convert_to(lower(p_repo), 'UTF8')) OR (t.ref IS NOT NULL AND lower(t.ref) = lower(p_repo)))
    ORDER BY t.tenant_id, t.id
    LIMIT 1000;
END
$$;
ALTER FUNCTION git_repo_route(TEXT, TEXT, TEXT) OWNER TO vc_git_router;
REVOKE ALL ON FUNCTION git_repo_route(TEXT, TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION git_repo_route(TEXT, TEXT, TEXT) TO vc_app;
