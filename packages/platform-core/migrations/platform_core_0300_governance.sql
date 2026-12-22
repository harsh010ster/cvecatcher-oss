-- WP-03 governance: append-only hash-chained audit log and erasable personal references.
-- Tables mirror packages/contracts/schema/schema.sql (owner: packages/platform-core).

-- ---------------------------------------------------------------- audit_log
CREATE TABLE IF NOT EXISTS audit_log (
  tenant_id TEXT NOT NULL,
  seq BIGINT NOT NULL CHECK (seq > 0),
  at TIMESTAMPTZ NOT NULL,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('system','ai','human')),
  actor_ref TEXT NOT NULL,
  action TEXT NOT NULL,
  subject_type TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  data JSONB NOT NULL,
  prev_hash TEXT NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$'),
  hash TEXT NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
  PRIMARY KEY (tenant_id, seq)
);

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON audit_log
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- Append-only for the app role: no UPDATE, DELETE or TRUNCATE grants.
REVOKE ALL ON audit_log FROM PUBLIC;
REVOKE ALL ON audit_log FROM vc_app;
GRANT SELECT, INSERT ON audit_log TO vc_app;

-- Defence in depth: rows are immutable for every role (including the owner).
-- Retention purges (DELETE of whole, already-exported prefixes) are an admin task and stay possible.
CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_log is append-only';
END
$$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();

-- ---------------------------------------------------------------- personal_refs
-- external_id_ciphertext = Kms.encrypt(tenant, externalId, aad personal-ref), NULL after erasure.
-- lookup_hash = HMAC-SHA256(pepper, tenantId|provider|externalId), NULL after erasure.
CREATE TABLE IF NOT EXISTS personal_refs (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  provider TEXT NOT NULL CHECK (provider IN ('github','slack','email')),
  external_id_ciphertext BYTEA,
  lookup_hash TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  erased_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT personal_refs_erasure_complete CHECK (
    (erased_at IS NULL AND external_id_ciphertext IS NOT NULL AND lookup_hash IS NOT NULL)
    OR (erased_at IS NOT NULL AND external_id_ciphertext IS NULL AND lookup_hash IS NULL)
  )
);
CREATE UNIQUE INDEX IF NOT EXISTS personal_refs_lookup ON personal_refs (tenant_id, lookup_hash) WHERE lookup_hash IS NOT NULL;

ALTER TABLE personal_refs ENABLE ROW LEVEL SECURITY;
ALTER TABLE personal_refs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON personal_refs
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- The app role may create refs and erase them (column-limited UPDATE); never DELETE (the ref id is a tombstone).
REVOKE ALL ON personal_refs FROM PUBLIC;
REVOKE ALL ON personal_refs FROM vc_app;
GRANT SELECT, INSERT ON personal_refs TO vc_app;
GRANT UPDATE (external_id_ciphertext, lookup_hash, erased_at) ON personal_refs TO vc_app;
