-- cvecatcher canonical schema (contracts v0.2).
-- Each owning package copies its tables into its own migrations/<pkg>_NNNN_*.sql. Do not add tables here without a contract-change issue.
-- Conventions:
--   * Every tenant-scoped table has tenant_id TEXT NOT NULL and RLS:
--       ALTER TABLE t ENABLE ROW LEVEL SECURITY; ALTER TABLE t FORCE ROW LEVEL SECURITY;
--       CREATE POLICY tenant_isolation ON t USING (tenant_id = current_setting('app.tenant_id', true))
--         WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
--   * Sessions set: SELECT set_config('app.tenant_id', $1, true) inside each transaction.
--   * Advisory-plane tables are PUBLIC data: no tenant_id, no RLS, separate schema "advisory".
--   * JSONB columns mirror the TypeScript contract types named in comments.

CREATE SCHEMA IF NOT EXISTS advisory;

-- ============ owner: packages/platform-core (WP-01 tenancy / store) ============
CREATE TABLE tenants (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  region TEXT NOT NULL CHECK (region IN ('eu','us')),
  ai_provider TEXT NOT NULL DEFAULT 'disabled',
  ai_token_budget INTEGER NOT NULL DEFAULT 0,
  retention JSONB NOT NULL,                     -- RetentionPolicy
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);  -- not RLS'd: only the admin role reads it

CREATE TABLE entitlements (
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  product TEXT NOT NULL CHECK (product IN ('detect','watch','fix','comply','vendor')),
  expires_at TIMESTAMPTZ,
  trial BOOLEAN NOT NULL DEFAULT false,
  PRIMARY KEY (tenant_id, product)
);

CREATE TABLE findings (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  advisory_id TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  team_id TEXT NOT NULL,
  state TEXT NOT NULL,
  priority_score INTEGER NOT NULL,
  priority_tier TEXT NOT NULL,
  body JSONB NOT NULL,                          -- Finding (full document)
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX findings_state ON findings (tenant_id, state);
CREATE INDEX findings_team ON findings (tenant_id, team_id, state);

CREATE TABLE notification_refs (
  tenant_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  ref JSONB NOT NULL,                           -- MessageRef
  PRIMARY KEY (tenant_id, finding_id, provider)
);

-- ============ owner: packages/platform-core (WP-02 kms / secrets) ============
CREATE TABLE tenant_keys (
  tenant_id TEXT PRIMARY KEY,
  kms_key_ref TEXT NOT NULL,                    -- KMS key id/arn; local dev: wrapped key material
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE tenant_secrets (
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  ciphertext BYTEA NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, name)
);

-- ============ owner: packages/platform-core (WP-03 audit / personal data) ============
-- Authoritative DDL: packages/platform-core/migrations/platform_core_0300_*.sql (adds RLS, grants, append-only trigger).
CREATE TABLE audit_log (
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
);  -- app role: SELECT + INSERT only; a trigger rejects UPDATE (append-only)

CREATE TABLE personal_refs (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  provider TEXT NOT NULL CHECK (provider IN ('github','slack','email')),
  external_id_ciphertext BYTEA,                 -- Kms.encrypt(aad "personal-ref"); NULL after erasure
  lookup_hash TEXT,                             -- HMAC-SHA256(pepper, tenantId|provider|externalId); pepper injected, not the tenant key; NULL after erasure
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  erased_at TIMESTAMPTZ,
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT personal_refs_erasure_complete CHECK (
    (erased_at IS NULL AND external_id_ciphertext IS NOT NULL AND lookup_hash IS NOT NULL)
    OR (erased_at IS NOT NULL AND external_id_ciphertext IS NULL AND lookup_hash IS NULL)
  )
);
CREATE UNIQUE INDEX personal_refs_lookup ON personal_refs (tenant_id, lookup_hash) WHERE lookup_hash IS NOT NULL;
-- app role: SELECT, INSERT, and UPDATE only on (external_id_ciphertext, lookup_hash, erased_at) for erasure

-- ============ owner: packages/advisory-plane (WP-04..06) ============
CREATE TABLE advisory.advisories (
  id TEXT PRIMARY KEY,
  body JSONB NOT NULL,                          -- Advisory
  modified TIMESTAMPTZ NOT NULL,
  withdrawn TIMESTAMPTZ
);
CREATE INDEX advisories_modified ON advisory.advisories (modified);
CREATE TABLE advisory.aliases (
  alias TEXT PRIMARY KEY,
  advisory_id TEXT NOT NULL REFERENCES advisory.advisories(id)
);
CREATE TABLE advisory.affected_index (
  advisory_id TEXT NOT NULL REFERENCES advisory.advisories(id),
  ecosystem TEXT,
  package_name TEXT,
  cpe_vendor TEXT,
  cpe_product TEXT
);
CREATE INDEX affected_pkg ON advisory.affected_index (ecosystem, package_name);
CREATE INDEX affected_cpe ON advisory.affected_index (cpe_vendor, cpe_product);
CREATE TABLE advisory.feed_cursors (
  source TEXT PRIMARY KEY,
  cursor TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============ owner: packages/inventory (WP-08) ============
CREATE TABLE targets (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  body JSONB NOT NULL,                          -- Target
  PRIMARY KEY (tenant_id, id)
);
CREATE TABLE sboms (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  source_revision TEXT NOT NULL,
  generated_at TIMESTAMPTZ NOT NULL,
  body JSONB NOT NULL,                          -- Sbom (encrypted at rest by the storage layer)
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX sboms_target ON sboms (tenant_id, target_id, generated_at DESC);

-- ============ owner: packages/ai (WP-13) ============
CREATE TABLE verdict_cache (
  tenant_id TEXT NOT NULL,
  key TEXT NOT NULL,
  value JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, key)
);
CREATE TABLE ai_calls (
  tenant_id TEXT NOT NULL,
  at TIMESTAMPTZ NOT NULL,
  body JSONB NOT NULL                           -- AiCallRecord (no prompt text)
);
CREATE INDEX ai_calls_month ON ai_calls (tenant_id, at);

-- ============ owner: packages/ownership (WP-14) ============
CREATE TABLE teams (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  body JSONB NOT NULL,                          -- Team
  is_default BOOLEAN NOT NULL DEFAULT false,
  PRIMARY KEY (tenant_id, id)
);
