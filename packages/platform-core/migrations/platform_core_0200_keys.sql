-- WP-02: per-tenant envelope encryption keys and encrypted secrets.
-- No foreign key to tenants: keys may be provisioned before the tenant row (and WP-01 owns tenants).

-- One row per (tenant, key version). wrapped_key is the tenant data key encrypted by the master key
-- (local AES-256-GCM or AWS KMS). Plaintext data keys are never stored. Append-only for the app role.
CREATE TABLE IF NOT EXISTS tenant_keys (
  tenant_id   TEXT        NOT NULL CHECK (tenant_id <> ''),
  key_version INTEGER     NOT NULL CHECK (key_version > 0),
  provider    TEXT        NOT NULL CHECK (provider IN ('local', 'aws-kms')),
  key_ref     TEXT        NOT NULL,
  wrapped_key BYTEA       NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, key_version)
);
ALTER TABLE tenant_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_keys
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT ON tenant_keys TO vc_app;

-- Secrets (GitHub App installation, Slack token, BYO AI key). ciphertext = Kms.encrypt(tenant, value, 'secret:<name>').
CREATE TABLE IF NOT EXISTS tenant_secrets (
  tenant_id  TEXT        NOT NULL CHECK (tenant_id <> ''),
  name       TEXT        NOT NULL CHECK (name <> ''),
  ciphertext BYTEA       NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, name)
);
ALTER TABLE tenant_secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_secrets FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenant_secrets
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_secrets TO vc_app;
