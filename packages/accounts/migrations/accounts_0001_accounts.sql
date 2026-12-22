-- WP-89 accounts and sign-in. Owned by packages/accounts (contracts TABLE_OWNERS).
--
-- users / identities / sessions are global (a person spans workspaces). They have no tenant_id, so no tenant RLS;
-- they are granted to vc_app and reached only through PgAccountsStore / PgSessionStore.
-- memberships / invites are tenant data: RLS by app.tenant_id. Two narrow extra keys let the service reach a
-- person's own rows across workspaces without an admin connection:
--   app.user_id    (transaction-local) -> that user's memberships ("my workspaces", erasure)
--   app.invite_id  (transaction-local) -> exactly one invite, for accepting it by id
--   app.email_hash (transaction-local) -> invites addressed to one email, for erasure
-- Email addresses are personal data: stored once in users.email (and, until accepted, in invites.email for people
-- who have no account yet). Everything else references users by id.

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  -- NULL once erased (GDPR). Lower-cased.
  email TEXT,
  email_hash TEXT,
  display_name TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  email_verified_at TIMESTAMPTZ,
  erased_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS users_verified_email ON users (email_hash) WHERE email_verified_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS identities (
  provider TEXT NOT NULL CHECK (provider IN ('github', 'gitlab', 'bitbucket', 'microsoft', 'google', 'email')),
  -- '' for the public cloud of the provider; the base URL for self-managed hosts.
  host TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  linked_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (provider, host, subject)
);
CREATE INDEX IF NOT EXISTS identities_user ON identities (user_id);

CREATE TABLE IF NOT EXISTS memberships (
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
  joined_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, user_id)
);
CREATE INDEX IF NOT EXISTS memberships_user ON memberships (user_id);

CREATE TABLE IF NOT EXISTS invites (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  -- NULL once accepted or erased.
  email TEXT,
  email_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'viewer')),
  invited_by TEXT NOT NULL,
  -- sha256 of the emailed invite token; NULL for invites created without one.
  token_hash TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  accepted_at TIMESTAMPTZ,
  accepted_by TEXT
);
CREATE INDEX IF NOT EXISTS invites_tenant ON invites (tenant_id, created_at);
CREATE INDEX IF NOT EXISTS invites_email ON invites (email_hash);

-- Sessions we issued (revocation list + rotating refresh tokens) and pending magic links.
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('session', 'magic-link')),
  user_id TEXT,
  tenant_id TEXT,
  -- session: sha256 of the refresh secret; magic-link: sha256 of the link secret. Never the secret itself.
  secret_hash TEXT NOT NULL,
  -- magic-link only, deleted when the link is used or expires (15 minutes).
  email TEXT,
  email_hash TEXT,
  return_to TEXT,
  issued_at TIMESTAMPTZ NOT NULL,
  -- session: access-token expiry; magic-link: link expiry.
  expires_at TIMESTAMPTZ NOT NULL,
  refresh_expires_at TIMESTAMPTZ,
  used_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  replaced_by TEXT
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions (user_id, tenant_id) WHERE kind = 'session';
CREATE INDEX IF NOT EXISTS sessions_email ON sessions (email_hash) WHERE kind = 'magic-link';

-- ---------------------------------------------------------------- RLS
ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON memberships
  USING (tenant_id = current_setting('app.tenant_id', true) OR user_id = current_setting('app.user_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true) OR user_id = current_setting('app.user_id', true));

ALTER TABLE invites ENABLE ROW LEVEL SECURITY;
ALTER TABLE invites FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON invites
  USING (tenant_id = current_setting('app.tenant_id', true) OR id = current_setting('app.invite_id', true) OR email_hash = current_setting('app.email_hash', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true) OR id = current_setting('app.invite_id', true) OR email_hash = current_setting('app.email_hash', true));

-- ---------------------------------------------------------------- grants
GRANT SELECT, INSERT, UPDATE, DELETE ON users TO vc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON identities TO vc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON memberships TO vc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON invites TO vc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON sessions TO vc_app;
