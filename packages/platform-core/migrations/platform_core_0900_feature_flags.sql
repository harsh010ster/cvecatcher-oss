-- WP-105 feature flags (contracts v0.10 FeatureFlags). Operator configuration, not tenant data: no RLS. The app role
-- reads every row (a workspace's effective flags need the global rows) and writes through PgFeatureFlags, which only the
-- platform-admin routes call.
--
-- feature_flags: one row per (scope, flag). tenant_id = '' is the GLOBAL value; any other value is a per-workspace
-- override (beta testers). No row = the built-in default from configuration.
-- feature_flag_changes: append-only history (who changed what and when). changed_by is a pseudonymous actor ref, never a
-- name or email. new_enabled NULL = a workspace override was cleared.
-- Flag keys are checked by shape, not by list, so a new flag in contracts needs no migration.

CREATE TABLE IF NOT EXISTS feature_flags (
  tenant_id  TEXT        NOT NULL DEFAULT '' CHECK (length(tenant_id) <= 128),
  flag       TEXT        NOT NULL CHECK (flag ~ '^[a-z][a-z0-9-]{0,63}$'),
  enabled    BOOLEAN     NOT NULL,
  updated_by TEXT        NOT NULL CHECK (updated_by <> '' AND length(updated_by) <= 256),
  updated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (tenant_id, flag)
);

CREATE TABLE IF NOT EXISTS feature_flag_changes (
  seq         BIGSERIAL   PRIMARY KEY,
  tenant_id   TEXT        NOT NULL DEFAULT '' CHECK (length(tenant_id) <= 128),
  flag        TEXT        NOT NULL CHECK (flag ~ '^[a-z][a-z0-9-]{0,63}$'),
  old_enabled BOOLEAN,
  new_enabled BOOLEAN,
  changed_by  TEXT        NOT NULL CHECK (changed_by <> '' AND length(changed_by) <= 256),
  changed_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS feature_flag_changes_flag_idx ON feature_flag_changes (flag, seq);

REVOKE ALL ON feature_flags, feature_flag_changes FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON feature_flags TO vc_app;
-- History is append-only for the app role.
GRANT SELECT, INSERT ON feature_flag_changes TO vc_app;
GRANT USAGE, SELECT ON SEQUENCE feature_flag_changes_seq_seq TO vc_app;
