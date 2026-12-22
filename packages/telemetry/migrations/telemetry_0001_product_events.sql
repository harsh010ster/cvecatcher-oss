-- WP-106: product usage events, in-product feedback and the per-workspace opt-out. Owned by packages/telemetry.
-- Pseudonymous by construction: tenant id and an HMAC actor (never a user id, name or email). Props are enumerations,
-- counts and durations only (validated in packages/telemetry/src/schema.ts before insert).
-- Retention (PgTelemetryStore.prune, run daily by the worker): events and feedback 13 months, feedback text 180 days.
-- Cross-workspace insights read through db.admin() and only ever return aggregates of >= 3 workspaces.

CREATE TABLE IF NOT EXISTS product_events (
  id BIGSERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  name TEXT NOT NULL CHECK (name ~ '^[a-z][a-z_]{1,39}$'),
  actor TEXT CHECK (actor ~ '^[a-f0-9]{32}$'),
  at TIMESTAMPTZ NOT NULL,
  props JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(props) = 'object'),
  received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS product_events_at ON product_events (at);
CREATE INDEX IF NOT EXISTS product_events_tenant_name ON product_events (tenant_id, name, at);

ALTER TABLE product_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE product_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON product_events
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON product_events FROM PUBLIC;
-- Append-only for the app role: retention and erasure are admin tasks.
GRANT SELECT, INSERT ON product_events TO vc_app;
GRANT USAGE, SELECT ON SEQUENCE product_events_id_seq TO vc_app;

CREATE TABLE IF NOT EXISTS product_feedback (
  id BIGSERIAL PRIMARY KEY,
  tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  actor TEXT NOT NULL CHECK (actor ~ '^[a-f0-9]{32}$'),
  kind TEXT NOT NULL CHECK (kind IN ('finding-wrong', 'thumbs', 'comment')),
  advisory_id TEXT CHECK (advisory_id ~ '^[A-Za-z][A-Za-z0-9._:-]{2,63}$'),
  ecosystem TEXT CHECK (ecosystem ~ '^[a-z]{2,16}$'),
  reason TEXT CHECK (reason IN ('not-used', 'wrong-version', 'already-fixed', 'not-exploitable', 'other')),
  rating SMALLINT CHECK (rating IN (1, -1)),
  text TEXT CHECK (char_length(text) <= 280),
  at TIMESTAMPTZ NOT NULL,
  CHECK (kind <> 'finding-wrong' OR (advisory_id IS NOT NULL AND reason IS NOT NULL)),
  CHECK (kind <> 'thumbs' OR rating IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS product_feedback_at ON product_feedback (at);
CREATE INDEX IF NOT EXISTS product_feedback_advisory ON product_feedback (advisory_id) WHERE advisory_id IS NOT NULL;

ALTER TABLE product_feedback ENABLE ROW LEVEL SECURITY;
ALTER TABLE product_feedback FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON product_feedback
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON product_feedback FROM PUBLIC;
GRANT SELECT, INSERT ON product_feedback TO vc_app;
GRANT USAGE, SELECT ON SEQUENCE product_feedback_id_seq TO vc_app;

-- Per-workspace opt-out. A row with opted_out = true means: record nothing for this workspace.
-- TODO(contract-change): add telemetry_settings to contracts TABLE_OWNERS ('packages/telemetry').
CREATE TABLE IF NOT EXISTS telemetry_settings (
  tenant_id TEXT PRIMARY KEY CHECK (tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  opted_out BOOLEAN NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL
);
ALTER TABLE telemetry_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE telemetry_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON telemetry_settings
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON telemetry_settings FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON telemetry_settings TO vc_app;
