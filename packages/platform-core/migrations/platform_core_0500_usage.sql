-- WP-78 cost metering: daily usage aggregates per (tenant, product, kind, label).
-- Counters only: labels are low-cardinality identifiers (activity names, host classes, model families), never URLs,
-- paths, package or repository names. Platform-wide usage is stored under the pseudo-tenant 'platform'.

CREATE TABLE IF NOT EXISTS usage_daily (
  tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  day DATE NOT NULL,
  product TEXT NOT NULL CHECK (product IN ('detect','watch','fix','comply','vendor','platform')),
  kind TEXT NOT NULL CHECK (kind IN ('temporal_action','http_request','ai_tokens','cpu_ms','bytes_fetched')),
  label TEXT NOT NULL CHECK (label ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$'),
  amount DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (amount >= 0),
  events BIGINT NOT NULL DEFAULT 0 CHECK (events >= 0),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, day, product, kind, label)
);
CREATE INDEX IF NOT EXISTS usage_daily_day ON usage_daily (day);

ALTER TABLE usage_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage_daily FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON usage_daily
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- Upsert-only for the app role (no DELETE: retention is an admin task).
REVOKE ALL ON usage_daily FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON usage_daily TO vc_app;
