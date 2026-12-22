-- WP-13: AI verdict cache and AI call log (tenant data, RLS enforced).
-- Neither table ever stores prompt text, model input (source code) or raw model output text:
--   verdict_cache.value holds only the typed result (Verdict / ReleaseRisk),
--   ai_calls holds only hashes, ids and token counts (AiCallRecord).

CREATE TABLE IF NOT EXISTS verdict_cache (
  tenant_id  TEXT        NOT NULL,
  cache_key  TEXT        NOT NULL,
  value      JSONB       NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, cache_key)
);

ALTER TABLE verdict_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE verdict_cache FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON verdict_cache
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE ON verdict_cache TO vc_app;

CREATE TABLE IF NOT EXISTS ai_calls (
  id             BIGSERIAL   PRIMARY KEY,
  tenant_id      TEXT        NOT NULL,
  purpose        TEXT        NOT NULL CHECK (purpose IN ('reachability', 'release-risk', 'patch')),
  finding_id     TEXT,
  provider       TEXT        NOT NULL,
  model_id       TEXT        NOT NULL,
  prompt_version TEXT        NOT NULL,
  prompt_hash    TEXT        NOT NULL,
  input_hash     TEXT        NOT NULL,
  input_tokens   INTEGER     NOT NULL CHECK (input_tokens >= 0),
  output_tokens  INTEGER     NOT NULL CHECK (output_tokens >= 0),
  cache_hit      BOOLEAN     NOT NULL,
  at             TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ai_calls_tenant_at ON ai_calls (tenant_id, at);

ALTER TABLE ai_calls ENABLE ROW LEVEL SECURITY;
ALTER TABLE ai_calls FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON ai_calls
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
-- Append-only for the app role: the call log is an audit trail (retention runs as admin).
GRANT SELECT, INSERT ON ai_calls TO vc_app;
GRANT USAGE ON SEQUENCE ai_calls_id_seq TO vc_app;
