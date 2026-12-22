-- WP-08 inventory: targets and their SBOMs. Tenant data: RLS (FORCE) on tenant_id, grants to vc_app.

CREATE TABLE targets (
  tenant_id        TEXT        NOT NULL,
  id               TEXT        NOT NULL,
  kind             TEXT        NOT NULL CHECK (kind IN ('repo', 'image', 'cmdb')),
  ref              TEXT        NOT NULL,
  default_branch   TEXT,
  internet_facing  BOOLEAN     NOT NULL DEFAULT false,
  environment      TEXT        NOT NULL CHECK (environment IN ('prod', 'staging', 'dev')),
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX targets_kind_ref_idx ON targets (tenant_id, kind, ref);

ALTER TABLE targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE targets FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON targets
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON targets TO vc_app;

CREATE TABLE sboms (
  tenant_id          TEXT        NOT NULL,
  id                 TEXT        NOT NULL,
  target_id          TEXT        NOT NULL,
  format             TEXT        NOT NULL CHECK (format IN ('cyclonedx-1.6')),
  generated_at       TIMESTAMPTZ NOT NULL,
  generator_name     TEXT        NOT NULL,
  generator_version  TEXT        NOT NULL,
  source_revision    TEXT        NOT NULL,
  component_hash     TEXT        NOT NULL,
  component_count    INTEGER     NOT NULL,
  components         JSONB       NOT NULL,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, target_id) REFERENCES targets (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX sboms_target_latest_idx ON sboms (tenant_id, target_id, generated_at DESC, id DESC);

ALTER TABLE sboms ENABLE ROW LEVEL SECURITY;
ALTER TABLE sboms FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON sboms
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON sboms TO vc_app;
