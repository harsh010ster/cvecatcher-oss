-- WP-06: advisory plane store (public data: schema "advisory", no tenant_id, no RLS).
-- Mirrors packages/contracts/schema/schema.sql (advisory.* tables). Owner: packages/advisory-plane.
CREATE SCHEMA IF NOT EXISTS advisory;

CREATE TABLE advisory.advisories (
  id TEXT PRIMARY KEY,
  body JSONB NOT NULL,
  modified TIMESTAMPTZ NOT NULL,
  withdrawn TIMESTAMPTZ
);
CREATE INDEX advisories_modified ON advisory.advisories (modified);

CREATE TABLE advisory.aliases (
  alias TEXT PRIMARY KEY,
  advisory_id TEXT NOT NULL REFERENCES advisory.advisories(id)
);
-- Not in schema.sql: speeds up alias re-pointing when the canonical id changes.
CREATE INDEX aliases_advisory ON advisory.aliases (advisory_id);

CREATE TABLE advisory.affected_index (
  advisory_id TEXT NOT NULL REFERENCES advisory.advisories(id),
  ecosystem TEXT,
  package_name TEXT,
  cpe_vendor TEXT,
  cpe_product TEXT
);
CREATE INDEX affected_pkg ON advisory.affected_index (ecosystem, package_name);
CREATE INDEX affected_cpe ON advisory.affected_index (cpe_vendor, cpe_product);
-- Not in schema.sql: the index is rewritten per advisory on every upsert.
CREATE INDEX affected_advisory ON advisory.affected_index (advisory_id);

CREATE TABLE advisory.feed_cursors (
  source TEXT PRIMARY KEY,
  cursor TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

GRANT USAGE ON SCHEMA advisory TO vc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON advisory.advisories, advisory.aliases, advisory.affected_index, advisory.feed_cursors TO vc_app;
