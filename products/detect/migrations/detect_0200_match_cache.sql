-- WP-83: cross-tenant match cache (public data: schema "advisory", no tenant column, no RLS).
-- One row per MATCH IDENTITY (the asset fields the candidate lookup and the matcher read: ecosystem, name, version,
-- purl, CPE, distro), keyed by sha256 of that identity: no package name, asset id, target, path or tenant is stored.
-- The value is derived only from public advisory data. A row is valid only at its advisory_revision (the advisory
-- plane's head cursor when it was computed); any advisory write moves the head, so every older row is a miss.
CREATE SCHEMA IF NOT EXISTS advisory;

CREATE TABLE IF NOT EXISTS advisory.match_cache (
  key               TEXT   PRIMARY KEY CHECK (key ~ '^[0-9a-f]{64}$'),
  advisory_revision TEXT   NOT NULL,
  advisory_ids      TEXT[] NOT NULL,
  range_hash        TEXT   NOT NULL,
  hits              JSONB  NOT NULL
);
CREATE INDEX IF NOT EXISTS match_cache_revision ON advisory.match_cache (advisory_revision);

GRANT USAGE ON SCHEMA advisory TO vc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON advisory.match_cache TO vc_app;
