-- WP-78 shared persistent registry cache: PUBLIC registry metadata (npm, PyPI, Maven Central, crates.io, ...)
-- shared across all tenants. No tenant data: requests with credentials are never stored here, and no row carries a
-- tenant id. Like the advisory plane, it lives in its own schema and is accessed through db.withPublic().

CREATE SCHEMA IF NOT EXISTS registry;
GRANT USAGE ON SCHEMA registry TO vc_app;

CREATE TABLE IF NOT EXISTS registry.http_cache (
  -- sha256(canonicalJson({ url, accept })).
  key TEXT PRIMARY KEY CHECK (key ~ '^[0-9a-f]{64}$'),
  url TEXT NOT NULL,
  host TEXT NOT NULL,
  status INTEGER NOT NULL,
  -- Selected response headers only (content-type, etag, last-modified).
  headers JSONB NOT NULL DEFAULT '{}'::jsonb,
  -- gzip of the response body.
  body BYTEA NOT NULL,
  body_bytes INTEGER NOT NULL CHECK (body_bytes >= 0),
  stored_bytes INTEGER NOT NULL CHECK (stored_bytes >= 0),
  content_hash TEXT NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
  etag TEXT,
  last_modified TEXT,
  -- Last time the content was fetched or revalidated (200 or 304).
  fetched_at TIMESTAMPTZ NOT NULL,
  -- Last time the content (status or body hash) changed: "changed since" for package-watch.
  changed_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  last_used TIMESTAMPTZ NOT NULL,
  hits BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS http_cache_last_used ON registry.http_cache (last_used);
CREATE INDEX IF NOT EXISTS http_cache_expires ON registry.http_cache (expires_at);

REVOKE ALL ON registry.http_cache FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON registry.http_cache TO vc_app;
