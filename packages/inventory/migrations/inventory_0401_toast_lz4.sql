-- WP-82: lz4 TOAST compression for the large JSONB / array columns (PostgreSQL 14+ built with lz4). Faster than the
-- default pglz for both compression and decompression, and it compresses the repetitive SBOM JSON at least as well.
-- Only values written from now on use lz4; existing values stay pglz until rewritten (no table rewrite here).
-- A no-op, not a failure, where lz4 is unavailable (PGlite, servers built without lz4, PostgreSQL 13 and older).
-- Verify: SELECT pg_column_compression(components), count(*) FROM sboms GROUP BY 1;
--         (NULL = stored inline or uncompressed; pglz / lz4 = compressed TOAST value)
DO $$
DECLARE
  col TEXT;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_settings WHERE name = 'default_toast_compression' AND 'lz4' = ANY (enumvals)) THEN
    RAISE NOTICE 'inventory_0401: lz4 TOAST compression not available on this server; keeping the default';
    RETURN;
  END IF;
  FOREACH col IN ARRAY ARRAY['sboms.components', 'sboms.components_delta', 'sboms.package_keys',
                             'inventory_deltas.added', 'inventory_deltas.removed', 'inventory_deltas.changed'] LOOP
    EXECUTE format('ALTER TABLE %I ALTER COLUMN %I SET COMPRESSION lz4', split_part(col, '.', 1), split_part(col, '.', 2));
  END LOOP;
EXCEPTION WHEN OTHERS THEN
  RAISE NOTICE 'inventory_0401: lz4 TOAST compression not applied (%)', SQLERRM;
END $$;
