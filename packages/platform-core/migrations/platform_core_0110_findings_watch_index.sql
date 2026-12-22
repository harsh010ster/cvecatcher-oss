-- WP-77 (watch packages, not findings): FindingRepository.watchedPackages / findWatchingPage look findings up by
-- (tenant, state, ecosystem, package name). Same text as FINDINGS_WATCH_INDEX_SQL in src/store/findings.ts.
CREATE INDEX IF NOT EXISTS findings_watch ON findings (tenant_id, state, (body->'asset'->>'ecosystem'), (body->'asset'->>'name'));
