-- contracts v0.8 (Wave 13): repo targets on any Git host. NULL provider = 'github' (every target before v0.8).
ALTER TABLE targets ADD COLUMN provider TEXT;
ALTER TABLE targets ADD COLUMN host TEXT;
ALTER TABLE targets ADD COLUMN connection_id TEXT;
