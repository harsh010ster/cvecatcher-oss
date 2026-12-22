-- contracts v0.9: a removed repo or connection deactivates its targets (history kept). list() returns active targets only.
ALTER TABLE targets ADD COLUMN active BOOLEAN NOT NULL DEFAULT true;
