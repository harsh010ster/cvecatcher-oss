-- contracts v0.13 (pricing 2026-12-02): a repository's visibility, so private and public repositories count against
-- their own plan limits (Free: 5 private, 20 public). NULL = unknown: counted as private until a lookup succeeds (the
-- hosted worker asks the Git host on the next scheduled rescan; GitHub webhooks update it on publicized/privatized).
ALTER TABLE targets ADD COLUMN private BOOLEAN;

-- Backfill what the stored row already tells: an anonymous https URL (generic, a clone URL, no deploy key) is public;
-- a deploy key, or an upload (generic without a clone URL), is private. Connection repos stay NULL until looked up.
UPDATE targets SET private = false WHERE kind = 'repo' AND provider = 'generic' AND host IS NOT NULL AND connection_id IS NULL AND private IS NULL;
UPDATE targets SET private = true WHERE kind = 'repo' AND provider = 'generic' AND (host IS NULL OR connection_id IS NOT NULL) AND private IS NULL;
