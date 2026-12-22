-- WP-130 gap (c): index OSV GIT ranges by repository, so a component pinned to a commit (submodule, FetchContent,
-- vendored copy) finds the commit-based advisories of its upstream repository. Public data, no RLS (as 0100).
-- Not in contracts/schema/schema.sql yet: contract-change request in the WP-130 PR.
ALTER TABLE advisory.affected_index ADD COLUMN git_repo TEXT;
CREATE INDEX affected_git_repo ON advisory.affected_index (git_repo) WHERE git_repo IS NOT NULL;
