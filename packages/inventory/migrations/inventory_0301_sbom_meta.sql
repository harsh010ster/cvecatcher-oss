-- F1 (WP-66) + WP-73: what an SBOM knows beyond its components. Before this, the store dropped coverageGaps / gaps
-- (detect never saw the inventory's own gaps; alacritty and plausible got no coverage record) and the dependency
-- fingerprint (an unchanged dependency-file set was never recognised, so every run re-inventoried).
-- {"coverageGaps": string[], "gaps": CoverageGap[], "dependencyFingerprint": string}; NULL for rows stored before.
ALTER TABLE sboms ADD COLUMN meta JSONB;
