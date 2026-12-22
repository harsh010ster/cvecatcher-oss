// WP-08 inventory: SBOM generation (cdxgen, syft), target/SBOM store, Dependency-Track client, InventoryActivities.
export * from './versions.js';
export * from './purl.js';
export * from './cyclonedx.js';
export * from './sources.js';
export * from './store.js';
export * from './dependency-track.js';
export * from './activities.js';
export * from './reconcile.js';
export * from './gradle.js';
export * from './vendored/index.js';
export * from './image-refs.js';
export * from './syft.js';
export * from './dependency-files.js';
export * from './delta.js';
export * from './delta-store.js';
export * from './upload/index.js';
// Gap closing (GitHub Actions, base images, vendored JavaScript) and "How to close it" fix hints.
export * from './actions.js';
export * from './images.js';
export * from './gap-fixes.js';
// Big repositories: test-fixture exclusion, stage budgets and package limit, scan progress and settings.
export * from './test-fixtures.js';
export * from './scan-limits.js';
export * from './scan-state.js';
export * from './scan-failure-causes.js'; // WP-141
export * from './repo-visibility.js';
// Silent-skip detector and gap size estimates.
export * from './silent-skip.js';
export * from './gap-estimates.js';
// Resolved inventory source (real resolver in a sandbox for builds without a lockfile; off by default, not wired).
export * from './resolved-source.js';
