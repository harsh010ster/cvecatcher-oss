// Vendored/bundled C/C++ libraries (deps/, third_party/, vendor/, submodules) -> CPE assets.
// Not re-exported from packages/inventory/src/index.ts (shared barrel); import from './vendored/index.js' until the
// integrator adds `export * from './vendored/index.js'` there.
export * from './rules.js';
export * from './detect.js';
export * from './source.js';
export * from './advisories.js';
export * from './pins.js';
export * from './javascript.js';
// Code without a package manager (source fingerprints, committed binaries, build-script installs).
export * from './components.js';
export * from './code-tree.js';
export * from './fingerprint.js';
export * from './fingerprint-source.js';
export * from './code-scan.js';
export * from '../binaries/index.js';
export * from '../build-scripts/index.js';
