// Public exports of this package.
export * from './npm/index.js';
export * from './pypi/index.js';
export * from './maven/index.js';
export * from './go/index.js';
export * from './oci/index.js';
export * from './cargo/index.js';
export * from './rubygems/index.js';
export * from './composer/index.js';
export * from './hex/index.js';
export * from './nuget/index.js';
// Wave 5 (WP-49..52).
export * from './hackage/index.js';
export * from './cran/index.js';
export * from './pub/index.js';
export * from './swift/index.js';
// Wave 6: one place that builds every adapter (CLI + worker).
export * from './stack.js';
export * from './actions/index.js';
