// Vendor CSAF feed (AdvisoryFeed key "vendor-csaf"). See README.md in this directory.
export { CsafFeed, decodeCsafCursor, parseChangesCsv, type CsafFeedOptions } from './feed.js';
export { mapCsafDocument, CsafDocumentError, type CsafMapOptions, type CsafMapResult } from './mapping.js';
export { DEFAULT_CSAF_PROVIDERS, type CsafProviderConfig } from './providers.js';
export type { CsafDocument, CsafProviderMetadata, RolieFeed } from './types.js';
