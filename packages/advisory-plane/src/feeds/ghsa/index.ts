// GitHub Security Advisories feed. See ./README.md.
export { GhsaFeed, GhsaRateLimitError, GHSA_API_URL, GHSA_API_VERSION, parseLinkHeader, parseGhsaCursor, encodeGhsaCompositeCursor, decodeGhsaCompositeCursor, ghsaDateBound, githubErrorMessage } from './feed.js';
export type { GhsaFeedOptions } from './feed.js';
export { mapGhsaAdvisory, mapGhsaVulnerability, mapGhsaEcosystem, packagePurl, GHSA_ECOSYSTEMS } from './map.js';
export type { GhsaAdvisory, GhsaVulnerability, GhsaCvss } from './map.js';
export { convertGhsaRange } from './range.js';
export type { ConvertedRange } from './range.js';
