// Hex (Elixir/Erlang) adapter. See ./README.md.
export { HexAdapter, HEX_API, type HexAdapterOptions, type HexPackageJson } from './adapter.js';
export {
  parseHexManifest, parseMixProject, parseMixLock, parseMixExs, mixLockCoverageGaps, PUBLIC_HEX_REPO,
  type HexManifestDeclaration, type MixDep, type MixLockDependency, type MixLockEntry,
} from './manifest.js';
export { parseTerm, TermParser, TermSyntaxError, type Term } from './terms.js';
