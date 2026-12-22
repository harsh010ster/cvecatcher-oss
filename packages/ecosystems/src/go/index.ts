// Go modules ecosystem adapter. See ./README.md.
export {
  GoAdapter, GO_PROXY, GO_STDLIB, GO_ZERO_PSEUDO_VERSION, escapeModulePath, goModLines, isGoPrerelease, isLocalReplaceTarget, isToolOnlyModule, parseGoMod, parseRetractions,
} from './adapter.js';
export type { GoAdapterOptions, GoModLine } from './adapter.js';
