/**
 * One entry point for "code without a package manager": source fingerprints, committed binaries and
 * build-script installs over one CodeTree, merged into an SBOM. Opt-in per workspace (`CodeScanSettings`), because it
 * reads beyond dependency files. See README.md "Privacy design".
 *
 * Integrator wiring (sources.ts, after the vendored scan):
 *   const code = await scanCodeWithoutManifests({ root: checkout.path, runner, tenantId, targetId, excluded,
 *     settings: workspace.codeScan, headerLibraries: vendored.libraries, unidentifiedDirs, index: await bundledFingerprintIndex().load() });
 *   out = mergeIdentifiedIntoSbom(out, code.components, code.coverageGaps);
 */
import { fileURLToPath } from 'node:url';
import type { CommandRunner, HttpClient, Logger, TenantId } from '@cvecatcher/contracts';
import { BinaryInventorySource } from '../binaries/source.js';
import { GitBundleFetcher, resolvePinnedBundles, type BundleFetcher } from '../build-scripts/bundles.js';
import { BuildScriptInstallSource } from '../build-scripts/source.js';
import type { ExternalPin } from './pins.js';
import { fsCodeTree, gitCodeTree, type CodeTree } from './code-tree.js';
import { sortComponents, type IdentifiedComponent } from './components.js';
import type { DetectedLibrary } from './detect.js';
import { CompiledFingerprintIndex, type FingerprintIndex } from './fingerprint.js';
import { CodeFingerprintSource, FileFingerprintIndexSource, OsvDetermineVersionClient, type FingerprintScanStats } from './fingerprint-source.js';

/** Workspace settings. Everything off by default. */
export interface CodeScanSettings {
  /** Opt-in: fingerprint vendored C/C++ sources, read committed binaries and build scripts. */
  enabled: boolean;
  /** Per-detector switches (default: all on when enabled). */
  fingerprints?: boolean;
  binaries?: boolean;
  buildScripts?: boolean;
  /** Allow sending file hashes (never content) to OSV determineversion for directories our index cannot identify. */
  publicHashLookup?: boolean;
  /**
   * Allow fetching the public repository of a prebuilt bundle pinned in the repo (CMakePresets.json -> GitHub release)
   * at the pinned tag, to read its build scripts. Tells that host which bundle is used, hence opt-in.
   */
  resolvePinnedBundles?: boolean;
}

export const DEFAULT_CODE_SCAN_SETTINGS: CodeScanSettings = { enabled: false };

export interface CodeScanInput {
  root: string;
  tenantId: TenantId;
  targetId: string;
  settings: CodeScanSettings;
  /** Git checkout: blob ids from `git ls-tree` (no file read for fingerprints). Without it: filesystem walk. */
  runner?: CommandRunner;
  /** Injected tree (tests, uploads); wins over root/runner. */
  tree?: CodeTree;
  excluded?: (rel: string) => boolean;
  index?: FingerprintIndex | CompiledFingerprintIndex;
  headerLibraries?: readonly DetectedLibrary[];
  unidentifiedDirs?: readonly string[];
  /** Required for publicHashLookup. */
  http?: HttpClient;
  /** WP-60 pins (FsVendoredLibrarySource result `externalPins`), for resolvePinnedBundles. */
  externalPins?: readonly ExternalPin[];
  /** Bundle fetcher; default a GitBundleFetcher in `workDir` (needs runner). */
  bundleFetcher?: BundleFetcher;
  workDir?: string;
  logger?: Logger;
}

export interface CodeScanStats {
  fingerprint: FingerprintScanStats;
  binaries: { candidates: number; filesRead: number; bytesRead: number };
  buildScripts: { filesRead: number; bytesRead: number };
}

export interface CodeScanResult {
  components: IdentifiedComponent[];
  coverageGaps: string[];
  stats: CodeScanStats;
  /** Pins resolved into components: drop their WP-60 gaps with `dropResolvedPinGaps`. */
  resolvedPins: ExternalPin[];
}

/** Removes the WP-60 "prebuilt bundle ... not inventoried" gap of every resolved pin. */
export function dropResolvedPinGaps(gaps: readonly string[], resolved: readonly ExternalPin[]): string[] {
  const prefixes = resolved.map((p) => `vendored: prebuilt bundle ${p.name} ${p.version} pinned in ${p.manifestPath} `);
  return gaps.filter((g) => !prefixes.some((p) => g.startsWith(p)));
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export async function scanCodeWithoutManifests(input: CodeScanInput): Promise<CodeScanResult> {
  const s = input.settings;
  const stats: CodeScanStats = {
    fingerprint: { candidates: 0, fromGit: 0, filesRead: 0, bytesRead: 0, hashesSentPublic: 0 },
    binaries: { candidates: 0, filesRead: 0, bytesRead: 0 },
    buildScripts: { filesRead: 0, bytesRead: 0 },
  };
  if (!s.enabled) return { components: [], coverageGaps: [], stats, resolvedPins: [] };
  const tree = input.tree ?? (input.runner ? gitCodeTree(input.root, input.runner, input.excluded) : fsCodeTree(input.root, input.excluded));
  // list once, reuse for all detectors
  const listed = await tree.list();
  const cached: CodeTree = { list: async () => listed, read: (p) => tree.read(p) };
  const components: IdentifiedComponent[] = [];
  const gaps: string[] = [];
  const base = { tree: cached, tenantId: input.tenantId, targetId: input.targetId };

  if (s.fingerprints !== false) {
    if (!input.index) gaps.push('fingerprint: no fingerprint index available; vendored sources were identified by version headers only');
    else {
      const fp = new CodeFingerprintSource({
        index: input.index,
        ...(input.logger ? { logger: input.logger } : {}),
        ...(s.publicHashLookup && input.http ? { determineVersion: new OsvDetermineVersionClient(input.http) } : {}),
      });
      const r = await fp.scan({ ...base, options: { enabled: true, publicHashLookup: s.publicHashLookup === true }, headerLibraries: input.headerLibraries ?? [], unidentifiedDirs: input.unidentifiedDirs ?? [] });
      components.push(...r.components);
      gaps.push(...r.coverageGaps);
      stats.fingerprint = r.stats;
    }
  }
  if (s.binaries !== false) {
    const r = await new BinaryInventorySource(input.logger ? { logger: input.logger } : {}).scan({ ...base, options: { enabled: true } });
    components.push(...r.components);
    gaps.push(...r.coverageGaps);
    stats.binaries = r.stats;
  }
  if (s.buildScripts !== false) {
    const identifiedRoots = [...(input.headerLibraries ?? []).map((l) => l.root), ...components.map((c) => c.asset.location.manifestPath ?? '').filter((p) => p.endsWith('/'))].filter((r) => r !== '');
    const r = await new BuildScriptInstallSource(input.logger ? { logger: input.logger } : {}).scan({ ...base, options: { enabled: true }, identifiedRoots });
    components.push(...r.components);
    gaps.push(...r.coverageGaps);
    stats.buildScripts = r.stats;
  }
  const resolvedPins: ExternalPin[] = [];
  if (s.resolvePinnedBundles && input.externalPins?.length) {
    const own = !input.bundleFetcher && input.runner && input.workDir ? new GitBundleFetcher(input.runner, input.workDir) : undefined;
    const fetcher = input.bundleFetcher ?? own;
    if (!fetcher) gaps.push('build-script: pinned bundles were not resolved (no fetcher configured)');
    else {
      try {
        const r = await resolvePinnedBundles(input.externalPins, fetcher, { tenantId: input.tenantId, targetId: input.targetId, ...(input.logger ? { logger: input.logger } : {}) });
        components.push(...r.components);
        gaps.push(...r.coverageGaps);
        resolvedPins.push(...r.resolved);
      } finally {
        await own?.close();
      }
    }
  }
  return { components: sortComponents(components), coverageGaps: [...new Set(gaps)].sort(cmp), stats, resolvedPins };
}

/** The production index shipped with this package (built by tools/fingerprint-index). */
export const BUNDLED_FINGERPRINT_INDEX_PATH = fileURLToPath(new URL('./data/fingerprints.json.gz', import.meta.url));

export function bundledFingerprintIndex(): FileFingerprintIndexSource {
  return new FileFingerprintIndexSource(BUNDLED_FINGERPRINT_INDEX_PATH);
}
