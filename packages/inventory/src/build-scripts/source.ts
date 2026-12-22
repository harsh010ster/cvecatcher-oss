/**
 * BuildScriptInstallSource reads build scripts (Dockerfiles, CMake, Meson wraps, Flatpak manifests) and git
 * submodule pointers and turns every pinned install into a component. Text files only, read in memory; nothing else.
 * Submodule commits come from the tree's gitlinks (`git ls-tree`), so no extra command runs.
 */
import { assetId, type Asset, type Logger, type TenantId } from '@cvecatcher/contracts';
import type { CodeTree } from '../vendored/code-tree.js';
import { sortComponents, type IdentifiedComponent } from '../vendored/components.js';
import { GITMODULES, parseGitmodules } from '../vendored/detect.js';
import { upstreamCpe } from '../vendored/fingerprint-source.js';
import { TEST_ONLY_NAMES } from '../vendored/rules.js';
import { gitRef, type BuildInstall, type BuildScriptReader } from './common.js';
import { CMAKE_READER } from './cmake.js';
import { DEPENDENCY_SCRIPT_READER } from './dependency-scripts.js';
import { DOCKERFILE_READER } from './dockerfile.js';
import { FLATPAK_READER, MESON_WRAP_READER } from './meson-flatpak.js';

export const DEFAULT_BUILD_SCRIPT_READERS: readonly BuildScriptReader[] = [DOCKERFILE_READER, CMAKE_READER, MESON_WRAP_READER, FLATPAK_READER, DEPENDENCY_SCRIPT_READER];

export interface BuildScriptScanInput {
  tree: CodeTree;
  tenantId: TenantId;
  targetId: string;
  options: { enabled: boolean; maxFileBytes?: number };
  /** Directories whose content another detector already identified (vendored header detection): no submodule component. */
  identifiedRoots?: readonly string[];
}

export interface BuildScriptScanResult {
  components: IdentifiedComponent[];
  installs: BuildInstall[];
  coverageGaps: string[];
  stats: { filesRead: number; bytesRead: number };
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const DEV = /(^|\/)(test|tests|testing|testdata|test-data|fixtures|examples?|samples?|benchmarks?|docs?)\//i;

/** Submodule installs: one per .gitmodules entry whose gitlink commit is known. */
export function submoduleInstalls(gitmodules: readonly { path: string; content: string }[], gitlinks: ReadonlyMap<string, string>): BuildInstall[] {
  const out: BuildInstall[] = [];
  for (const f of gitmodules) {
    for (const d of parseGitmodules(f.path, f.content)) {
      const commit = gitlinks.get(d.path);
      if (!commit) continue;
      const r = gitRef(d.url, commit, d.path.split('/').pop());
      out.push({
        file: d.declaredIn, line: 1, how: 'gitmodules', ecosystem: 'generic', name: r.name, version: r.version, certainty: 'exact',
        matchable: false, versionStatus: 'unresolved', purl: r.purl, ...(r.cpe ? { cpe: r.cpe } : {}), repo: r.repo ?? d.url, commit: commit.toLowerCase(),
      });
      // keep the submodule path as the location: it is where the code lives
      out[out.length - 1]!.file = `${d.path}/`;
    }
  }
  return out;
}

export function installComponent(i: BuildInstall, tenantId: TenantId, targetId: string): IdentifiedComponent {
  const cpe = i.cpe ? upstreamCpe(i.cpe, i.matchable ? i.version : null) : undefined;
  const scope = i.scope ?? (DEV.test(i.file) || TEST_ONLY_NAMES.has(i.name.toLowerCase()) ? 'development' : undefined);
  const asset: Asset = {
    id: assetId(tenantId, targetId, i.file, `${i.purl}#${i.how}:${i.line}`),
    tenantId,
    kind: 'package',
    ecosystem: i.ecosystem,
    purl: i.purl,
    name: i.name,
    version: i.version || i.commit || '',
    location: { targetId, manifestPath: i.file, direct: true, ...(scope ? { scope } : {}) },
  };
  if (cpe) { asset.cpe = cpe; asset.vendor = i.cpe!.vendor; asset.product = i.cpe!.product; }
  if (i.distro) asset.distro = { ...i.distro };
  if (i.versionStatus) asset.versionStatus = i.versionStatus;
  else if (!i.matchable) asset.versionStatus = 'unresolved';
  return {
    asset, certainty: i.certainty,
    evidence: [{ path: i.file, how: i.how, detail: `line ${i.line}` }],
    ...(i.commit ? { commit: i.commit } : {}), ...(i.repo ? { repo: i.repo } : {}),
  };
}

export class BuildScriptInstallSource {
  constructor(private readonly deps: { readers?: readonly BuildScriptReader[]; logger?: Logger } = {}) {}

  async scan(input: BuildScriptScanInput): Promise<BuildScriptScanResult> {
    const stats = { filesRead: 0, bytesRead: 0 };
    if (!input.options.enabled) return { components: [], installs: [], coverageGaps: [], stats };
    const readers = this.deps.readers ?? DEFAULT_BUILD_SCRIPT_READERS;
    const max = input.options.maxFileBytes ?? 2 * 1024 * 1024;
    const entries = await input.tree.list();
    const gitlinks = new Map(entries.filter((e) => e.gitlink && e.blobId).map((e) => [e.path, e.blobId!]));
    const installs: BuildInstall[] = [];
    const gaps: string[] = [];
    const gitmodules: { path: string; content: string }[] = [];
    const dec = new TextDecoder();
    for (const e of entries) {
      if (e.gitlink || e.size > max) continue;
      const isModules = e.path === GITMODULES || e.path.endsWith(`/${GITMODULES}`);
      const reader = readers.find((r) => r.accepts(e.path));
      if (!reader && !isModules) continue;
      let text: string;
      try { text = dec.decode(await input.tree.read(e.path)); } catch (err) {
        this.deps.logger?.warn('build-script: file unreadable', { file: e.path, error: err instanceof Error ? err.name : 'unknown' });
        continue;
      }
      stats.filesRead++;
      stats.bytesRead += e.size;
      if (isModules) { gitmodules.push({ path: e.path, content: text }); continue; }
      try {
        const r = reader!.read(e.path, text);
        installs.push(...r.installs);
        gaps.push(...r.gaps);
      } catch (err) {
        gaps.push(`build-script: ${e.path} could not be parsed (${err instanceof Error ? err.name : 'error'})`);
      }
    }
    const identified = input.identifiedRoots ?? [];
    installs.push(...submoduleInstalls(gitmodules, gitlinks).filter((i) => !identified.some((r) => r.startsWith(i.file) || i.file.startsWith(r))));
    const components = installs.map((i) => installComponent(i, input.tenantId, input.targetId));
    const seen = new Set<string>();
    const unique = components.filter((c) => (seen.has(c.asset.id) ? false : (seen.add(c.asset.id), true)));
    this.deps.logger?.info('build-script installs detected', { files_read: stats.filesRead, installs: installs.length, components: unique.length });
    return { components: sortComponents(unique), installs, coverageGaps: [...new Set(gaps)].sort(cmp), stats };
  }
}
