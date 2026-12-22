/**
 * VendoredLibrarySource: walks a checkout, reads only candidate files (version headers, README.chromium, .gitmodules)
 * and turns detected libraries into Asset{kind:'package', ecosystem:'generic', cpe, version, manifestPath}.
 *
 * Never executes anything from the repo. The only optional command is `git ls-files -s` (our own git, read-only) to
 * read submodule commits. Never logs file content or absolute paths.
 */
import { readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { assetId } from '@cvecatcher/contracts';
import type { Asset, CommandRunner, Logger, Sbom, TenantId } from '@cvecatcher/contracts';
import {
  candidateBasenames, detectLibraries, GITMODULES, isCandidate, parseGitlinks, parseGitmodules,
  type DetectedLibrary, type DetectInput, type SubmoduleDecl,
} from './detect.js';
import { canonicalRepoUrl, rulesByRepo, TEST_ONLY_NAMES, VENDORED_RULES, type VendoredRule } from './rules.js';
import { externalPinGaps, isPinCandidate, readExternalPins, type ExternalPin } from './pins.js';

// ------------------------------------------------------------------ filesystem port
export interface VendoredFs {
  /** All regular files under the root, repo-relative with "/" separators (no symlinks followed). */
  listFiles(): Promise<string[]>;
  readFile(path: string): Promise<string>;
  /** File size in bytes (used to skip huge files). */
  size(path: string): Promise<number>;
}

/** Directories never descended into. */
export const VENDORED_SKIP_DIRS: ReadonlySet<string> = new Set(['.git', 'node_modules', '.hg', '.svn']);

export function nodeVendoredFs(root: string, excluded: (rel: string) => boolean = () => false): VendoredFs {
  return {
    async listFiles() {
      const out: string[] = [];
      const walk = async (rel: string): Promise<void> => {
        let entries;
        try { entries = await readdir(rel ? join(root, rel) : root, { withFileTypes: true }); } catch { return; }
        for (const e of entries) {
          const p = rel ? `${rel}/${e.name}` : e.name;
          if (e.isDirectory()) {
            if (VENDORED_SKIP_DIRS.has(e.name) || excluded(`${p}/`) || excluded(p)) continue;
            await walk(p);
          } else if (e.isFile() && !excluded(p)) out.push(p);
        }
      };
      await walk('');
      return out.sort();
    },
    readFile: (p) => readFile(join(root, p), 'utf8'),
    size: async (p) => (await stat(join(root, p))).size,
  };
}

// ------------------------------------------------------------------ results
export interface SubmoduleRef extends SubmoduleDecl {
  /** Gitlink commit recorded in the superproject, when known. */
  commit?: string;
  /** Whether the submodule directory has files in the checkout. */
  checkedOut: boolean;
  /** Library detected inside it, if any. */
  library?: string;
}

export interface VendoredScanResult {
  assets: Asset[];
  libraries: DetectedLibrary[];
  submodules: SubmoduleRef[];
  /** Human-readable notes about what the detector could NOT identify (Sbom.coverageGaps). Sorted. */
  coverageGaps: string[];
  /** Dependencies pinned outside the repository (CMakePresets.json bundles, Flatpak modules); each is a gap. */
  externalPins?: ExternalPin[];
}

export interface VendoredScanInput {
  root: string;
  tenantId: TenantId;
  targetId: string;
  /** Same predicate CdxgenRepoSource uses for --exclude globs (repo-relative path). */
  excluded?: (rel: string) => boolean;
}

/** inventory port: identifies third-party C/C++ code copied into a checkout. */
export interface VendoredLibrarySource {
  scan(input: VendoredScanInput): Promise<VendoredScanResult>;
}

/** Directory names that conventionally hold copied third-party code. */
export const VENDOR_CONTAINERS: ReadonlySet<string> = new Set([
  'deps', 'third_party', 'third-party', 'thirdparty', '3rdparty', '3rd_party', 'vendor', 'vendored', 'external', 'externals', 'extern', 'subprojects',
]);
const C_SOURCE = /\.(c|cc|cpp|cxx|h|hh|hpp|hxx|inc|ipp|s|asm)$/i;
const DEV_SEGMENTS = new Set(['test', 'tests', 'testing', 'testdata', 'test-data', 'fixtures', 'examples', 'example', 'samples', 'benchmark', 'benchmarks', 'docs', 'doc']);

/** Development-only location: a test/fixture/example/docs segment in the library root. */
export function isDevelopmentPath(root: string): boolean {
  return root.split('/').some((s) => DEV_SEGMENTS.has(s.toLowerCase()));
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const dirOf = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/') + 1) : '');

/** CPE 2.3 formatted string for a detected library: update NA for plain releases (matching bug 4 canonical form). */
export function vendoredCpe(vendor: string, product: string, version: string | null): string {
  const q = (s: string) => s.replace(/[^A-Za-z0-9_.-]/g, (ch) => `\\${ch}`);
  if (version === null) return `cpe:2.3:a:${q(vendor)}:${q(product)}:*:*:*:*:*:*:*:*`;
  const plain = /^\d+(\.\d+)*[a-z]?$/i.test(version);
  return `cpe:2.3:a:${q(vendor)}:${q(product)}:${q(version)}:${plain ? '-' : '*'}:*:*:*:*:*:*`;
}

function encodePurlPart(s: string): string {
  return encodeURIComponent(s).replace(/%2F/gi, '/');
}

/** pkg:github/<owner>/<repo>@<version|revision> when the upstream is on GitHub, else pkg:generic/<name>@<...>. */
export function vendoredPurl(lib: DetectedLibrary): string {
  const ver = lib.version ?? lib.revision;
  const at = ver ? `@${encodeURIComponent(ver)}` : '';
  const gh = lib.repos.map((r) => /^https?:\/\/github\.com\/([^/\s]+)\/([^/\s#?]+?)(?:\.git)?\/?$/i.exec(r)).find((m) => m !== null);
  if (gh) return `pkg:github/${encodePurlPart(gh[1]!.toLowerCase())}/${encodePurlPart(gh[2]!.toLowerCase())}${at}`;
  return `pkg:generic/${encodePurlPart(lib.name)}${at}`;
}

/** Asset for a detected library. Pure. */
export function vendoredAsset(lib: DetectedLibrary, tenantId: TenantId, targetId: string): Asset {
  const primary = lib.cpes[0];
  const cpe = primary ? vendoredCpe(primary.vendor, primary.product, lib.version) : undefined;
  const purl = vendoredPurl(lib);
  const dev = lib.testOnly || isDevelopmentPath(lib.root);
  const asset: Asset = {
    id: assetId(tenantId, targetId, lib.evidence, cpe ?? purl),
    tenantId,
    kind: 'package',
    ecosystem: 'generic',
    purl,
    name: lib.name,
    version: lib.version ?? lib.revision ?? '',
    location: { targetId, manifestPath: lib.evidence, direct: true, ...(dev ? { scope: 'development' as const } : {}) },
  };
  if (cpe) asset.cpe = cpe;
  if (primary) { asset.vendor = primary.vendor; asset.product = primary.product; }
  if (lib.version === null) asset.versionStatus = 'unresolved';
  return asset;
}

/**
 * Unidentified vendored C/C++ directories: every <container>/<name>/ (at any depth, e.g. deps/x/ and
 * deps/v8/third_party/y/) that holds C/C++ files and has no detected library at or below it.
 */
export function unidentifiedVendorDirs(paths: readonly string[], libs: readonly DetectedLibrary[]): string[] {
  const dirs = new Set<string>();
  for (const p of paths) {
    if (!C_SOURCE.test(p)) continue;
    const segs = p.split('/');
    for (let i = 0; i < segs.length - 2; i++) {
      if (VENDOR_CONTAINERS.has(segs[i]!.toLowerCase())) dirs.add(`${segs.slice(0, i + 2).join('/')}/`);
    }
  }
  return [...dirs]
    .filter((d) => !isDevelopmentPath(d) && !TEST_ONLY_NAMES.has(d.slice(0, -1).split('/').pop()!.toLowerCase()))
    .filter((d) => !libs.some((l) => l.root.startsWith(d)))
    .sort(cmp);
}

export interface FsVendoredLibrarySourceDeps {
  /** Injected for tests; defaults to the real filesystem under input.root. */
  fs?: (root: string, excluded: (rel: string) => boolean) => VendoredFs;
  /** Optional: runs `git ls-files -s` to read submodule commits. Without it, commits are unknown. */
  runner?: CommandRunner;
  logger?: Logger;
  rules?: readonly VendoredRule[];
  /** Files larger than this are skipped (and reported). Default 32 MiB. */
  maxFileBytes?: number;
}

export class FsVendoredLibrarySource implements VendoredLibrarySource {
  constructor(private readonly deps: FsVendoredLibrarySourceDeps = {}) {}

  async scan(input: VendoredScanInput): Promise<VendoredScanResult> {
    const excluded = input.excluded ?? (() => false);
    const fs = (this.deps.fs ?? nodeVendoredFs)(input.root, excluded);
    const rules = this.deps.rules ?? VENDORED_RULES;
    const names = candidateBasenames(rules);
    const max = this.deps.maxFileBytes ?? 32 * 1024 * 1024;
    const gaps: string[] = [];

    const paths = (await fs.listFiles()).filter((p) => !excluded(p));
    const inputs: DetectInput[] = [];
    for (const p of paths) {
      // Pin manifests (CMakePresets.json, Flatpak) outside test/fixture/docs trees.
      if (!isCandidate(p, names) && !(isPinCandidate(p) && !isDevelopmentPath(dirOf(p)))) continue;
      try {
        if ((await fs.size(p)) > max) { gaps.push(`vendored: ${p} not read (larger than ${max} bytes)`); continue; }
        inputs.push({ path: p, content: await fs.readFile(p) });
      } catch (e) {
        this.deps.logger?.warn('vendored: candidate file unreadable', { file: p, error: e instanceof Error ? e.name : 'unknown' });
      }
    }
    const libraries = detectLibraries(inputs.filter((f) => !f.path.endsWith(GITMODULES) && isCandidate(f.path, names)), rules);
    const pinned = readExternalPins(inputs.filter((f) => isPinCandidate(f.path) && !isDevelopmentPath(dirOf(f.path))));
    gaps.push(...externalPinGaps(pinned));

    // submodules (.gitmodules at any depth) + gitlink commits
    const decls = inputs.filter((f) => f.path === GITMODULES || f.path.endsWith(`/${GITMODULES}`)).flatMap((f) => parseGitmodules(f.path, f.content));
    let gitlinks = new Map<string, string>();
    if (decls.length && this.deps.runner) {
      try {
        const res = await this.deps.runner.run({ bin: 'git', args: ['ls-files', '-s', '--', ...decls.map((d) => d.path)], cwd: input.root, timeoutMs: 60_000 });
        if (res.exitCode === 0) gitlinks = parseGitlinks(res.stdout);
      } catch { /* commits stay unknown */ }
    }
    const byRepo = rulesByRepo(rules);
    const submodules: SubmoduleRef[] = decls.map((d) => {
      const prefix = `${d.path}/`;
      const checkedOut = paths.some((p) => p.startsWith(prefix));
      const lib = libraries.find((l) => l.root.startsWith(prefix) || l.root === prefix);
      const commit = gitlinks.get(d.path);
      const ref: SubmoduleRef = { ...d, checkedOut, ...(commit ? { commit } : {}), ...(lib ? { library: lib.name } : {}) };
      if (!lib && !isDevelopmentPath(prefix)) {
        const known = byRepo.get(canonicalRepoUrl(d.url));
        gaps.push(
          `vendored: git submodule ${d.path} (${d.url}${commit ? ` @ ${commit.slice(0, 12)}` : ''}) not inventoried: ` +
          `${checkedOut ? 'no known version header' : 'not checked out'}${known ? ` (upstream of ${known.id}; match by commit with OSV GIT)` : ''}`,
        );
      }
      return ref;
    });

    for (const l of libraries) {
      if (l.version === null) {
        gaps.push(`vendored: ${l.name} at ${l.root || '/'} has no version${l.revision ? ` (revision ${l.revision.slice(0, 12)})` : ''}; not matched by version`);
      } else if (l.cpes.length === 0 && !l.testOnly) {
        gaps.push(`vendored: ${l.name} ${l.version} at ${l.root || '/'} has no CPE in NVD; only OSV GIT / GHSA can cover it`);
      }
    }
    for (const d of unidentifiedVendorDirs(paths, libraries)) {
      if (submodules.some((s) => `${s.path}/` === d)) continue;
      gaps.push(`vendored: ${d} contains C/C++ code that was not identified (no known version header)`);
    }

    const assets = libraries
      .filter((l) => l.version !== null || l.revision !== undefined)
      .map((l) => vendoredAsset(l, input.tenantId, input.targetId))
      .sort((a, b) => cmp(a.location.manifestPath ?? '', b.location.manifestPath ?? '') || cmp(a.name, b.name) || cmp(a.id, b.id));
    this.deps.logger?.info('vendored libraries detected', { libraries: libraries.length, assets: assets.length, submodules: submodules.length, coverage_gaps: gaps.length });
    return { assets, libraries, submodules, coverageGaps: [...new Set(gaps)].sort(cmp), ...(pinned.pins.length ? { externalPins: pinned.pins } : {}) };
  }
}

/**
 * Adds vendored assets to an SBOM (integration point for CdxgenRepoSource, after reconcile):
 *  - drops cdxgen `pkg:generic` components the detector also found (same name, case-insensitive), so the version and
 *    CPE come from the header, not from cdxgen's guess (dogfood: `llhttp@9.4.4`, `gtest`);
 *  - skips assets already present (same id);
 *  - appends the coverage gaps. Components stay sorted by id.
 */
export function mergeVendoredIntoSbom(sbom: Sbom, result: Pick<VendoredScanResult, 'assets' | 'coverageGaps'>): Sbom {
  const names = new Set(result.assets.map((a) => a.name.toLowerCase()));
  const kept = sbom.components.filter((c) => !(c.purl?.startsWith('pkg:generic/') && !c.cpe && names.has(c.name.toLowerCase())));
  const ids = new Set(kept.map((c) => c.id));
  const components = [...kept, ...result.assets.filter((a) => !ids.has(a.id))].sort((a, b) => cmp(a.id, b.id));
  const gaps = [...new Set([...(sbom.coverageGaps ?? []), ...result.coverageGaps])].sort(cmp);
  return { ...sbom, components, ...(gaps.length ? { coverageGaps: gaps } : {}) };
}
