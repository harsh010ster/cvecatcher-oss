/**
 * Manifest reconciliation (dogfood finding, contracts v0.3).
 *
 * cdxgen runs with --no-install-deps (never execute customer build scripts), so for some ecosystems its versions are
 * unreliable: Go `replace` directives are ignored, Maven properties / dependencyManagement / gradle.lockfile are not
 * resolved, and identical components from different manifests are merged into one (breaking per-team routing).
 * Our own manifest parsers (packages/ecosystems, injected here as ManifestSource) read the files directly and are
 * authoritative for the versions they can resolve. This step:
 *   - corrects an asset's version when the manifest resolves a different one   (change: "corrected")
 *   - upgrades a range/unresolved asset when the manifest resolves an exact one (change: "resolved")
 *   - attributes a path-less asset to the manifest that declares it           (change: "attributed")
 *   - adds assets the SBOM lacks for a manifest (merged duplicates, lockfiles) (change: "added")
 * Lockfile sources (npm/yarn/bun/pnpm and uv/poetry/pdm/Pipfile lockfiles) are authoritative for the
 * assets of their lockfile (and the sibling manifest a tool may have attributed them to, e.g. uv.lock packages that
 * cdxgen reports on pyproject.toml): each asset is matched by name AND version and takes the parser's
 * manifest path (per workspace member), direct flag and usage scope.
 * Finally, assets whose manifest lives in a tools/, test/, docs/, testdata/ or fixtures/ tree are development-only.
 * A manifest that cannot be read (parse error, too large) never fails the scan: it becomes a named coverage gap
 * (WP-42; before, it was only logged, and the CLI logger discards logs).
 * Pure apart from file reads; output is sorted and deterministic.
 */
import { readFileSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { readdir, readFile, stat } from 'node:fs/promises';
import { isAbsolute, join, relative, sep } from 'node:path';
import {
  assetId, ECOSYSTEM_INFO, ECOSYSTEMS, normalizeEcosystemName, normalizeEcosystemVersion, purlTypeOf,
  type Asset, type AssetLocation, type Ecosystem, type EcosystemInfo, type ManifestDeclaration, type Sbom,
} from '@cvecatcher/contracts';
import type { WhereToFixReaders } from './where-to-fix.js';

type Scope = NonNullable<AssetLocation['scope']>;

/**
 * What lockfile parsers know beyond ManifestDeclaration. TODO(contract-change): `scope` and `nonRegistry` are
 * requested on ManifestDeclaration (WP-31 PR); until then they are read defensively from the parser's objects.
 */
export interface ReconcileDeclaration extends ManifestDeclaration {
  scope?: Scope;
  nonRegistry?: boolean;
}

/** Read-only, repo-relative access to sibling files for lockfile parsers (workspace package.json, pyproject.toml). */
export interface ManifestFiles {
  read(relPath: string): string | undefined;
  listDirs(relDir: string): string[];
  /** Regular files of a directory (NuGet project files next to packages.lock.json); optional for callers. */
  listFiles?(relDir: string): string[];
}

export interface ManifestSource {
  ecosystem: Ecosystem;
  /** True for repo-relative paths this source parses (e.g. go.mod, pom.xml, gradle.lockfile). */
  matches(relPath: string): boolean;
  parse(relPath: string, content: string, files?: ManifestFiles): ManifestDeclaration[];
  /** Binary lockfiles (bun.lockb): parsed from bytes; a UTF-8 decode would corrupt them. */
  parseBinary?(relPath: string, content: Uint8Array, files?: ManifestFiles): ManifestDeclaration[];
  /** What this manifest declares that can never be matched (e.g. Hex git dependencies): reported as coverage gaps. */
  gaps?(relPath: string, content: string): string[];
  /** The parser's `direct` flag is authoritative for this manifest's assets (compiled requirements `# via`). */
  authoritativeDirect?: boolean;
  /**
   * Only mark already-present assets (same name AND version, same manifest) as direct; never correct, attribute
   * or add. For lockfiles that hold several versions of one package (npm/pnpm), where a version "correction"
   * would be wrong, and whose versions cdxgen already reads accurately.
   */
  directOnly?: boolean;
  /**
   * The parser lists EVERY package of the lockfile with its manifest path (per workspace member), direct
   * flag and scope. Assets of this lockfile (and of `covers`) are matched by name + version and take those values;
   * assets the parser does not list are not direct.
   */
  lockfile?: {
    /** Sibling manifests whose assets belong to this lockfile (e.g. dir/pyproject.toml for dir/uv.lock). */
    covers?(relPath: string): string[];
    /** Correct a version when the lockfile holds exactly one version of that name (PyPI). Never for npm. */
    correctVersions?: boolean;
    /** Add declared packages the SBOM lacks (PyPI). npm presence is left to cdxgen (aliases, patches). */
    addMissing?: boolean;
  };
  /** Manifest lines and dependency chains for this ecosystem (applyWhereToFix); never used by reconcile. */
  whereToFix?: WhereToFixReaders;
}

export interface ReconcileChange {
  kind: 'corrected' | 'resolved' | 'attributed' | 'added' | 'direct';
  ecosystem: Ecosystem;
  name: string;
  manifestPath: string;
  from?: string;
  to: string;
}

export interface ReconcileOptions {
  root: string;
  sources: readonly ManifestSource[];
  /** Directory names never descended into. */
  skipDirs?: ReadonlySet<string>;
  /** Repo-relative path predicate for exclusions (same intent as cdxgen --exclude). */
  excluded?: (relPath: string) => boolean;
  maxFileBytes?: number;
  /** Errors from one manifest never fail the scan; they are reported here AND as Sbom.coverageGaps. */
  onError?: (relPath: string, error: unknown) => void;
  /** Called before the first and after each manifest (read or failed): `done` of `total` files. */
  onManifest?: (done: number, total: number) => void;
}

/** A manifest reconcile could not read; also listed in Sbom.coverageGaps. */
export interface ReconcileFailure {
  relPath: string;
  /** Short, path-free description, e.g. "ManifestParseError: invalid YAML: Source contains multiple documents". */
  reason: string;
}

/**
 * Directory names never descended into. `build` is NOT skipped: in Go it is source (grafana pkg/build/wire),
 * and a fresh checkout does not contain build output anyway.
 */
export const DEFAULT_SKIP_DIRS: ReadonlySet<string> = new Set(['node_modules', '.git', 'vendor', 'dist', 'target', '.venv', 'venv', '__pycache__', '.gradle', '.idea', '.turbo']);

/** First line of an error, without the checkout path, at most 160 characters. Never the file content beyond that. */
export function describeManifestError(e: unknown, root?: string): string {
  const name = e instanceof Error ? e.name : 'Error';
  let msg = e instanceof Error ? e.message : typeof e === 'string' ? e : '';
  msg = (msg.split(/\r?\n/)[0] ?? '').trim();
  if (root) msg = msg.replaceAll(root, '<checkout>');
  msg = msg.replace(/https?:\/\/[^\s:@/]+:[^\s@/]+@/g, 'https://[REDACTED]@');
  const text = msg && msg !== name ? `${name}: ${msg}` : name;
  return text.length > 160 ? `${text.slice(0, 157)}...` : text;
}

/** The coverage-gap line for a manifest reconcile could not read. */
export function reconcileFailureGap(f: ReconcileFailure): string {
  return `${f.relPath}: could not be read (${f.reason}); versions, direct and dev flags from this file are missing`;
}

// Name/version comparison and purl types come from the ecosystem table (contracts v0.5).
const normName = normalizeEcosystemName;
const normVer = normalizeEcosystemVersion;

export function purlFor(eco: Ecosystem, name: string, version: string): string | undefined {
  const type = purlTypeOf(eco);
  if (!type) return undefined;
  const enc = (s: string) => encodeURIComponent(s).replace(/%2F/g, '/');
  if (eco === 'maven') {
    const [g, a] = name.split(':');
    return g && a ? `pkg:maven/${enc(g)}/${enc(a)}@${enc(version)}` : undefined;
  }
  if (eco === 'npm' && name.startsWith('@')) return `pkg:npm/${encodeURIComponent(name.split('/')[0]!)}/${enc(name.split('/').slice(1).join('/'))}@${enc(version)}`;
  return `pkg:${type}/${enc(eco === 'pypi' ? normName(eco, name) : name)}@${enc(version)}`;
}

export async function findManifests(o: ReconcileOptions): Promise<{ relPath: string; source: ManifestSource }[]> {
  const skip = o.skipDirs ?? DEFAULT_SKIP_DIRS;
  const out: { relPath: string; source: ManifestSource }[] = [];
  const walk = async (dir: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const full = join(dir, e.name);
      const rel = relative(o.root, full).split(sep).join('/');
      if (o.excluded?.(rel)) continue;
      if (e.isDirectory()) {
        if (!skip.has(e.name) && !e.name.startsWith('.cvecatcher')) await walk(full);
      } else if (e.isFile()) {
        const source = o.sources.find((s) => s.matches(rel));
        if (source) out.push({ relPath: rel, source });
      }
    }
  };
  await walk(o.root);
  return out;
}

/**
 * Sibling-file access confined to the checkout: lockfiles are untrusted input, so a workspace path such as
 * "../../etc" or a symlink pointing outside the repository reads as missing.
 */
export function repoFiles(root: string, maxFileBytes = 20 * 1024 * 1024): ManifestFiles {
  let realRoot: string;
  try {
    realRoot = realpathSync(root);
  } catch {
    realRoot = root;
  }
  const inside = (rel: string): string | undefined => {
    if (!rel || isAbsolute(rel) || rel.split(/[\\/]/).includes('..')) return rel === '' ? realRoot : undefined;
    try {
      const real = realpathSync(join(realRoot, rel));
      return real === realRoot || real.startsWith(realRoot + sep) ? real : undefined;
    } catch {
      return undefined;
    }
  };
  return {
    read(rel) {
      const p = rel ? inside(rel) : undefined;
      if (!p) return undefined;
      try {
        const st = statSync(p);
        return st.isFile() && st.size <= maxFileBytes ? readFileSync(p, 'utf8') : undefined;
      } catch {
        return undefined;
      }
    },
    listDirs(rel) {
      const p = inside(rel);
      if (!p) return [];
      try {
        return readdirSync(p, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name).sort(cmp);
      } catch {
        return [];
      }
    },
    listFiles(rel) {
      const p = inside(rel);
      if (!p) return [];
      try {
        return readdirSync(p, { withFileTypes: true }).filter((e) => e.isFile()).map((e) => e.name).sort(cmp);
      } catch {
        return [];
      }
    },
  };
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const SCOPE_RANK: Record<Scope, number> = { runtime: 4, optional: 3, build: 2, development: 1 };
/** Two occurrences merged into one asset: the stronger scope wins; unknown counts as runtime. */
function mergeScope(a: Scope | undefined, b: Scope | undefined): Scope | undefined {
  if (a === undefined || b === undefined) return undefined;
  return SCOPE_RANK[a] >= SCOPE_RANK[b] ? a : b;
}
function declScope(d: ManifestDeclaration): Scope | undefined {
  const s = (d as ReconcileDeclaration).scope;
  return s === 'runtime' || s === 'development' || s === 'optional' || s === 'build' ? s : undefined;
}
/** contracts v0.4: the build-tool configuration a declaration came from (Gradle lock configuration, alias). */
function declConfiguration(d: ManifestDeclaration): string | undefined {
  return d.configuration?.trim() || undefined;
}
function declNonRegistry(d: ManifestDeclaration): boolean {
  return (d as ReconcileDeclaration).nonRegistry === true;
}

/**
 * Directory names whose manifests only serve development (brief WP-31: tools/, test/, docs/ trees; WP-42: testdata/
 * and fixtures/ trees, which Go never builds and which hold test inputs, dogfood grafana).
 */
export const DEV_TREE_DIRS: ReadonlySet<string> = new Set([
  'tools', 'test', 'tests', 'testing', 'docs', 'doc', 'documentation', 'dev-docs', 'testdata', 'fixtures', '__fixtures__', 'test-fixtures', 'test_fixtures',
]);
export function isDevTreePath(manifestPath: string | undefined): boolean {
  if (!manifestPath || manifestPath.startsWith('/')) return false;
  const dirs = manifestPath.split('/').slice(0, -1);
  return dirs.some((d) => DEV_TREE_DIRS.has(d.toLowerCase()));
}

/**
 * `claimed`: assets a lockfile already attributed. A workspace member with its own lockfile (excalidraw
 * examples/with-nextjs) shares its package.json path with the root lockfile's member attribution; the second
 * lockfile must not take those assets over.
 */
function applyLockfile(
  assets: Asset[], relPath: string, source: ManifestSource, decls: ManifestDeclaration[], sbom: Sbom, changes: ReconcileChange[], claimed: WeakSet<Asset>,
): Asset[] {
  const eco = source.ecosystem;
  const opts = source.lockfile ?? {};
  const key = (name: string, version: string) => `${normName(eco, name)}@${normVer(eco, version)}`;
  const byKey = new Map<string, ManifestDeclaration[]>();
  const versionsByName = new Map<string, Set<string>>();
  for (const d of decls) {
    const v = d.resolved?.trim();
    if (!v) continue;
    byKey.set(key(d.name, v), [...(byKey.get(key(d.name, v)) ?? []), d]);
    versionsByName.set(normName(eco, d.name), (versionsByName.get(normName(eco, d.name)) ?? new Set()).add(v));
  }
  const covered = new Set([relPath, ...(opts.covers?.(relPath) ?? [])]);
  const used = new Set<ManifestDeclaration>();
  const out: Asset[] = [];
  for (const a of assets) {
    // A path-less asset (cdxgen gave no SrcFile) is this lockfile's when the lockfile declares exactly that name and
    // version; otherwise addMissing would add a second copy (D8 pipenv N1: every root Pipfile.lock package twice).
    const pathless = !a.location.manifestPath && byKey.has(key(a.name, a.version));
    if (a.ecosystem !== eco || claimed.has(a) || (!covered.has(a.location.manifestPath ?? '') && !pathless)) {
      out.push(a);
      continue;
    }
    let ds = byKey.get(key(a.name, a.version));
    let correctTo: string | undefined;
    if (!ds && opts.correctVersions) {
      const vs = versionsByName.get(normName(eco, a.name));
      if (vs?.size === 1) {
        correctTo = [...vs][0]!;
        ds = byKey.get(key(a.name, correctTo));
      }
    }
    if (!ds) {
      // Authoritative: a package the lockfile importers do not declare is not direct.
      if (a.location.manifestPath === relPath && a.location.direct) {
        a.location.direct = false;
        changes.push({ kind: 'direct', ecosystem: eco, name: a.name, manifestPath: relPath, from: 'direct', to: a.version });
      }
      claimed.add(a);
      out.push(a);
      continue;
    }
    for (const d of ds) {
      used.add(d);
      const c: Asset = { ...a, location: { ...a.location } };
      if (correctTo) {
        changes.push({ kind: 'corrected', ecosystem: eco, name: d.name, manifestPath: d.manifestPath, from: a.version, to: correctTo });
        setVersion(c, eco, correctTo, sbom);
      } else if (c.versionStatus && c.versionStatus !== 'exact') {
        changes.push({ kind: 'resolved', ecosystem: eco, name: d.name, manifestPath: d.manifestPath, from: a.version, to: a.version });
        delete c.versionStatus;
      }
      if (c.location.manifestPath !== d.manifestPath) {
        changes.push({ kind: 'attributed', ecosystem: eco, name: d.name, manifestPath: d.manifestPath, ...(c.location.manifestPath ? { from: c.location.manifestPath } : {}), to: c.version });
        c.location.manifestPath = d.manifestPath;
      }
      if (c.location.direct !== d.direct) {
        changes.push({ kind: 'direct', ecosystem: eco, name: d.name, manifestPath: d.manifestPath, from: c.location.direct ? 'direct' : 'transitive', to: c.version });
        c.location.direct = d.direct;
      }
      const scope = declScope(d);
      if (scope) c.location.scope = scope;
      if (declNonRegistry(d)) c.versionStatus = 'unresolved';
      claimed.add(c);
      out.push(c);
    }
  }
  if (opts.addMissing) {
    for (const d of decls) {
      const v = d.resolved?.trim();
      if (used.has(d) || !v || d.role === 'constraint') continue;
      const purl = purlFor(eco, d.name, v);
      if (!purl) continue;
      changes.push({ kind: 'added', ecosystem: eco, name: d.name, manifestPath: d.manifestPath, to: v });
      const scope = declScope(d);
      const added: Asset = {
        id: assetId(sbom.tenantId, sbom.targetId, d.manifestPath, purl), tenantId: sbom.tenantId, kind: 'package', purl, ecosystem: eco, name: d.name, version: v,
        location: { targetId: sbom.targetId, manifestPath: d.manifestPath, direct: d.direct, ...(scope ? { scope } : {}) },
        ...(declNonRegistry(d) ? { versionStatus: 'unresolved' as const } : {}),
      };
      claimed.add(added);
      out.push(added);
    }
  }
  return out;
}

export async function reconcileSbom(sbom: Sbom, o: ReconcileOptions): Promise<{ sbom: Sbom; changes: ReconcileChange[]; failures: ReconcileFailure[] }> {
  let assets = sbom.components.map((a) => ({ ...a, location: { ...a.location } }));
  const changes: ReconcileChange[] = [];
  const maxBytes = o.maxFileBytes ?? 20 * 1024 * 1024;
  const files = repoFiles(o.root, maxBytes);
  const claimed = new WeakSet<Asset>();
  const failures: ReconcileFailure[] = [];
  const readerGaps: string[] = [];

  const manifests = await findManifests(o);
  let read = 0;
  o.onManifest?.(0, manifests.length);
  for (const { relPath, source } of manifests) {
    if (read > 0) o.onManifest?.(read, manifests.length);
    read++;
    const eco = source.ecosystem;
    let decls: ManifestDeclaration[];
    try {
      const full = join(o.root, relPath);
      if ((await stat(full)).size > maxBytes) {
        failures.push({ relPath, reason: `larger than the ${maxBytes >= 1024 * 1024 ? `${Math.round(maxBytes / (1024 * 1024))} MB` : `${maxBytes} byte`} read limit` });
        continue;
      }
      // Binary lockfiles (bun.lockb) are passed as bytes: a UTF-8 decode would corrupt them.
      if (BINARY_MANIFEST.test(relPath)) {
        if (!source.parseBinary) throw new Error('binary lockfile without a binary reader');
        decls = source.parseBinary(relPath, await readFile(full), files);
      } else {
        const text = await readFile(full, 'utf8');
        decls = source.parse(relPath, text, files);
        if (source.gaps) readerGaps.push(...source.gaps(relPath, text));
      }
    } catch (e) {
      failures.push({ relPath, reason: describeManifestError(e, o.root) });
      o.onError?.(relPath, e);
      continue;
    }
    if (source.lockfile) {
      assets = applyLockfile(assets, relPath, source, decls, sbom, changes, claimed);
      continue;
    }
    if (source.directOnly) {
      for (const d of decls) {
        const resolved = d.resolved?.trim();
        if (!d.direct || !resolved) continue;
        const name = normName(eco, d.name);
        for (const a of assets) {
          if (a.location.direct || a.ecosystem !== eco || a.location.manifestPath !== relPath) continue;
          if (normName(eco, a.name) !== name || normVer(eco, a.version) !== normVer(eco, resolved)) continue;
          a.location.direct = true;
          changes.push({ kind: 'direct', ecosystem: eco, name: d.name, manifestPath: relPath, to: resolved });
        }
      }
      continue;
    }
    for (const d of decls) {
      const resolved = d.resolved?.trim();
      // Unresolved property (${x}), Maven resource-filtering placeholder (@project.version@, WP-70 B6) or a range.
      if (!resolved || resolved.includes('${') || /@[\w.-]+@/.test(resolved) || /^[[(]/.test(resolved)) continue;
      const name = normName(eco, d.name);
      const same = (a: Asset) => a.ecosystem === eco && normName(eco, a.name) === name;
      const here = assets.filter((a) => same(a) && a.location.manifestPath === relPath);
      const scope = declScope(d);
      const configuration = declConfiguration(d);
      if (here.length) {
        for (const a of here) {
          if (scope) a.location.scope = scope;
          if (configuration) a.location.configuration = configuration;
          if (source.authoritativeDirect && d.role !== 'constraint' && a.location.direct !== d.direct) {
            changes.push({ kind: 'direct', ecosystem: eco, name: d.name, manifestPath: relPath, from: a.location.direct ? 'direct' : 'transitive', to: resolved });
            a.location.direct = d.direct;
          }
          if (normVer(eco, a.version) !== normVer(eco, resolved)) {
            changes.push({ kind: 'corrected', ecosystem: eco, name: d.name, manifestPath: relPath, from: a.version, to: resolved });
            setVersion(a, eco, resolved, sbom);
          } else if (a.versionStatus && a.versionStatus !== 'exact') {
            changes.push({ kind: 'resolved', ecosystem: eco, name: d.name, manifestPath: relPath, from: a.version, to: resolved });
            delete a.versionStatus;
          }
        }
        continue;
      }
      // A constraint (Maven dependencyManagement) only corrects packages that are present; it never adds one.
      if (d.role === 'constraint') continue;
      // Prefer a path-less asset of the same version. PyPI only ever adopts that one: another version is a different
      // install (dogfood pipenv bug 2, docs/requirements.txt re-versioning the root lock's package). Elsewhere (Go
      // replace, Maven) a single resolved version is expected, so a different version is corrected.
      const orphans = assets.filter((a) => same(a) && !a.location.manifestPath);
      const orphan = orphans.find((a) => normVer(eco, a.version) === normVer(eco, resolved)) ?? (eco === 'pypi' ? undefined : orphans[0]);
      if (orphan) {
        changes.push({ kind: 'attributed', ecosystem: eco, name: d.name, manifestPath: relPath, from: orphan.version, to: resolved });
        orphan.location.manifestPath = relPath;
        // cdxgen's direct flag on a path-less component is a guess; an authoritative parser decides (D8 plausible N2).
        orphan.location.direct = source.authoritativeDirect ? d.direct : orphan.location.direct || d.direct;
        if (scope) orphan.location.scope = scope;
        if (configuration) orphan.location.configuration = configuration;
        setVersion(orphan, eco, resolved, sbom);
        continue;
      }
      const purl = purlFor(eco, d.name, resolved);
      if (!purl) continue;
      changes.push({ kind: 'added', ecosystem: eco, name: d.name, manifestPath: relPath, to: resolved });
      assets.push({
        id: assetId(sbom.tenantId, sbom.targetId, relPath, purl),
        tenantId: sbom.tenantId,
        kind: 'package',
        purl,
        ecosystem: eco,
        name: d.name,
        version: resolved,
        location: { targetId: sbom.targetId, manifestPath: relPath, direct: d.direct, ...(scope ? { scope } : {}), ...(configuration ? { configuration } : {}) },
      });
    }
  }

  if (manifests.length) o.onManifest?.(manifests.length, manifests.length);

  // Re-id assets whose purl/path changed, then dedupe by id deterministically.
  const byId = new Map<string, Asset>();
  for (const a of assets) {
    // Manifests in tools/, test/ and docs/ trees never ship with the product.
    if (isDevTreePath(a.location.manifestPath)) a.location.scope = 'development';
    const id = assetId(sbom.tenantId, sbom.targetId, a.location.manifestPath, (a.purl ?? a.cpe)!);
    const prev = byId.get(id);
    if (prev) {
      prev.location.direct ||= a.location.direct;
      const scope = mergeScope(prev.location.scope, a.location.scope);
      if (scope) prev.location.scope = scope;
      else delete prev.location.scope;
      if (!a.versionStatus || a.versionStatus === 'exact') delete prev.versionStatus;
    } else byId.set(id, { ...a, id });
  }
  const components = [...byId.values()].sort((x, y) => cmp(x.purl ?? x.cpe ?? '', y.purl ?? y.cpe ?? '') || cmp(x.location.manifestPath ?? '', y.location.manifestPath ?? '') || cmp(x.id, y.id));
  changes.sort((x, y) => cmp(x.manifestPath, y.manifestPath) || cmp(x.name, y.name) || cmp(x.kind, y.kind) || cmp(x.from ?? '', y.from ?? '') || cmp(x.to, y.to));
  failures.sort((x, y) => cmp(x.relPath, y.relPath));
  const coverageGaps = [...new Set([...(sbom.coverageGaps ?? []), ...failures.map(reconcileFailureGap), ...readerGaps])].sort();
  return { sbom: { ...sbom, components, ...(coverageGaps.length ? { coverageGaps } : {}) }, changes, failures };
}

function setVersion(a: Asset, eco: Ecosystem, version: string, _sbom: Sbom) {
  a.version = version;
  const purl = purlFor(eco, a.name, version);
  if (purl) a.purl = purl;
  delete a.versionStatus;
}

/** Filename predicates for the manifests our parsers are authoritative for (ECOSYSTEM_INFO.manifests). */
export const MANIFEST_PATTERNS: Partial<Record<Ecosystem, (relPath: string) => boolean>> = patternsFrom('manifests');

/** Lockfiles read by an adapter's parseLockfile in authoritative lockfile mode (ECOSYSTEM_INFO.lockfiles). */
export const LOCKFILE_PATTERNS: Partial<Record<Ecosystem, (relPath: string) => boolean>> = patternsFrom('lockfiles');

function patternsFrom(field: 'manifests' | 'lockfiles'): Partial<Record<Ecosystem, (relPath: string) => boolean>> {
  const out: Partial<Record<Ecosystem, (relPath: string) => boolean>> = {};
  for (const e of ECOSYSTEMS) {
    const re = (ECOSYSTEM_INFO[e] as EcosystemInfo)[field];
    if (re) out[e] = (p) => re.test(p);
  }
  return out;
}
/** Lockfiles read as bytes, not text. */
const BINARY_MANIFEST = /(^|\/)bun\.lockb$/;
const dirPrefix = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/') + 1) : '');
const LOCKFILE_OPTIONS: Partial<Record<Ecosystem, NonNullable<ManifestSource['lockfile']>>> = {
  // cdxgen attributes a project's own package.json deps to it when it cannot read the lockfile.
  npm: { covers: (p) => [`${dirPrefix(p)}package.json`] },
  // cdxgen reports uv.lock / poetry.lock / pdm.lock packages on pyproject.toml (dogfood paperless-ngx: every package twice).
  pypi: { covers: (p) => [`${dirPrefix(p)}pyproject.toml`, `${dirPrefix(p)}Pipfile`], correctVersions: true, addMissing: true },
  // Wave 5: one version per package per lockfile; addMissing covers scans where cdxgen emits nothing for them.
  cran: { correctVersions: true, addMissing: true },
  pub: { correctVersions: true, addMissing: true },
  swift: { addMissing: true },
};

/** Ecosystems whose lockfiles may hold several versions of a package: reconcile only marks direct dependencies. */
const DIRECT_ONLY: ReadonlySet<Ecosystem> = new Set(['npm', 'cargo']);
/** Ecosystems whose manifest parser knows direct vs transitive for every package it lists. */
const AUTHORITATIVE_DIRECT: ReadonlySet<Ecosystem> = new Set(['pypi', 'hex']);

/** What manifestSourcesFrom needs from an ecosystem adapter; parseLockfile/lockfileNames are optional. */
export interface ManifestAdapterLike {
  parseManifest(path: string, content: string): ManifestDeclaration[];
  parseLockfile?(path: string, content: string | Uint8Array, files?: ManifestFiles): ManifestDeclaration[];
  /** Requirements files with -r/-c includes resolved through the repo's files. */
  parseManifestWithFiles?(path: string, content: string, files?: ManifestFiles): ManifestDeclaration[];
  /** Declarations that can never be matched (git/path dependencies), as coverage-gap lines. */
  coverageGaps?(path: string, content: string): string[];
  /** WP-122 (ecosystems withWhereToFix): name -> 1-based declaration line of a manifest. */
  declarationLines?(path: string, content: string): ReadonlyMap<string, number> | undefined;
  /** Dependency chains of a lockfile's transitive packages. */
  dependencyChains?(path: string, content: string | Uint8Array, files?: ManifestFiles): { name: string; version: string; chains: string[][] }[] | undefined;
  /** Files that may declare the direct dependencies attributed to `path` (AssetLocation.declaredIn). */
  declarationCandidates?(path: string, content: string | Uint8Array | undefined, files?: ManifestFiles): string[];
}

/** The adapter's where-to-fix readers, when it has any. */
function whereToFixOf(a: ManifestAdapterLike): { whereToFix: WhereToFixReaders } | Record<string, never> {
  if (!a.declarationLines && !a.dependencyChains) return {};
  const r: WhereToFixReaders = {};
  if (a.declarationLines) { const f = a.declarationLines.bind(a); r.lines = (p, c) => f(p, c); }
  if (a.dependencyChains) { const f = a.dependencyChains.bind(a); r.chains = (p, c, files) => f(p, c, files); }
  if (a.declarationCandidates) { const f = a.declarationCandidates.bind(a); r.candidates = (p, c, files) => f(p, c, files); }
  return { whereToFix: r };
}

/**
 * Wave 6 C (reader-first inventory): lockfiles that no adapter reads through parseLockfile but whose parseManifest
 * lists every locked package with its exact version and direct flag. With cdxgen off they are the only source of these
 * packages, so they get an authoritative lockfile source (several versions of one crate stay separate assets).
 */
const READER_LOCKFILES: Partial<Record<Ecosystem, RegExp>> = {
  cargo: /(^|\/)Cargo\.lock$/,
  rubygems: /(^|\/)Gemfile\.lock$/,
};

export interface ManifestSourceOptions {
  /**
   * Wave 6 C: ecosystems (true = all) whose packages come only from our readers, not from cdxgen. Their lockfiles add
   * every package they declare (`addMissing`), and Cargo.lock / Gemfile.lock are read as lockfiles instead of only
   * marking cdxgen's components direct.
   */
  readersOnly?: boolean | ReadonlySet<Ecosystem>;
}

/**
 * Wave 6 C: ecosystem families whose inventory comes from our own readers by default, verified identical or better than
 * cdxgen on the golden corpus (alacritty, monica, plausible, mastodon, excalidraw; 2026-11-29). JVM, Go, Swift, Dart, R
 * and Haskell never used cdxgen (CDXGEN_EXCLUDED_TYPES). PyPI and NuGet stay on cdxgen + reconcile until the corpus
 * has a case for them.
 */
export const READER_FIRST_ECOSYSTEMS: ReadonlySet<Ecosystem> = new Set(['npm', 'cargo', 'rubygems', 'composer', 'hex', 'pypi', 'nuget']);

/**
 * Builds ManifestSources from ecosystem adapters (anything with parseManifest). Adapters with parseLockfile get an
 * authoritative lockfile source (listed first, so it wins over the plain manifest patterns).
 */
export function manifestSourcesFrom(adapters: Partial<Record<Ecosystem, ManifestAdapterLike>>, opts: ManifestSourceOptions = {}): ManifestSource[] {
  const ro = opts.readersOnly;
  const readerOnly = (eco: Ecosystem) => ro === true || (typeof ro === 'object' && ro.has(eco));
  const out: ManifestSource[] = [];
  const lockOptions = (eco: Ecosystem) => (readerOnly(eco) ? { ...LOCKFILE_OPTIONS[eco], addMissing: true } : LOCKFILE_OPTIONS[eco] ?? {});
  for (const [eco, matches] of Object.entries(LOCKFILE_PATTERNS) as [Ecosystem, (p: string) => boolean][]) {
    const a = adapters[eco];
    if (a?.parseLockfile) {
      const parseLockfile = a.parseLockfile.bind(a);
      out.push({
        ecosystem: eco, matches, parse: (p, c, f) => parseLockfile(p, c, f), parseBinary: (p, c, f) => parseLockfile(p, c, f),
        // Lockfiles name what they cannot check too (uv.lock git/path sources, pylock VCS entries).
        ...(a.coverageGaps ? { gaps: (p: string, c: string) => a.coverageGaps!(p, c) } : {}),
        lockfile: lockOptions(eco),
        ...whereToFixOf(a),
      });
    }
  }
  const readerLock = new Map<Ecosystem, RegExp>();
  for (const [eco, re] of Object.entries(READER_LOCKFILES) as [Ecosystem, RegExp][]) {
    const a = adapters[eco];
    if (!a || a.parseLockfile || !readerOnly(eco)) continue;
    readerLock.set(eco, re);
    out.push({
      ecosystem: eco, matches: (p) => re.test(p), parse: (p, c) => a.parseManifest(p, c),
      ...(a.coverageGaps ? { gaps: (p: string, c: string) => a.coverageGaps!(p, c) } : {}),
      lockfile: lockOptions(eco),
      ...whereToFixOf(a),
    });
  }
  for (const [eco, matches] of Object.entries(MANIFEST_PATTERNS) as [Ecosystem, (p: string) => boolean][]) {
    const a = adapters[eco];
    if (!a) continue;
    const lockRe = readerLock.get(eco);
    const lockMatches = a.parseLockfile ? LOCKFILE_PATTERNS[eco] : lockRe ? (p: string) => lockRe.test(p) : undefined;
    // With a lockfile importer, npm has nothing left to reconcile; PyPI keeps its requirements files.
    if (lockMatches && eco === 'npm') continue;
    out.push({
      ecosystem: eco, matches: lockMatches ? (p) => matches(p) && !lockMatches(p) : matches,
      parse: (p, c, f) => (a.parseManifestWithFiles ? a.parseManifestWithFiles(p, c, f) : a.parseManifest(p, c)),
      ...(a.coverageGaps ? { gaps: (p: string, c: string) => a.coverageGaps!(p, c) } : {}),
      ...(DIRECT_ONLY.has(eco) ? { directOnly: true } : {}),
      // Parsers whose direct flag is known from the manifest itself: compiled requirements (`# via`), mix.lock + mix.exs.
      ...(AUTHORITATIVE_DIRECT.has(eco) ? { authoritativeDirect: true } : {}),
      ...whereToFixOf(a),
    });
  }
  return out;
}
