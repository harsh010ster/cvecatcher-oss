/**
 * sbt inventory WITHOUT running sbt (WP-48; dogfood lila: sbt was excluded from cdxgen and nothing else read the build,
 * so 37 Maven findings were missing and no gap said so). Finds sbt builds in a checkout, hands their build definition
 * files to a static resolver (@cvecatcher/ecosystems createSbtProjectResolver: tolerant tokenizer, `%%` suffixes,
 * resolveMavenGraph, jitpack & co. through declared public resolvers) and merges the packages into the SBOM. Without a
 * resolver every build becomes a coverage gap, never a silent zero.
 */
import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { assetId, type Asset, type Sbom } from '@cvecatcher/contracts';
import { DEFAULT_SKIP_DIRS, purlFor } from './reconcile.js';

/** A resolved JVM package as the ecosystems resolvers return it (structural: inventory does not depend on ecosystems). */
export interface JvmResolvedPackagePort {
  /** groupId:artifactId */
  name: string;
  version: string;
  direct: boolean;
  scope: 'runtime' | 'development' | 'build';
  manifestPath: string;
  /** sbt configuration / deps.edn alias / Leiningen profile of the declaring dependency. */
  configuration?: string;
  /** Repository the artifact was read from when it is not Maven Central (purl qualifier repository_url). */
  repositoryUrl?: string;
}

/** Structural port of @cvecatcher/ecosystems createSbtProjectResolver. */
export interface SbtResolverPort {
  resolveSbt(files: { relPath: string; content: string }[]): Promise<{ packages: JvmResolvedPackagePort[]; gaps: string[] }>;
}

export interface SbtBuild {
  /** Repo-relative build root ('' = repository root). */
  root: string;
  /** *.sbt of the root and its subprojects, project/*.scala and project/*.sbt (repo-relative, sorted). */
  files: string[];
}

const MAX_FILE_BYTES = 2 * 1024 * 1024;

/**
 * sbt builds of a checkout. A build root is a directory with build.sbt or project/build.properties naming sbt.version.
 * Its files: *.sbt in the root and in subproject directories, project/*.scala|*.sbt. The meta-meta-build
 * (project/project) and `src/` trees (sbt plugin scripted tests) are not read. A nested directory with its own
 * project/build.properties is a separate build.
 */
export async function findSbtBuilds(root: string, excluded: (rel: string) => boolean = () => false): Promise<SbtBuild[]> {
  const sbtFiles: string[] = [];
  const projectFiles: string[] = [];
  const properties: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    let entries;
    try { entries = await readdir(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const full = join(dir, e.name);
      const rel = relative(root, full).split(sep).join('/');
      if (excluded(rel)) continue;
      if (e.isDirectory()) {
        if (DEFAULT_SKIP_DIRS.has(e.name) || e.name.startsWith('.') || e.name === 'src') continue;
        if (e.name === 'project' && /(^|\/)project$/.test(relative(root, dir).split(sep).join('/'))) continue; // project/project
        await walk(full);
        continue;
      }
      if (!e.isFile()) continue;
      try { if ((await stat(full)).size > MAX_FILE_BYTES) continue; } catch { continue; }
      if (/(^|\/)project\/[^/]+\.(scala|sbt)$/.test(rel)) projectFiles.push(rel);
      else if (/(^|\/)project\/build\.properties$/.test(rel)) properties.push(rel);
      else if (rel.endsWith('.sbt')) sbtFiles.push(rel);
    }
  };
  await walk(root);
  const dirOf = (rel: string) => (rel.includes('/') ? rel.slice(0, rel.lastIndexOf('/')) : '');
  const withSbtVersion: string[] = [];
  for (const p of properties) {
    try { if (/^\s*sbt\.version\s*=/m.test(await readFile(join(root, p), 'utf8'))) withSbtVersion.push(dirOf(dirOf(p))); } catch { /* vanished */ }
  }
  const candidates = new Set([...sbtFiles.filter((f) => /(^|\/)build\.sbt$/.test(f)).map(dirOf), ...withSbtVersion]);
  const inside = (f: string, r: string) => r === '' || f === r || f.startsWith(`${r}/`);
  // A build.sbt below another root is a subproject's settings, unless its directory declares its own sbt.version.
  const roots = [...candidates].filter((r) => withSbtVersion.includes(r) || ![...candidates].some((o) => o !== r && inside(r, o))).sort();
  const owner = (f: string) => roots.filter((r) => inside(f, r)).sort((a, b) => b.length - a.length)[0];
  return roots.map((r) => ({
    root: r,
    files: [...sbtFiles, ...projectFiles].filter((f) => owner(f) === r && (!/(^|\/)project\//.test(f) || dirOf(dirOf(f)) === r)).sort(),
  })).filter((b) => b.files.length > 0);
}

/** purl for a resolved JVM package; artifacts outside Maven Central keep their repository (`?repository_url=`). */
export function jvmPurl(p: { name: string; version: string; repositoryUrl?: string }): string | undefined {
  const base = purlFor('maven', p.name, p.version);
  if (!base) return undefined;
  return p.repositoryUrl ? `${base}?repository_url=${encodeURIComponent(p.repositoryUrl)}` : base;
}

const SCOPE_RANK = { runtime: 3, build: 2, development: 1 } as const;

/** Merges resolved JVM packages into an SBOM (deterministic order; gaps deduplicated and sorted). */
export function mergeJvmPackages(sbom: Sbom, packages: JvmResolvedPackagePort[], gaps: string[], drop: (a: Asset) => boolean = () => false): { sbom: Sbom; added: number } {
  const assets = sbom.components.filter((a) => !drop(a)).map((a) => ({ ...a, location: { ...a.location } }));
  const byId = new Map(assets.map((a) => [a.id, a]));
  let added = 0;
  for (const p of packages) {
    const purl = jvmPurl(p);
    if (!purl) continue;
    const id = assetId(sbom.tenantId, sbom.targetId, p.manifestPath, purl);
    const prev = byId.get(id);
    if (prev) {
      prev.location.direct ||= p.direct;
      const cur = prev.location.scope;
      if (!cur || (cur in SCOPE_RANK && SCOPE_RANK[p.scope] > SCOPE_RANK[cur as keyof typeof SCOPE_RANK])) prev.location.scope = p.scope;
      continue;
    }
    const asset: Asset = {
      id, tenantId: sbom.tenantId, kind: 'package', purl, ecosystem: 'maven', name: p.name, version: p.version,
      location: { targetId: sbom.targetId, manifestPath: p.manifestPath, direct: p.direct, scope: p.scope, ...(p.configuration ? { configuration: p.configuration } : {}) },
    };
    assets.push(asset);
    byId.set(id, asset);
    added++;
  }
  const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  const components = assets.sort((x, y) => cmp(x.purl ?? x.cpe ?? '', y.purl ?? y.cpe ?? '') || cmp(x.location.manifestPath ?? '', y.location.manifestPath ?? '') || cmp(x.id, y.id));
  const coverageGaps = [...new Set([...(sbom.coverageGaps ?? []), ...gaps])].sort();
  return { sbom: { ...sbom, components, ...(coverageGaps.length ? { coverageGaps } : {}) }, added };
}

/**
 * For every sbt build: resolve statically (when a resolver is configured) and merge the packages into the SBOM, or
 * record a coverage gap naming the build.
 */
export async function applySbtResolution(
  sbom: Sbom,
  o: { root: string; resolver?: SbtResolverPort; excluded?: (rel: string) => boolean },
): Promise<{ sbom: Sbom; added: number; gaps: string[] }> {
  const builds = await findSbtBuilds(o.root, o.excluded);
  const gaps: string[] = [];
  const packages: JvmResolvedPackagePort[] = [];
  for (const b of builds) {
    const where = b.root || '(repository root)';
    if (!o.resolver) {
      gaps.push(`sbt build ${where}: not inventoried (sbt is never run and transitive resolution is off)`);
      continue;
    }
    try {
      const files = await Promise.all(b.files.map(async (relPath) => ({ relPath, content: await readFile(join(o.root, relPath), 'utf8') })));
      const res = await o.resolver.resolveSbt(files);
      gaps.push(...res.gaps.map((g) => `sbt build ${where}: ${g}`));
      if (!res.packages.length) gaps.push(`sbt build ${where}: no dependencies could be read statically`);
      packages.push(...res.packages);
    } catch (e) {
      gaps.push(`sbt build ${where}: static resolution failed (${e instanceof Error ? e.message : 'error'})`);
    }
  }
  if (!builds.length) return { sbom, added: 0, gaps: [] };
  const merged = mergeJvmPackages(sbom, packages, gaps);
  return { ...merged, gaps };
}
