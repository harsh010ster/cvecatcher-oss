/**
 * Maven pom.xml inventory WITHOUT running the build. cdxgen is never allowed to touch Maven (it would run the
 * repo's ./mvnw), and reconcile only sees versions written in the pom.xml itself. This step asks a static resolver
 * (@cvecatcher/ecosystems createMavenProjectResolver / createGradleProjectResolver().resolvePoms: parent POM chain,
 * BOM imports and properties from the repository, transitive dependencies with Maven nearest-wins) and merges the
 * result into the SBOM. Anything the resolver could not see is recorded in Sbom.coverageGaps, never guessed.
 */
import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { assetId, type Asset, type Sbom } from '@cvecatcher/contracts';
import { DEFAULT_SKIP_DIRS, purlFor } from './reconcile.js';

/** Structural port of @cvecatcher/ecosystems MavenProjectResolver (inventory does not depend on ecosystems). */
export interface MavenResolverPort {
  resolvePoms(files: { relPath: string; content: string }[]): Promise<{
    /** `introducedBy` = the chain the resolver selected a transitive package through (AssetLocation.introducedBy). */
    packages: { name: string; version: string; direct: boolean; scope: 'runtime' | 'development'; manifestPath: string; introducedBy?: string[][] }[];
    gaps: string[];
  }>;
}

export function isMavenResolverPort(x: unknown): x is MavenResolverPort {
  return !!x && typeof (x as { resolvePoms?: unknown }).resolvePoms === 'function';
}

const POM = /(^|\/)pom\.xml$/;

/**
 * Project pom.xml files of a checkout. Skips build output/vendor dirs, dot dirs and anything under a `src/` directory
 * (test fixtures and integration-test projects, never part of the build being scanned).
 */
export async function findPomFiles(root: string, excluded: (rel: string) => boolean = () => false, maxBytes = 5 * 1024 * 1024): Promise<string[]> {
  const out: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    let entries;
    try { entries = await readdir(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const full = join(dir, e.name);
      const rel = relative(root, full).split(sep).join('/');
      if (excluded(rel)) continue;
      if (e.isDirectory()) {
        if (!DEFAULT_SKIP_DIRS.has(e.name) && !e.name.startsWith('.') && e.name !== 'src') await walk(full);
      } else if (e.isFile() && POM.test(rel)) {
        try { if ((await stat(full)).size <= maxBytes) out.push(rel); } catch { /* vanished */ }
      }
    }
  };
  await walk(root);
  return out;
}

/**
 * Resolves the checkout's pom.xml projects and merges the packages into the SBOM. The resolver is authoritative for the
 * Maven packages of a pom.xml it resolved: a same-name asset at that path with another version (from reconcile's
 * local-only view) is replaced. Without a resolver, each Maven project is reported as a coverage gap.
 */
export async function applyMavenResolution(
  sbom: Sbom,
  o: { root: string; resolver?: MavenResolverPort; excluded?: (rel: string) => boolean },
): Promise<{ sbom: Sbom; added: number; gaps: string[] }> {
  const poms = await findPomFiles(o.root, o.excluded);
  if (!poms.length) return { sbom, added: 0, gaps: [] };
  const gaps: string[] = [];
  if (!o.resolver) {
    gaps.push(`Maven: ${poms.length} pom.xml project(s) (${poms.slice(0, 3).join(', ')}${poms.length > 3 ? ', ...' : ''}): transitive resolution is off; only versions written in the pom.xml are known (parent/BOM-managed and transitive dependencies are missing)`);
    return withGaps(sbom, sbom.components, gaps, 0);
  }
  let res;
  try {
    res = await o.resolver.resolvePoms(await Promise.all(poms.map(async (relPath) => ({ relPath, content: await readFile(join(o.root, relPath), 'utf8') }))));
  } catch (e) {
    gaps.push(`Maven: static resolution failed (${e instanceof Error ? e.message : 'error'}); only versions written in the pom.xml are known`);
    return withGaps(sbom, sbom.components, gaps, 0);
  }
  gaps.push(...res.gaps.map((g) => `Maven ${g}`));

  const resolvedNames = new Map<string, Map<string, string>>();
  for (const p of res.packages) {
    const m = resolvedNames.get(p.manifestPath) ?? new Map<string, string>();
    m.set(p.name, p.version);
    resolvedNames.set(p.manifestPath, m);
  }
  // Drop stale versions of resolved packages (same pom.xml, same name, other version).
  const assets = sbom.components
    .filter((a) => !(a.ecosystem === 'maven' && a.location.manifestPath && resolvedNames.get(a.location.manifestPath)?.has(a.name)
      && resolvedNames.get(a.location.manifestPath)!.get(a.name) !== a.version))
    .map((a) => ({ ...a, location: { ...a.location } }));
  const byId = new Map(assets.map((a) => [a.id, a]));
  let added = 0;
  for (const p of res.packages) {
    const purl = purlFor('maven', p.name, p.version);
    if (!purl) continue;
    const id = assetId(sbom.tenantId, sbom.targetId, p.manifestPath, purl);
    const prev = byId.get(id);
    if (prev) {
      prev.location.direct ||= p.direct;
      prev.location.scope = p.scope;
      if (!prev.location.direct && p.introducedBy?.length) prev.location.introducedBy = p.introducedBy.slice(0, 5);
      delete prev.versionStatus;
      continue;
    }
    const asset: Asset = {
      id, tenantId: sbom.tenantId, kind: 'package', purl, ecosystem: 'maven', name: p.name, version: p.version,
      location: {
        targetId: sbom.targetId, manifestPath: p.manifestPath, direct: p.direct, scope: p.scope,
        ...(!p.direct && p.introducedBy?.length ? { introducedBy: p.introducedBy.slice(0, 5) } : {}),
      },
    };
    assets.push(asset);
    byId.set(id, asset);
    added++;
  }
  return withGaps(sbom, assets, gaps, added);
}

/** Code-point order: identical on every machine (no locale). */
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

function withGaps(sbom: Sbom, assets: Asset[], gaps: string[], added: number): { sbom: Sbom; added: number; gaps: string[] } {
  const components = [...assets].sort((x, y) => cmp(x.purl ?? '', y.purl ?? '') || cmp(x.location.manifestPath ?? '', y.location.manifestPath ?? '') || cmp(x.id, y.id));
  const coverageGaps = [...new Set([...(sbom.coverageGaps ?? []), ...gaps])].sort();
  return { sbom: { ...sbom, components, ...(coverageGaps.length ? { coverageGaps } : {}) }, added, gaps };
}
