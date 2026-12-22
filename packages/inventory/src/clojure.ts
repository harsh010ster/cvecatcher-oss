/**
 * Clojure inventory WITHOUT running `clojure` / `lein` (WP-48; dogfood metabase: the backend's 2 runtime findings were
 * invisible, cdxgen's deps.edn fallback dropped 78 of 162 coordinates and labelled the rest pkg:clojars). Finds deps.edn
 * and project.clj files, hands them to a static resolver (@cvecatcher/ecosystems createClojureProjectResolver: EDN
 * reader, aliases as configurations, tools.deps selection, Clojars as a second repository) and merges the packages
 * (pkg:maven, with repository_url for Clojars artifacts). Without a resolver each project is a coverage gap.
 */
import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import type { Sbom } from '@cvecatcher/contracts';
import { DEFAULT_SKIP_DIRS } from './reconcile.js';
import { mergeJvmPackages, type JvmResolvedPackagePort } from './sbt.js';

/** Structural port of @cvecatcher/ecosystems createClojureProjectResolver. */
export interface ClojureResolverPort {
  resolveClojure(files: { relPath: string; content: string }[]): Promise<{ packages: JvmResolvedPackagePort[]; gaps: string[] }>;
}

const CLOJURE_MANIFEST = /(^|\/)(deps\.edn|project\.clj)$/;
const MAX_FILE_BYTES = 2 * 1024 * 1024;

/** deps.edn and project.clj files of a checkout (skips build output, vendored and dot directories). */
export async function findClojureProjects(root: string, excluded: (rel: string) => boolean = () => false): Promise<string[]> {
  const out: string[] = [];
  const walk = async (dir: string): Promise<void> => {
    let entries;
    try { entries = await readdir(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const full = join(dir, e.name);
      const rel = relative(root, full).split(sep).join('/');
      if (excluded(rel)) continue;
      if (e.isDirectory()) {
        if (!DEFAULT_SKIP_DIRS.has(e.name) && !e.name.startsWith('.')) await walk(full);
      } else if (e.isFile() && CLOJURE_MANIFEST.test(rel)) {
        try { if ((await stat(full)).size <= MAX_FILE_BYTES) out.push(rel); } catch { /* vanished */ }
      }
    }
  };
  await walk(root);
  return out.sort();
}

/**
 * Resolves the checkout's Clojure projects and merges the packages into the SBOM. cdxgen's `pkg:clojars` components
 * (wrong versions, unknown purl type) are dropped once the static resolver has run.
 */
export async function applyClojureResolution(
  sbom: Sbom,
  o: { root: string; resolver?: ClojureResolverPort; excluded?: (rel: string) => boolean },
): Promise<{ sbom: Sbom; added: number; gaps: string[] }> {
  const files = await findClojureProjects(o.root, o.excluded);
  if (!files.length) return { sbom, added: 0, gaps: [] };
  const list = `${files.slice(0, 3).join(', ')}${files.length > 3 ? ', ...' : ''}`;
  const gaps: string[] = [];
  if (!o.resolver) {
    gaps.push(`Clojure: ${files.length} deps.edn/project.clj file(s) (${list}) not inventoried (clojure/lein are never run and transitive resolution is off)`);
    return { ...mergeJvmPackages(sbom, [], gaps), gaps };
  }
  let res;
  try {
    res = await o.resolver.resolveClojure(await Promise.all(files.map(async (relPath) => ({ relPath, content: await readFile(join(o.root, relPath), 'utf8') }))));
  } catch (e) {
    gaps.push(`Clojure: static resolution failed for ${files.length} file(s) (${list}): ${e instanceof Error ? e.message : 'error'}`);
    return { ...mergeJvmPackages(sbom, [], gaps), gaps };
  }
  gaps.push(...res.gaps.map((g) => `Clojure ${g}`));
  const merged = mergeJvmPackages(sbom, res.packages, gaps, (a) => !!a.purl?.startsWith('pkg:clojars/'));
  return { ...merged, gaps };
}
