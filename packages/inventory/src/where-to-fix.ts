/**
 * WP-122 "where to fix" (contracts v0.11): after every reader and
 * resolver has run, each asset learns
 *   - AssetLocation.line: the 1-based line of its declaration in `manifestPath`, for direct dependencies whose
 *     manifestPath is a manifest (package.json, pyproject.toml, pom.xml, go.mod, ...). An asset attributed to a
 *     lockfile gets no line: the lockfile is not where it is declared (see the PR's contract-change request);
 *   - AssetLocation.introducedBy: for transitive packages of a lockfile that records its graph, up to 5 shortest
 *     chains from a direct dependency (lockfile readers), or the chain a static resolver walked (Maven).
 *   - AssetLocation.declaredIn (WP-125, contracts v0.12): for a direct dependency that got no line (attributed to a
 *     lockfile, or inherited by a manifest from a parent POM / Directory.Build.props), the manifest and line that
 *     declare it: the first of the adapter's `declarationCandidates` whose declaration lines name the package.
 * The knowledge comes from the ecosystem adapters (optional `declarationLines` / `dependencyChains`, attached to the
 * ManifestSources by manifestSourcesFrom); without them nothing changes. Never guesses: absent = unknown.
 * Pure apart from file reads (confined to the checkout); deterministic; a file that cannot be read is skipped.
 */
import { readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import { normalizeEcosystemName, normalizeEcosystemVersion, type Asset, type Ecosystem, type Sbom } from '@cvecatcher/contracts';
import { repoFiles, type ManifestFiles, type ManifestSource } from './reconcile.js';

/** What a ManifestSource may carry for WP-122 (filled from the adapter by manifestSourcesFrom). */
export interface WhereToFixReaders {
  /** name (as written) -> 1-based line; undefined when the file is not a manifest the reader knows. */
  lines?(relPath: string, content: string): ReadonlyMap<string, number> | undefined;
  /** Chains of every transitive package of a lockfile; undefined when the file records no graph. */
  chains?(relPath: string, content: string | Uint8Array, files?: ManifestFiles): { name: string; version: string; chains: string[][] }[] | undefined;
  /** Files that may declare the direct dependencies attributed to `relPath`, nearest first (never itself). */
  candidates?(relPath: string, content: string | Uint8Array | undefined, files?: ManifestFiles): string[];
}

export interface WhereToFixOptions {
  root: string;
  sources: readonly ManifestSource[];
  maxFileBytes?: number;
  /** A file the readers could not read (parse error): never fails the scan. */
  onError?: (relPath: string, error: unknown) => void;
}

export interface WhereToFixResult {
  sbom: Sbom;
  /** Direct assets that got a line. */
  lines: number;
  /** Transitive assets that got chains. */
  chains: number;
  /** Direct assets without a line that got declaredIn. */
  declared: number;
}

const BINARY = /(^|\/)bun\.lockb$/;
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export async function applyWhereToFix(sbom: Sbom, o: WhereToFixOptions): Promise<WhereToFixResult> {
  const readers = new Map<Ecosystem, WhereToFixReaders>();
  for (const s of o.sources) if (s.whereToFix && !readers.has(s.ecosystem)) readers.set(s.ecosystem, s.whereToFix);
  if (!readers.size) return { sbom, lines: 0, chains: 0, declared: 0 };
  const maxBytes = o.maxFileBytes ?? 20 * 1024 * 1024;
  const files = repoFiles(o.root, maxBytes);
  const read = async (rel: string, binary: boolean): Promise<string | Uint8Array | undefined> => {
    if (!rel || rel.startsWith('/') || rel.split('/').includes('..')) return undefined;
    if (!binary) return files.read(rel);
    const full = join(o.root, rel);
    try {
      if ((await stat(full)).size > maxBytes) return undefined;
      return await readFile(full);
    } catch {
      return undefined;
    }
  };

  const components = sbom.components.map((a) => ({ ...a, location: { ...a.location } }));
  // Group by (ecosystem, manifestPath).
  const groups = new Map<string, { eco: Ecosystem; path: string; assets: Asset[] }>();
  for (const a of components) {
    const path = a.location.manifestPath;
    if (!a.ecosystem || !path || !readers.has(a.ecosystem)) continue;
    const k = `${a.ecosystem}\0${path}`;
    const g = groups.get(k) ?? { eco: a.ecosystem, path, assets: [] };
    g.assets.push(a);
    groups.set(k, g);
  }
  let lines = 0;
  let chains = 0;
  let declared = 0;
  // Declaration lines of candidate manifests, per ecosystem and path (null = unreadable / not a manifest).
  const candidateLines = new Map<string, Map<string, number> | null>();
  const linesOf = (eco: Ecosystem, r: WhereToFixReaders, rel: string): Map<string, number> | null => {
    const key = `${eco}\0${rel}`;
    if (candidateLines.has(key)) return candidateLines.get(key)!;
    let out: Map<string, number> | null = null;
    const text = r.lines && !rel.startsWith('/') && !rel.split('/').includes('..') ? files.read(rel) : undefined;
    if (text !== undefined) {
      try {
        const found = r.lines!(rel, text);
        if (found?.size) out = byNormalName(eco, found);
      } catch (e) {
        o.onError?.(rel, e);
      }
    }
    candidateLines.set(key, out);
    return out;
  };
  for (const k of [...groups.keys()].sort(cmp)) {
    const { eco, path, assets } = groups.get(k)!;
    const r = readers.get(eco)!;
    const direct = assets.filter((a) => a.location.direct && a.location.line === undefined);
    const transitive = assets.filter((a) => !a.location.direct && a.location.introducedBy === undefined);
    if (!direct.length && !transitive.length) continue;
    const content = await read(path, BINARY.test(path));
    if (content === undefined) continue;
    try {
      if (direct.length && r.lines && typeof content === 'string') {
        const found = r.lines(path, content);
        if (found?.size) {
          const byName = byNormalName(eco, found);
          for (const a of direct) {
            const line = lookup(eco, byName, a.name);
            if (line !== undefined) { a.location.line = line; lines++; }
          }
        }
      }
      const undeclared = direct.filter((a) => a.location.line === undefined && a.location.declaredIn === undefined);
      if (undeclared.length && r.candidates) {
        const candidates = r.candidates(path, content, files);
        for (const a of undeclared) {
          for (const c of candidates) {
            const m = linesOf(eco, r, c);
            const line = m ? lookup(eco, m, a.name) : undefined;
            if (line !== undefined) { a.location.declaredIn = { path: c, line }; declared++; break; }
          }
        }
      }
      if (transitive.length && r.chains) {
        const found = r.chains(path, content, files);
        if (found?.length) {
          const byKey = new Map<string, string[][]>();
          for (const c of found) {
            if (!c.chains.length) continue;
            const key = `${normalizeEcosystemName(eco, c.name)}@${normalizeEcosystemVersion(eco, c.version)}`;
            // Two lockfile nodes may normalise to one asset: keep the shortest chains first, at most 5, no repeats.
            const merged = [...(byKey.get(key) ?? []), ...c.chains];
            byKey.set(key, merged);
          }
          for (const a of transitive) {
            const got = byKey.get(`${normalizeEcosystemName(eco, a.name)}@${normalizeEcosystemVersion(eco, a.version)}`);
            if (!got?.length) continue;
            a.location.introducedBy = topChains(got);
            chains++;
          }
        }
      }
    } catch (e) {
      o.onError?.(path, e);
    }
  }
  return { sbom: lines || chains || declared ? { ...sbom, components } : sbom, lines, chains, declared };
}

/** name (as written) -> line, keyed by the ecosystem's normalised name; the first declaration of a name wins. */
function byNormalName(eco: Ecosystem, found: ReadonlyMap<string, number>): Map<string, number> {
  const out = new Map<string, number>();
  for (const [name, line] of found) {
    const n = normalizeEcosystemName(eco, name);
    if (!out.has(n)) out.set(n, line);
  }
  return out;
}

/** SwiftPM identities compare case-insensitively (github.com/Owner/Repo); everything else by normalised name. */
function lookup(eco: Ecosystem, byName: ReadonlyMap<string, number>, name: string): number | undefined {
  const hit = byName.get(normalizeEcosystemName(eco, name));
  if (hit !== undefined || eco !== 'swift') return hit;
  const lower = name.toLowerCase();
  for (const [n, line] of byName) if (n.toLowerCase() === lower) return line;
  return undefined;
}

/** Shortest first (stable), unique, at most 5. */
export function topChains(chains: readonly string[][], max = 5): string[][] {
  const seen = new Set<string>();
  const out: string[][] = [];
  for (const c of [...chains].map((c, i) => ({ c, i })).sort((x, y) => x.c.length - y.c.length || x.i - y.i).map((x) => x.c)) {
    const k = c.join('\0');
    if (seen.has(k) || !c.length) continue;
    seen.add(k);
    out.push(c);
    if (out.length >= max) break;
  }
  return out;
}
