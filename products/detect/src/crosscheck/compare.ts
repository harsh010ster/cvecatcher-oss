/**
 * Compare our findings for a repo with the repo's open Dependabot alerts. Pure and deterministic.
 *
 * Rows are (ecosystem, package, version, advisory id, manifest path, verdict). Two sides agree on a vulnerability when
 * ecosystem and package are equal and their alias groups overlap: our finding's advisory id + aliases against the
 * alert's GHSA + CVE identifiers, optionally widened by `aliasesOf` (the advisory plane's alias table), so a finding
 * stored under CVE-x and an alert under GHSA-y of the same vulnerability are one row. Paths are not part of the match:
 * GitHub attributes an alert to one manifest (often the lockfile), we may attribute it to each workspace member.
 */
import type { Finding } from '@cvecatcher/contracts';

export type CrosscheckVerdict = 'both' | 'only-dependabot' | 'only-cvecatcher';

/** What the comparison needs of a Dependabot alert (platform-core's DependabotAlert satisfies it). */
export interface DependabotAlertLike {
  number: number;
  /** Our ecosystem key, or null when GitHub's has none (then `githubEcosystem` is used as "gh:<name>"). */
  ecosystem: string | null;
  githubEcosystem: string;
  package: string;
  manifestPath: string;
  ghsaId: string;
  ids: readonly string[];
}

/** What the comparison needs of one of our findings (see crosscheckFindingOf). */
export interface CrosscheckFinding {
  ecosystem: string;
  package: string;
  version: string;
  advisoryId: string;
  aliases: readonly string[];
  manifestPath: string;
}

/** A component of our inventory, to give a version to alerts we have no finding for. */
export interface CrosscheckComponent {
  ecosystem: string;
  package: string;
  version: string;
  manifestPath: string;
}

/** The one shape that is stored: no alert body, no source, no tenant or repo name. */
export interface CrosscheckRow {
  ecosystem: string;
  package: string;
  /** Our version; null when Dependabot reports the package and our inventory does not have it. */
  version: string | null;
  /** Canonical id of the alias group: the GHSA id when there is one, else the smallest id. */
  advisoryId: string;
  manifestPath: string;
  verdict: CrosscheckVerdict;
}

export interface CompareInput {
  alerts: readonly DependabotAlertLike[];
  findings: readonly CrosscheckFinding[];
  inventory?: readonly CrosscheckComponent[];
  /** Extra aliases of an advisory id (upper-case in, any case out); e.g. the advisory plane's alias index. */
  aliasesOf?: (id: string) => readonly string[];
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** Comparison form of a package name: PEP 503 for PyPI; Composer, NuGet and PyPI are case-insensitive. */
export function normalizeCrosscheckPackage(ecosystem: string, name: string): string {
  const n = name.trim();
  switch (ecosystem) {
    case 'pypi': return n.toLowerCase().replace(/[-_.]+/g, '-');
    case 'composer':
    case 'nuget': return n.toLowerCase();
    default: return n;
  }
}

/** One of our findings, reduced to what the cross-check compares. */
export function crosscheckFindingOf(f: Finding): CrosscheckFinding {
  return {
    ecosystem: f.asset.ecosystem ?? 'generic',
    package: f.asset.name,
    version: f.asset.version,
    advisoryId: f.advisoryId,
    aliases: f.aliases,
    manifestPath: f.asset.location.manifestPath ?? '',
  };
}

export function canonicalAdvisoryId(ids: Iterable<string>): string {
  const sorted = [...ids].sort(cmp);
  return sorted.find((i) => i.startsWith('GHSA-')) ?? sorted[0] ?? '';
}

interface Group { ids: Set<string>; paths: Set<string>; versions: Set<string> }

/** Merge overlapping alias groups (union-find by repeated folding; groups per package are few). */
function mergeGroups(groups: Group[]): Group[] {
  const out: Group[] = [];
  for (const g of groups) {
    let cur: Group = { ids: new Set(g.ids), paths: new Set(g.paths), versions: new Set(g.versions) };
    for (let i = out.length - 1; i >= 0; i--) {
      const o = out[i]!;
      if ([...o.ids].some((x) => cur.ids.has(x))) {
        cur = { ids: new Set([...cur.ids, ...o.ids]), paths: new Set([...cur.paths, ...o.paths]), versions: new Set([...cur.versions, ...o.versions]) };
        out.splice(i, 1);
      }
    }
    out.push(cur);
  }
  return out;
}

const ecoOfAlert = (a: DependabotAlertLike) => a.ecosystem ?? `gh:${a.githubEcosystem}`;

export function compareWithDependabot(input: CompareInput): CrosscheckRow[] {
  const widen = (ids: Iterable<string>) => {
    const s = new Set<string>();
    for (const i of ids) {
      const u = i.toUpperCase();
      s.add(u);
      for (const a of input.aliasesOf?.(u) ?? []) s.add(a.toUpperCase());
    }
    return s;
  };
  const key = (eco: string, pkg: string) => `${eco}\0${normalizeCrosscheckPackage(eco, pkg)}`;
  const ours = new Map<string, { eco: string; pkg: string; groups: Group[] }>();
  for (const f of input.findings) {
    const k = key(f.ecosystem, f.package);
    const e = ours.get(k) ?? { eco: f.ecosystem, pkg: normalizeCrosscheckPackage(f.ecosystem, f.package), groups: [] };
    e.groups.push({ ids: widen([f.advisoryId, ...f.aliases]), paths: new Set([f.manifestPath]), versions: new Set([f.version]) });
    ours.set(k, e);
  }
  const theirs = new Map<string, { eco: string; pkg: string; groups: Group[] }>();
  for (const a of input.alerts) {
    const eco = ecoOfAlert(a);
    const k = key(eco, a.package);
    const e = theirs.get(k) ?? { eco, pkg: normalizeCrosscheckPackage(eco, a.package), groups: [] };
    e.groups.push({ ids: widen([a.ghsaId, ...a.ids]), paths: new Set([a.manifestPath]), versions: new Set() });
    theirs.set(k, e);
  }
  const inventory = new Map<string, CrosscheckComponent[]>();
  for (const c of input.inventory ?? []) {
    const k = key(c.ecosystem, c.package);
    inventory.set(k, [...(inventory.get(k) ?? []), c]);
  }

  const rows: CrosscheckRow[] = [];
  const firstPath = (g: Group) => [...g.paths].sort(cmp)[0] ?? '';
  // Lowest version string we hold for the group (several versions of one package = several findings; keep one row).
  const versionOf = (g: Group) => [...g.versions].sort(cmp)[0] ?? null;
  for (const k of [...new Set([...ours.keys(), ...theirs.keys()])].sort(cmp)) {
    const o = ours.get(k);
    const t = theirs.get(k);
    const eco = (o ?? t)!.eco;
    const pkg = (o ?? t)!.pkg;
    const og = mergeGroups(o?.groups ?? []);
    const tg = mergeGroups(t?.groups ?? []);
    for (const g of og) {
      const j = tg.findIndex((x) => [...x.ids].some((i) => g.ids.has(i)));
      if (j >= 0) {
        const m = tg.splice(j, 1)[0]!;
        rows.push({ ecosystem: eco, package: pkg, version: versionOf(g), advisoryId: canonicalAdvisoryId(new Set([...g.ids, ...m.ids])), manifestPath: firstPath(g), verdict: 'both' });
      } else {
        rows.push({ ecosystem: eco, package: pkg, version: versionOf(g), advisoryId: canonicalAdvisoryId(g.ids), manifestPath: firstPath(g), verdict: 'only-cvecatcher' });
      }
    }
    for (const g of tg) {
      const path = firstPath(g);
      const comps = inventory.get(k) ?? [];
      const sameFile = comps.filter((c) => c.manifestPath === path || dirOf(c.manifestPath) === dirOf(path));
      const version = [...(sameFile.length ? sameFile : comps)].map((c) => c.version).sort(cmp)[0] ?? null;
      rows.push({ ecosystem: eco, package: pkg, version, advisoryId: canonicalAdvisoryId(g.ids), manifestPath: path, verdict: 'only-dependabot' });
    }
  }
  return sortCrosscheckRows(dedupe(rows));
}

const dirOf = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');

/** Rows are keyed by (ecosystem, package, advisory id, manifest path); keep the strongest verdict on a collision. */
function dedupe(rows: CrosscheckRow[]): CrosscheckRow[] {
  const rank: Record<CrosscheckVerdict, number> = { both: 0, 'only-cvecatcher': 1, 'only-dependabot': 2 };
  const m = new Map<string, CrosscheckRow>();
  for (const r of rows) {
    const k = [r.ecosystem, r.package, r.advisoryId, r.manifestPath].join('\0');
    const p = m.get(k);
    if (!p || rank[r.verdict] < rank[p.verdict]) m.set(k, r);
  }
  return [...m.values()];
}

export function sortCrosscheckRows(rows: CrosscheckRow[]): CrosscheckRow[] {
  return rows.sort((a, b) => cmp(a.ecosystem, b.ecosystem) || cmp(a.package, b.package) || cmp(a.advisoryId, b.advisoryId)
    || cmp(a.manifestPath, b.manifestPath) || cmp(a.verdict, b.verdict));
}

export interface CrosscheckCounts { both: number; onlyDependabot: number; onlyCvecatcher: number }

/** both / (both + only-dependabot): the share of Dependabot's alerts we also report; null when Dependabot has none. */
export function recallVsDependabot(c: CrosscheckCounts): number | null {
  const n = c.both + c.onlyDependabot;
  return n ? c.both / n : null;
}

export function countCrosscheck(rows: readonly CrosscheckRow[]): { total: CrosscheckCounts; byEcosystem: Record<string, CrosscheckCounts> } {
  const zero = (): CrosscheckCounts => ({ both: 0, onlyDependabot: 0, onlyCvecatcher: 0 });
  const total = zero();
  const byEcosystem: Record<string, CrosscheckCounts> = {};
  const field = { both: 'both', 'only-dependabot': 'onlyDependabot', 'only-cvecatcher': 'onlyCvecatcher' } as const;
  for (const r of rows) {
    total[field[r.verdict]]++;
    (byEcosystem[r.ecosystem] ??= zero())[field[r.verdict]]++;
  }
  return { total, byEcosystem: Object.fromEntries(Object.entries(byEcosystem).sort(([a], [b]) => cmp(a, b))) };
}

/** Label the customer sees on an alert only GitHub reports. */
export const UNCONFIRMED_LABEL = 'reported by GitHub, not yet confirmed by cvecatcher';

/**
 * An extra, clearly labelled finding for the customer: a vulnerability GitHub's Dependabot reports on this repo that
 * we do not (yet). Not a contract Finding (no lifecycle, no fix, no owner): see the PR's contract-change request.
 */
export interface UnconfirmedFinding {
  source: 'github-dependabot';
  label: typeof UNCONFIRMED_LABEL;
  confidence: 'unconfirmed';
  ecosystem: string;
  package: string;
  version: string | null;
  advisoryId: string;
  manifestPath: string;
}

export function unconfirmedFindings(rows: readonly CrosscheckRow[]): UnconfirmedFinding[] {
  return rows.filter((r) => r.verdict === 'only-dependabot').map((r) => ({
    source: 'github-dependabot', label: UNCONFIRMED_LABEL, confidence: 'unconfirmed',
    ecosystem: r.ecosystem, package: r.package, version: r.version, advisoryId: r.advisoryId, manifestPath: r.manifestPath,
  }));
}
