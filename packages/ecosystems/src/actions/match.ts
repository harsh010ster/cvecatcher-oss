/**
 * GitHub Actions advisories (OSV ecosystem "GitHub Actions", GHSA ecosystem "actions") matched against the
 * action assets the inventory reads from workflows (`pkg:github/<owner>/<repo>@<ref>`, see
 * @cvecatcher/inventory actions.ts).
 *
 * Why here and not in the matcher: `Ecosystem` has no GitHub Actions member yet (contracts are frozen for this WP), so
 * the advisory plane drops these OSV records and the matcher cannot evaluate the assets. This module is the complete,
 * pure evaluation the integrator wires in once the contract grows `'github-actions'` (PR "Contract-change requests"):
 * it reads raw OSV records (the OSV dump for "GitHub Actions" is a normal per-ecosystem zip) and returns findings.
 *
 * Version semantics (what a workflow runs):
 *  - exact (`v4.1.7`, or a SHA pin whose comment names `v4.1.7`): OSV range events, versions compared numerically
 *    with or without a leading "v";
 *  - moving tag (`v4`, `v4.1`): runs the newest release of that line. It is affected only when the whole line is
 *    affected, i.e. an affected interval covers the line and no fix was released inside it; if a fix exists inside the
 *    line, the moving tag has picked it up (not affected);
 *  - unresolved (branch, bare SHA, expression): never matched (`unknown`), counted by coverage instead.
 * Pure and deterministic: output is sorted.
 */

export const ACTIONS_OSV_ECOSYSTEM = 'GitHub Actions';
export const ACTIONS_GHSA_ECOSYSTEM = 'actions';
/** purl type the inventory uses for actions (as cdxgen does). */
export const ACTIONS_PURL_TYPE = 'github';

/** The part of an OSV record this module reads. */
export interface OsvActionRecord {
  id: string;
  aliases?: string[];
  summary?: string;
  withdrawn?: string;
  affected?: {
    package?: { ecosystem?: string; name?: string };
    ranges?: { type?: string; events?: Record<string, string>[] }[];
    versions?: string[];
  }[];
}

/** An action asset, as the inventory writes it (only the fields read here). */
export interface ActionAssetLike {
  id: string;
  name: string;
  version: string;
  purl?: string;
  versionStatus?: 'exact' | 'range' | 'unresolved';
}

export type ActionVerdict = 'affected' | 'not-affected' | 'unknown';

export interface ActionFinding {
  assetId: string;
  /** OSV id (GHSA-...). */
  advisoryId: string;
  aliases: string[];
  /** `owner/repo`, lower-case. */
  action: string;
  version: string;
  /** Lowest fixed release above the version, when the advisory names one. */
  fixedIn?: string;
  /** The asset is a moving tag (`v4`) whose whole release line is affected. */
  movingTag: boolean;
}

/** Numeric parts of a version ("v4.1.7" -> [4,1,7]; pre-release suffix ignored for ordering, kept as a tie-break). */
function parts(v: string): { nums: number[]; pre: string } | null {
  const m = /^v?(\d+(?:\.\d+)*)(?:[-+]([0-9A-Za-z.-]+))?$/.exec(v.trim());
  if (!m) return null;
  return { nums: m[1]!.split('.').map(Number), pre: m[2] ?? '' };
}

/** Compares two action versions; null when either is not a version. A pre-release sorts before its release. */
export function compareActionVersions(a: string, b: string): number | null {
  const x = parts(a);
  const y = parts(b);
  if (!x || !y) return null;
  for (let i = 0; i < Math.max(x.nums.length, y.nums.length, 3); i++) {
    const d = (x.nums[i] ?? 0) - (y.nums[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  if (x.pre === y.pre) return 0;
  if (!x.pre) return 1;
  if (!y.pre) return -1;
  return x.pre < y.pre ? -1 : 1;
}

interface Interval { lo?: string; hi?: string; hiInclusive: boolean }

/** Affected intervals of one OSV range (SEMVER/ECOSYSTEM events, in order). GIT ranges are not version ranges. */
function intervals(events: readonly Record<string, string>[]): Interval[] {
  const out: Interval[] = [];
  let open: string | undefined;
  let isOpen = false;
  for (const e of events) {
    if (e['introduced'] !== undefined) { open = e['introduced'] === '0' ? undefined : e['introduced']; isOpen = true; }
    else if (e['fixed'] !== undefined && isOpen) { out.push({ ...(open ? { lo: open } : {}), hi: e['fixed'], hiInclusive: false }); isOpen = false; }
    else if (e['last_affected'] !== undefined && isOpen) { out.push({ ...(open ? { lo: open } : {}), hi: e['last_affected'], hiInclusive: true }); isOpen = false; }
  }
  if (isOpen) out.push({ ...(open ? { lo: open } : {}), hiInclusive: false });
  return out;
}

function inInterval(v: string, i: Interval): boolean | null {
  if (i.lo) { const c = compareActionVersions(v, i.lo); if (c === null) return null; if (c < 0) return false; }
  if (i.hi) { const c = compareActionVersions(v, i.hi); if (c === null) return null; if (i.hiInclusive ? c > 0 : c >= 0) return false; }
  return true;
}

/** The release line a moving tag stands for: "v4" -> [4], "v4.1" -> [4,1]. */
function lineOf(tag: string): number[] | null {
  const m = /^v?(\d+)(?:\.(\d+))?$/.exec(tag.trim());
  return m ? [Number(m[1]), ...(m[2] !== undefined ? [Number(m[2])] : [])] : null;
}

/** First and (exclusive) next-line versions of a release line: [4] -> 4.0.0 .. 5.0.0; [4,1] -> 4.1.0 .. 4.2.0. */
function lineBounds(line: number[]): { first: string; next: string } {
  return line.length === 1
    ? { first: `${line[0]}.0.0`, next: `${line[0]! + 1}.0.0` }
    : { first: `${line[0]}.${line[1]}.0`, next: `${line[0]}.${line[1]! + 1}.0` };
}

/** Whether one asset version is affected by one OSV `affected` entry (ranges + versions). */
export function actionVersionAffected(
  version: string, status: ActionAssetLike['versionStatus'], affected: NonNullable<OsvActionRecord['affected']>[number],
): ActionVerdict {
  if (status === 'unresolved') return 'unknown';
  const ivs = (affected.ranges ?? []).filter((r) => r.type !== 'GIT').flatMap((r) => intervals(r.events ?? []));
  if (status === 'range') {
    const line = lineOf(version);
    if (!line) return 'unknown';
    const { first, next } = lineBounds(line);
    // Affected when one interval covers the whole line: starts at or before its first release and is not closed inside it.
    for (const i of ivs) {
      const startsBefore = !i.lo || (compareActionVersions(i.lo, first) ?? 1) <= 0;
      const endsAfter = !i.hi || (compareActionVersions(i.hi, next) ?? -1) >= 0;
      if (startsBefore && endsAfter) return 'affected';
    }
    return 'not-affected';
  }
  if ((affected.versions ?? []).some((v) => compareActionVersions(v, version) === 0)) return 'affected';
  let unknown = false;
  for (const i of ivs) {
    const r = inInterval(version, i);
    if (r === true) return 'affected';
    if (r === null) unknown = true;
  }
  return unknown ? 'unknown' : 'not-affected';
}

/** Lowest `fixed` event above `version` across the entry's ranges. */
function fixedAbove(version: string, affected: NonNullable<OsvActionRecord['affected']>[number]): string | undefined {
  const fixes = (affected.ranges ?? []).flatMap((r) => (r.events ?? []).map((e) => e['fixed']).filter((f): f is string => !!f));
  const base = lineOf(version) ? lineBounds(lineOf(version)!).first : version;
  const above = fixes.filter((f) => (compareActionVersions(f, base) ?? -1) > 0).sort((a, b) => compareActionVersions(a, b) ?? 0);
  return above[0];
}

/** `owner/repo` of an action asset (name, or the purl's namespace/name), lower-case. */
export function actionNameOf(a: Pick<ActionAssetLike, 'name' | 'purl'>): string {
  const m = a.purl ? /^pkg:github\/([^/@?#]+)\/([^/@?#]+)/i.exec(a.purl) : null;
  return (m ? `${decodeURIComponent(m[1]!)}/${decodeURIComponent(m[2]!)}` : a.name).toLowerCase();
}

/** True for an asset the inventory wrote for a GitHub Action. */
export function isActionAsset(a: Pick<ActionAssetLike, 'purl'>): boolean {
  return !!a.purl && /^pkg:github\//i.test(a.purl);
}

/** Findings for the action assets against the OSV records (withdrawn records and other ecosystems ignored). Sorted. */
export function matchActionAdvisories(assets: readonly ActionAssetLike[], records: readonly OsvActionRecord[]): ActionFinding[] {
  const byName = new Map<string, { rec: OsvActionRecord; aff: NonNullable<OsvActionRecord['affected']>[number] }[]>();
  for (const rec of records) {
    if (rec.withdrawn) continue;
    for (const aff of rec.affected ?? []) {
      if (aff.package?.ecosystem !== ACTIONS_OSV_ECOSYSTEM || !aff.package.name) continue;
      // OSV names sub-path actions by their repository ("github/codeql-action/init" -> "github/codeql-action").
      const name = aff.package.name.toLowerCase().split('/').slice(0, 2).join('/');
      byName.set(name, [...(byName.get(name) ?? []), { rec, aff }]);
    }
  }
  const out = new Map<string, ActionFinding>();
  for (const a of assets) {
    if (!isActionAsset(a)) continue;
    const name = actionNameOf(a);
    for (const { rec, aff } of byName.get(name) ?? []) {
      if (actionVersionAffected(a.version, a.versionStatus, aff) !== 'affected') continue;
      const key = `${a.id}\u0000${rec.id}`;
      if (out.has(key)) continue;
      const fixedIn = fixedAbove(a.version, aff);
      out.set(key, {
        assetId: a.id, advisoryId: rec.id, aliases: [...(rec.aliases ?? [])].sort(), action: name, version: a.version,
        ...(fixedIn ? { fixedIn } : {}), movingTag: a.versionStatus === 'range',
      });
    }
  }
  return [...out.values()].sort((x, y) => (x.assetId < y.assetId ? -1 : x.assetId > y.assetId ? 1 : x.advisoryId < y.advisoryId ? -1 : x.advisoryId > y.advisoryId ? 1 : 0));
}
