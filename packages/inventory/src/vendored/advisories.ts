/**
 * Advisory side of vendored-library matching (pure mapping + an OSV fetch the integrator can call).
 *
 * NVD lags weeks behind (dogfood: all 9 current OpenSSL CVEs were "Awaiting Analysis" with no CPE configuration), so
 * vendored libraries also need OSV's GIT-ecosystem records (built from CVE 5 records the day they are published).
 * Those records have no package, only `ranges[{type:'GIT', repo}]` and a `versions` list of upstream TAGS. Our OSV
 * mapper drops them (no package). osvGitAffectedToCpe() turns them into CPE-keyed AffectedRanges, using the rule
 * table's repo -> CPE and tag -> version knowledge, so DefaultMatcher matches them against vendored assets by CPE with
 * the generic version scheme. Only the enumerated `versions` are used: commit ranges cannot be evaluated without the
 * upstream history, and `database_specific.unresolved_ranges` are unvalidated.
 */
import type { AffectedRange, HttpClient } from '@cvecatcher/contracts';
import type { DetectedLibrary } from './detect.js';
import { canonicalRepoUrl, rulesByRepo, VENDORED_RULES, type VendoredRule } from './rules.js';

/** The subset of an OSV `affected[]` entry this module reads (structurally compatible with advisory-plane's OsvAffected). */
export interface OsvGitAffected {
  package?: { ecosystem: string; name: string };
  ranges?: { type: string; repo?: string; events?: unknown[] }[];
  versions?: string[];
}

export interface OsvGitRecord {
  id: string;
  modified: string;
  aliases?: string[];
  affected?: OsvGitAffected[];
  [k: string]: unknown;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** Version for an upstream tag per the rule; falls back to a bare "v1.2.3" / "1.2.3". */
export function versionFromTag(rule: VendoredRule, tag: string): string | null {
  const v = rule.fromTag ? rule.fromTag(tag) : /^v?(\d+(?:\.\d+)*)$/.exec(tag)?.[1] ?? null;
  return v && /^\d/.test(v) ? v : null;
}

/** Release tag of a version per the rule (default "v<version>"). */
export function tagForVersion(rule: VendoredRule, version: string): string {
  return rule.tag ? rule.tag(version) : `v${version}`;
}

/**
 * OSV GIT `affected[]` -> CPE AffectedRanges, one per (affected entry, CPE of the rule). Entries with a package
 * (ecosystem records), unknown repos, or no enumerated versions are skipped. Pure and deterministic.
 */
export function osvGitAffectedToCpe(
  affected: readonly OsvGitAffected[] | undefined,
  opts: { origin?: string; rules?: readonly VendoredRule[] } = {},
): AffectedRange[] {
  const byRepo = rulesByRepo(opts.rules ?? VENDORED_RULES);
  const out: AffectedRange[] = [];
  for (const a of affected ?? []) {
    if (a.package) continue;
    const repos = [...new Set((a.ranges ?? []).filter((r) => r.type === 'GIT' && r.repo).map((r) => canonicalRepoUrl(r.repo!)))].sort(cmp);
    const rule = repos.map((r) => byRepo.get(r)).find((r) => r !== undefined);
    if (!rule || rule.cpes.length === 0) continue;
    // An entry that spans several repos (e.g. mbedtls + tf-psa-crypto) lists the tags of all of them in one `versions`
    // array ("v1.0.0" there is tf-psa-crypto's). Then only tags in this library's own canonical form are trusted.
    const strict = repos.length > 1;
    const versions = [...new Set((a.versions ?? []).map((t) => {
      const v = versionFromTag(rule, t);
      return v !== null && (!strict || tagForVersion(rule, v) === t) ? v : null;
    }).filter((v): v is string => v !== null))].sort(cmp);
    if (versions.length === 0) continue;
    for (const c of rule.cpes) {
      out.push({
        cpe: `cpe:2.3:a:${c.vendor}:${c.product}:*:*:*:*:*:*:*:*`,
        ranges: [],
        versions,
        ...(opts.origin ? { origin: opts.origin } : {}),
      });
    }
  }
  return out;
}

// ------------------------------------------------------------------ OSV queries
export type OsvQuery = { commit: string } | { package: { name: string; ecosystem: 'GIT' }; version: string };

/**
 * OSV queries for detected libraries: by release TAG (from the header version) for every repo spelling of the rule,
 * or by declared commit when no version is known. A declared header version is preferred over a metadata revision
 * (dogfood: README.chromium revisions of Chromium's zlib fork resolve to an older upstream commit).
 * Sorted and de-duplicated.
 */
export function osvQueriesFor(libs: readonly DetectedLibrary[], rules: readonly VendoredRule[] = VENDORED_RULES): OsvQuery[] {
  const out = new Map<string, OsvQuery>();
  for (const l of libs) {
    if (l.testOnly) continue;
    const rule = rules.find((r) => r.id === l.ruleId);
    if (l.version !== null && rule) {
      for (const repo of rule.repos ?? []) {
        const q: OsvQuery = { package: { name: repo, ecosystem: 'GIT' }, version: tagForVersion(rule, l.version) };
        out.set(JSON.stringify(q), q);
      }
    } else if (l.version === null && l.revision && /^[0-9a-f]{40}$/.test(l.revision)) {
      const q: OsvQuery = { commit: l.revision };
      out.set(JSON.stringify(q), q);
    }
  }
  return [...out.entries()].sort((a, b) => cmp(a[0], b[0])).map(([, q]) => q);
}

export interface FetchOsvGitOptions {
  http: HttpClient;
  baseUrl?: string;
  timeoutMs?: number;
}

/**
 * POST /v1/querybatch with the queries, then GET /v1/vulns/{id} for each distinct id (sorted). Returns the full OSV
 * records; the caller maps them with the regular OSV mapper and adds osvGitAffectedToCpe(record.affected).
 * Works with RecordedHttpClient (one POST + GETs).
 */
export async function fetchOsvGitRecords(queries: readonly OsvQuery[], opts: FetchOsvGitOptions): Promise<OsvGitRecord[]> {
  if (queries.length === 0) return [];
  const base = (opts.baseUrl ?? 'https://api.osv.dev').replace(/\/+$/, '');
  const json = async (res: { status: number; body: Uint8Array }, what: string): Promise<unknown> => {
    if (res.status !== 200) throw new Error(`OSV ${what} returned HTTP ${res.status}`);
    return JSON.parse(new TextDecoder().decode(res.body)) as unknown;
  };
  const ids = new Set<string>();
  for (let i = 0; i < queries.length; i += 1000) {
    const res = await opts.http.request({
      method: 'POST', url: `${base}/v1/querybatch`, headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries: queries.slice(i, i + 1000) }), timeoutMs: opts.timeoutMs ?? 60_000,
    });
    const body = (await json(res, 'querybatch')) as { results?: { vulns?: { id?: unknown }[] }[] };
    for (const r of body.results ?? []) for (const v of r.vulns ?? []) if (typeof v.id === 'string') ids.add(v.id);
  }
  const out: OsvGitRecord[] = [];
  for (const id of [...ids].sort(cmp)) {
    const res = await opts.http.request({ method: 'GET', url: `${base}/v1/vulns/${encodeURIComponent(id)}`, timeoutMs: opts.timeoutMs ?? 60_000 });
    const rec = (await json(res, 'vulns')) as OsvGitRecord;
    if (rec && typeof rec.id === 'string') out.push(rec);
  }
  return out;
}
