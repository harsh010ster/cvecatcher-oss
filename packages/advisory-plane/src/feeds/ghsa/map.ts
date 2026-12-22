/**
 * GitHub global security advisory (REST `GET /advisories`) -> normalized Advisory. Pure.
 * Schema: https://docs.github.com/en/rest/security-advisories/global-advisories
 */
import { ECOSYSTEM_INFO, ECOSYSTEMS, type AffectedRange, type Advisory, type CvssScore, type Ecosystem, type EcosystemInfo, type VersionRange } from '@cvecatcher/contracts';
import { canonicalId, sortedUnique } from '../osv/common.js';
import { cvssFromVector } from '../osv/cvss.js';
import { convertGhsaRange } from './range.js';

// ---- the subset of the GitHub response we read ----
export interface GhsaCvss {
  vector_string: string | null;
  score: number | null;
}
export interface GhsaVulnerability {
  package: { ecosystem: string; name: string | null } | null;
  vulnerable_version_range: string | null;
  /** A string in the global-advisories API (an object `{identifier}` in older/other endpoints). */
  first_patched_version: string | { identifier: string } | null;
  vulnerable_functions?: string[] | null;
}
export interface GhsaAdvisory {
  ghsa_id: string;
  cve_id: string | null;
  url?: string;
  html_url?: string;
  type?: 'reviewed' | 'unreviewed' | 'malware';
  summary: string;
  description?: string | null;
  severity?: string;
  identifiers?: { type: string; value: string }[];
  references?: (string | { url: string })[] | null;
  published_at: string;
  updated_at: string;
  github_reviewed_at?: string | null;
  nvd_published_at?: string | null;
  withdrawn_at?: string | null;
  vulnerabilities?: GhsaVulnerability[] | null;
  cvss?: GhsaCvss | null;
  cvss_severities?: { cvss_v3?: GhsaCvss | null; cvss_v4?: GhsaCvss | null } | null;
}

/** GitHub ecosystem -> our Ecosystem. Everything else (composer, erlang, actions, pub, swift, other) is skipped. */
/** GHSA ecosystem name -> our ecosystem, from the ecosystem table (contracts v0.5 ECOSYSTEM_INFO.ghsaName). */
export const GHSA_ECOSYSTEMS: Readonly<Record<string, Ecosystem>> = Object.freeze(
  Object.fromEntries(ECOSYSTEMS.flatMap((e) => { const g = (ECOSYSTEM_INFO[e] as EcosystemInfo).ghsaName; return g ? [[g, e] as const] : []; })),
);

export function mapGhsaEcosystem(e: string): Ecosystem | undefined {
  const k = e.toLowerCase();
  return Object.prototype.hasOwnProperty.call(GHSA_ECOSYSTEMS, k) ? GHSA_ECOSYSTEMS[k] : undefined;
}

/** OSV uses SEMVER ranges for npm, Go and crates.io and ECOSYSTEM ranges elsewhere; we mirror that. */
function rangeType(e: Ecosystem): VersionRange['type'] {
  return e === 'npm' || e === 'go' || e === 'cargo' ? 'SEMVER' : 'ECOSYSTEM';
}

/** Package URL without a version, in the form OSV uses. */
export function packagePurl(e: Ecosystem, name: string): string | undefined {
  const enc = (s: string) => encodeURIComponent(s);
  switch (e) {
    case 'npm':
      return name.startsWith('@') && name.includes('/')
        ? `pkg:npm/${enc(name.slice(0, name.indexOf('/')))}/${enc(name.slice(name.indexOf('/') + 1))}`
        : `pkg:npm/${enc(name)}`;
    case 'pypi':
      return `pkg:pypi/${enc(name.toLowerCase().replace(/[-_.]+/g, '-'))}`;
    case 'maven': {
      const [group, artifact] = name.split(':');
      return group && artifact ? `pkg:maven/${enc(group)}/${enc(artifact)}` : undefined;
    }
    case 'go':
      return `pkg:golang/${name.split('/').map(enc).join('/')}`;
    case 'cargo':
      return `pkg:cargo/${enc(name)}`;
    case 'nuget':
      return `pkg:nuget/${enc(name)}`;
    case 'rubygems':
      return `pkg:gem/${enc(name)}`;
    default:
      return undefined;
  }
}

function patchedVersion(v: GhsaVulnerability['first_patched_version']): string | null {
  if (!v) return null;
  return typeof v === 'string' ? v : v.identifier ?? null;
}

export function mapGhsaVulnerability(v: GhsaVulnerability): AffectedRange | null {
  if (!v.package?.name) return null;
  const ecosystem = mapGhsaEcosystem(v.package.ecosystem);
  if (!ecosystem) return null;
  const { ranges, versions } = convertGhsaRange(v.vulnerable_version_range, rangeType(ecosystem), patchedVersion(v.first_patched_version));
  const out: AffectedRange = { ecosystem, packageName: v.package.name, ranges };
  const purl = packagePurl(ecosystem, v.package.name);
  if (purl) out.purl = purl;
  if (versions.length) out.versions = versions;
  const symbols = sortedUnique((v.vulnerable_functions ?? []).map((s) => s.trim()).filter((s) => s.length > 0));
  if (symbols.length) out.vulnerableSymbols = symbols;
  return out;
}

function mapCvss(a: GhsaAdvisory): CvssScore[] {
  const candidates = [a.cvss_severities?.cvss_v3, a.cvss_severities?.cvss_v4, a.cvss];
  const out: CvssScore[] = [];
  for (const c of candidates) {
    if (!c?.vector_string) continue;
    const s = cvssFromVector(c.vector_string, c.score);
    if (s && !out.some((o) => o.vector === s.vector)) out.push(s);
  }
  return out;
}

function mapReferences(a: GhsaAdvisory): { type: string; url: string }[] {
  const out: { type: string; url: string }[] = [];
  const seen = new Set<string>();
  const add = (type: string, url: string | undefined) => {
    if (!url || seen.has(url)) return;
    seen.add(url);
    out.push({ type, url });
  };
  add('ADVISORY', a.html_url);
  for (const r of a.references ?? []) add('WEB', typeof r === 'string' ? r : r.url);
  return out;
}

/** Returns null when no vulnerability is in a supported ecosystem. */
export function mapGhsaAdvisory(a: GhsaAdvisory): Advisory | null {
  // Ranges of an unreviewed advisory are marked `reviewed: false` (local extension until contracts carry review
  // status), so matching labels them 'unreviewed-source'. Absent = reviewed, as for every other source.
  const unreviewed = a.type === 'unreviewed';
  const affected = (a.vulnerabilities ?? []).map(mapGhsaVulnerability).filter((x): x is AffectedRange => x !== null)
    .map((x) => (unreviewed ? { ...x, origin: a.ghsa_id, reviewed: false } : { ...x, origin: a.ghsa_id }));
  if (affected.length === 0) return null;
  const ids = [a.ghsa_id, ...(a.cve_id ? [a.cve_id] : []), ...(a.identifiers ?? []).map((i) => i.value)];
  const { id, aliases } = canonicalId(ids);
  const adv: Advisory = {
    id,
    aliases,
    sources: ['ghsa'],
    summary: a.summary?.trim() || a.ghsa_id,
    published: a.published_at,
    modified: a.updated_at,
    cvss: mapCvss(a),
    affected,
    references: mapReferences(a),
  };
  if (a.description) adv.details = a.description;
  if (a.withdrawn_at) adv.withdrawn = a.withdrawn_at;
  if (a.type === 'malware') adv.malicious = true;
  return adv;
}
