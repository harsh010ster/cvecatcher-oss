/**
 * OSV schema (https://ossf.github.io/osv-schema/) -> normalized Advisory.
 * Pure and deterministic.
 */
import { ECOSYSTEM_INFO, ECOSYSTEMS, type AffectedRange, type Advisory, type CvssScore, type Distro, type Ecosystem, type RangeEvent, type VersionRange } from '@cvecatcher/contracts';
import { canonicalId, sortedUnique } from './common.js';
import { cvssFromVector } from './cvss.js';
import { isSemverRange, normalizeSemverBound } from './normalize.js';

// ---- the subset of the OSV schema we read ----
export interface OsvEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
  limit?: string;
}
export interface OsvRange {
  type: string;
  repo?: string;
  events: OsvEvent[];
}
export interface OsvAffected {
  package?: { ecosystem: string; name: string; purl?: string };
  ranges?: OsvRange[];
  versions?: string[];
  ecosystem_specific?: Record<string, unknown>;
  database_specific?: Record<string, unknown>;
}
export interface OsvRecord {
  schema_version?: string;
  id: string;
  modified: string;
  published?: string;
  withdrawn?: string;
  aliases?: string[];
  /** OSV 1.7: the upstream vulnerabilities a distro record is derived from (DEBIAN-CVE-2023-4911 -> CVE-2023-4911). */
  upstream?: string[];
  related?: string[];
  summary?: string;
  details?: string;
  severity?: { type: string; score: string }[];
  affected?: OsvAffected[];
  references?: { type: string; url: string }[];
  database_specific?: Record<string, unknown>;
}

/** OSV ecosystem name (the part before any ":" suffix) -> our Ecosystem. Everything else is skipped. */
/** OSV ecosystem name -> our ecosystem, from the ecosystem table (contracts v0.5 ECOSYSTEM_INFO.osvNames). */
/**
 * Distro trackers OSV publishes that contracts v0.12 `ECOSYSTEM_INFO.osvNames` does not list yet (contract-change
 * request in the WP-130 PR). Before, every SUSE, openSUSE, Wolfi and Chainguard record was dropped as "unsupported".
 */
export const EXTRA_OSV_DISTRO_ECOSYSTEMS: Readonly<Record<string, Ecosystem>> = Object.freeze({
  SUSE: 'rpm', openSUSE: 'rpm', Wolfi: 'apk', Chainguard: 'apk',
});

/** Exactly the contracts ecosystem table (the worker pins this); the WP-130 extras are consulted by `mapOsvEcosystem`. */
export const OSV_ECOSYSTEMS: Readonly<Record<string, Ecosystem>> = Object.freeze(
  Object.fromEntries(ECOSYSTEMS.flatMap((e) => ECOSYSTEM_INFO[e].osvNames.map((n) => [n, e] as const))),
);

/** OSV ecosystems whose records are per distro release (OS packages). */
export const OSV_DISTRO_ECOSYSTEMS: readonly string[] = [
  ...(['deb', 'apk', 'rpm'] as const).flatMap((e) => [...ECOSYSTEM_INFO[e].osvNames]), ...Object.keys(EXTRA_OSV_DISTRO_ECOSYSTEMS),
].sort();

/** Release key of rolling distributions (Wolfi, Chainguard, openSUSE Tumbleweed): one stream, no releases. */
export const ROLLING_RELEASE = 'rolling';

/**
 * SUSE products whose packages a plain SLES / SLE BCI image installs: the server itself, its SAP flavour (same base) and
 * the modules SLES 15 is assembled from. LTSS/ESPOS streams (fixes a plain image cannot install, like Ubuntu Pro),
 * Micro, HPC and live patching are not keyed (null), as for other distros.
 */
const SUSE_PRODUCT = /^Linux Enterprise (?:Server(?: for SAP [Aa]pplications)?|Module for (?:Basesystem|Server Applications|Containers|Web and Scripting|Development Tools|Python 3|Desktop Applications)) (\d+)(?:\.(\d+)| SP(\d+))?$/;

/**
 * Our Ecosystem for an OSV ecosystem string. For language ecosystems the ":suffix" is irrelevant and dropped; for OS
 * ecosystems it is the distro release, which `osvDistro` returns: never key OS ranges by the ecosystem alone (Debian
 * 11, 12 and 13 ranges for the same package are different answers).
 */
export function mapOsvEcosystem(osvEcosystem: string): Ecosystem | undefined {
  const base = osvEcosystem.split(':')[0] ?? '';
  if (Object.prototype.hasOwnProperty.call(OSV_ECOSYSTEMS, base)) return OSV_ECOSYSTEMS[base];
  return Object.prototype.hasOwnProperty.call(EXTRA_OSV_DISTRO_ECOSYSTEMS, base) ? EXTRA_OSV_DISTRO_ECOSYSTEMS[base] : undefined;
}

export function isOsvDistroEcosystem(osvEcosystem: string): boolean {
  return OSV_DISTRO_ECOSYSTEMS.includes(osvEcosystem.split(':')[0] ?? '');
}

/**
 * The distro release of an OSV OS ecosystem string (contracts v0.4 `Distro`, os-release ID + the release the distro's
 * advisories are keyed by):
 *   "Debian:12" -> debian 12; "Alpine:v3.20" -> alpine 3.20; "Ubuntu:22.04:LTS" / "Ubuntu:24.10" -> ubuntu 22.04 / 24.10;
 *   "Red Hat:enterprise_linux:9::appstream" -> rhel 9; "Rocky Linux:9" -> rocky 9; "AlmaLinux:8" -> almalinux 8;
 *   "SUSE:Linux Enterprise Server 15 SP6" -> sles 15.6; "openSUSE:Leap 15.6" -> opensuse-leap 15.6;
 *   "openSUSE:Tumbleweed", "Wolfi", "Chainguard" -> opensuse-tumbleweed / wolfi / chainguard "rolling".
 * null when the string names no release we can key by: a bare "Debian", Ubuntu Pro/ESM and FIPS streams (fixes a
 * plain image cannot install), Red Hat products other than enterprise_linux (EUS/AUS/E4S minor streams, OpenShift...).
 * undefined for non-OS ecosystems.
 */
export function osvDistro(osvEcosystem: string): Distro | null | undefined {
  const parts = osvEcosystem.split(':');
  const base = parts[0] ?? '';
  const rel = (parts[1] ?? '').trim();
  switch (base) {
    case 'Debian': return /^\d+$/.test(rel) ? { name: 'debian', version: rel } : null;
    case 'Alpine': {
      const m = /^v?(\d+\.\d+)$/.exec(rel);
      return m ? { name: 'alpine', version: m[1]! } : null;
    }
    case 'Ubuntu': {
      const m = /^(\d+\.\d+)$/.exec(rel);
      return m && (parts.length === 2 || (parts.length === 3 && parts[2] === 'LTS')) ? { name: 'ubuntu', version: m[1]! } : null;
    }
    case 'Red Hat': {
      // RHEL 10 streams are written with the minor release ("Red Hat:enterprise_linux:10.3", WP-130 finding: every
      // RHEL 10 entry was dropped); RHEL 8/9 with the major only ("…:9::appstream"). Both key the major release.
      const m = /^(\d+)(?:\.\d+)?$/.exec((parts[2] ?? '').trim());
      return rel === 'enterprise_linux' && m ? { name: 'rhel', version: m[1]! } : null;
    }
    case 'Rocky Linux': return /^\d+$/.test(rel) ? { name: 'rocky', version: rel } : null;
    case 'AlmaLinux': return /^\d+$/.test(rel) ? { name: 'almalinux', version: rel } : null;
    // SUSE, openSUSE, Wolfi, Chainguard (names are os-release IDs, as syft writes them in `distro=`).
    case 'SUSE': {
      const m = parts.length === 2 ? SUSE_PRODUCT.exec(rel) : null;
      return m ? { name: 'sles', version: `${m[1]}.${m[2] ?? m[3] ?? '0'}` } : null;
    }
    case 'openSUSE': {
      if (parts.length !== 2) return null;
      if (rel === 'Tumbleweed') return { name: 'opensuse-tumbleweed', version: ROLLING_RELEASE };
      const m = /^Leap (\d+\.\d+)$/.exec(rel);
      return m ? { name: 'opensuse-leap', version: m[1]! } : null;
    }
    case 'Wolfi': return parts.length === 1 ? { name: 'wolfi', version: ROLLING_RELEASE } : null;
    case 'Chainguard': return parts.length === 1 ? { name: 'chainguard', version: ROLLING_RELEASE } : null;
    default: return undefined;
  }
}

function mapEvent(e: OsvEvent, norm: (v: string) => string): RangeEvent | null {
  if (typeof e.introduced === 'string') return { introduced: norm(e.introduced) };
  if (typeof e.fixed === 'string') return { fixed: norm(e.fixed) };
  if (typeof e.last_affected === 'string') return { last_affected: norm(e.last_affected) };
  if (typeof e.limit === 'string') return { limit: norm(e.limit) };
  return null;
}

const identity = (v: string) => v;

/** SemVer-family bounds are normalised losslessly ("13.0" -> "13.0.0", see normalize.ts). */
function mapRange(r: OsvRange, ecosystem: Ecosystem): VersionRange | null {
  if (r.type !== 'SEMVER' && r.type !== 'ECOSYSTEM' && r.type !== 'GIT') return null;
  const norm = isSemverRange(ecosystem, r.type) ? normalizeSemverBound : identity;
  const events = (r.events ?? []).map((e) => mapEvent(e, norm)).filter((e): e is RangeEvent => e !== null);
  if (!events.length) return null;
  // WP-130 gap (c): a GIT range is meaningless without its repository; kept as an extra field until contracts carry it.
  return r.type === 'GIT' && typeof r.repo === 'string' && r.repo ? ({ type: r.type, repo: r.repo, events } as VersionRange) : { type: r.type, events };
}

/**
 * WP-130 gap (c): an `affected[]` entry without a package but with GIT ranges (OSV's GIT-ecosystem records, converted
 * from CVE 5 records for C/C++ projects: e.g. CVE-2025-66442 for mbedtls) is kept as a package-less range keyed by its
 * repository, so a component pinned to a commit of that repository can be matched (matching: git-ranges.ts). Before,
 * the whole record was dropped. Ranges keep `repo`; `versions` (OSV's enumerated tags) are kept as they are.
 */
export function mapOsvGitAffected(a: OsvAffected): AffectedRange | null {
  if (a.package) return null;
  const ranges = (a.ranges ?? []).filter((r) => r.type === 'GIT' && typeof r.repo === 'string' && r.repo)
    .map((r) => mapRange(r, 'generic')).filter((r): r is VersionRange => r !== null);
  if (!ranges.length) return null;
  const out: AffectedRange = { ranges };
  if (a.versions?.length) out.versions = [...a.versions];
  const symbols = extractSymbols(a.ecosystem_specific, a.database_specific);
  if (symbols.length) out.vulnerableSymbols = symbols;
  return out;
}

const isStringArray = (v: unknown): v is string[] => Array.isArray(v) && v.every((s) => typeof s === 'string');
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * Collects vulnerable symbols from the places OSV databases put them:
 * - Go vulndb: ecosystem_specific.imports[].symbols
 * - RustSec:   ecosystem_specific.affects.functions
 * - generic:   symbols / vulnerable_functions / affected_functions (string arrays)
 * Both ecosystem_specific and database_specific are searched.
 */
export function extractSymbols(...blocks: (Record<string, unknown> | undefined)[]): string[] {
  const out: string[] = [];
  for (const b of blocks) {
    if (!b) continue;
    for (const key of ['symbols', 'vulnerable_functions', 'affected_functions']) {
      const v = b[key];
      if (isStringArray(v)) out.push(...v);
    }
    const imports = b['imports'];
    if (Array.isArray(imports)) {
      for (const imp of imports) if (isRecord(imp) && isStringArray(imp['symbols'])) out.push(...imp['symbols']);
    }
    const affects = b['affects'];
    if (isRecord(affects) && isStringArray(affects['functions'])) out.push(...affects['functions']);
  }
  return sortedUnique(out.map((s) => s.trim()).filter((s) => s.length > 0));
}

export function mapOsvAffected(a: OsvAffected): AffectedRange | null {
  if (!a.package) return mapOsvGitAffected(a);
  const ecosystem = mapOsvEcosystem(a.package.ecosystem);
  if (!ecosystem) return null;
  const distro = osvDistro(a.package.ecosystem);
  if (distro === null) return null; // an OS range without a release cannot be matched safely
  const out: AffectedRange = {
    ecosystem,
    packageName: a.package.name,
    ranges: (a.ranges ?? []).map((r) => mapRange(r, ecosystem)).filter((r): r is VersionRange => r !== null),
  };
  if (distro) out.distro = distro;
  if (a.package.purl) out.purl = a.package.purl;
  if (a.versions && a.versions.length) out.versions = [...a.versions];
  const symbols = extractSymbols(a.ecosystem_specific, a.database_specific);
  if (symbols.length) out.vulnerableSymbols = symbols;
  return out;
}

function mapSeverity(sev: OsvRecord['severity']): CvssScore[] {
  const out: CvssScore[] = [];
  for (const s of sev ?? []) {
    if (s.type !== 'CVSS_V3' && s.type !== 'CVSS_V4') continue;
    const c = cvssFromVector(s.score);
    if (c && !out.some((o) => o.vector === c.vector)) out.push(c);
  }
  return out;
}

function firstLine(text: string | undefined, max = 200): string | undefined {
  const line = text
    ?.split('\n')
    .map((l) => l.replace(/^#+\s*/, '').trim())
    .find((l) => l.length > 0);
  if (!line) return undefined;
  return line.length > max ? `${line.slice(0, max - 1)}…` : line;
}

/**
 * Distro records carry their CVE only in `upstream` (DEBIAN-CVE-2023-4911, UBUNTU-CVE-..., ALPINE-CVE-..., and errata
 * such as RHSA/RLSA/ALSA). When a distro record names exactly ONE upstream CVE, that CVE becomes an alias, so it is
 * the canonical id: findings, KEV/EPSS enrichment and alias merges line up with every other source (and with grype).
 * Errata fixing several CVEs keep their own id: aliasing them would union unrelated CVEs in the store's alias merge.
 */
function derivedUpstreamIds(rec: OsvRecord): string[] {
  if (!(rec.affected ?? []).some((a) => a.package && isOsvDistroEcosystem(a.package.ecosystem))) return [];
  const cves = [...new Set((rec.upstream ?? []).filter((u) => /^CVE-\d{4}-\d+$/.test(u)))];
  return cves.length === 1 ? cves : [];
}

/**
 * Debian (DSA/DLA/DTSA) and Ubuntu (USN) security notices: records whose id is a notice id and whose every affected
 * entry is a Debian or Ubuntu release.
 */
export function isDistroNotice(rec: OsvRecord): boolean {
  if (!/^(DSA|DLA|DTSA|USN)-/.test(rec.id)) return false;
  const ecos = (rec.affected ?? []).map((a) => a.package?.ecosystem ?? '');
  return ecos.length > 0 && ecos.every((e) => /^(Debian|Ubuntu)(:|$)/.test(e));
}

/**
 * The (CVE, source package, release) triples the per-CVE records cover, as compact "cve|pkg|distro:release"
 * strings (see `distroCoverageKey`). A Set of these is what `isRedundantDistroNotice` / `mapOsvRecords` take.
 */
export type DistroCoverage = ReadonlySet<string>;

/** Coverage key of one (CVE, package, release) triple: "CVE-2023-4911|glibc|debian:12". */
export function distroCoverageKey(cve: string, packageName: string, distro: Distro): string {
  return `${cve}|${packageName}|${distro.name}:${distro.version}`;
}

const CVE_RE = /^CVE-\d{4}-\d+$/;
const PER_CVE_RE = /^(?:DEBIAN|UBUNTU)-(CVE-\d{4}-\d+)$/;

/** True for the per-CVE Debian/Ubuntu records (DEBIAN-CVE-*, UBUNTU-CVE-*) whose fixes make notices redundant. */
export function isPerCveDistroRecord(id: string): boolean {
  return PER_CVE_RE.test(id);
}

/** The (package, release) pairs of a record's keyable Debian/Ubuntu entries, deduplicated, in record order. */
function distroPairs(rec: OsvRecord): { packageName: string; distro: Distro }[] {
  const out = new Map<string, { packageName: string; distro: Distro }>();
  for (const a of rec.affected ?? []) {
    if (!a.package || typeof a.package.name !== 'string' || !/^(Debian|Ubuntu)(:|$)/.test(a.package.ecosystem)) continue;
    const distro = osvDistro(a.package.ecosystem);
    if (!distro) continue; // dropped by mapOsvAffected anyway (bare "Debian", Ubuntu Pro/ESM/FIPS)
    out.set(`${a.package.name}|${distro.name}:${distro.version}`, { packageName: a.package.name, distro });
  }
  return [...out.values()];
}

/** Coverage keys a per-CVE record (DEBIAN-CVE-*, UBUNTU-CVE-*) contributes; [] for any other record. */
export function perCveCoverageKeys(rec: OsvRecord): string[] {
  const m = PER_CVE_RE.exec(rec.id);
  if (!m) return [];
  const cve = m[1]!;
  return distroPairs(rec).map((p) => distroCoverageKey(cve, p.packageName, p.distro));
}

/**
 * The CVEs a notice fixes, sorted: CVE ids in `upstream` / `aliases`, plus the CVE of any DEBIAN-CVE-* / UBUNTU-CVE-*
 * id listed there (DSA-5514-1 lists both "CVE-2023-4911" and "DEBIAN-CVE-2023-4911").
 */
export function noticeCves(rec: OsvRecord): string[] {
  const out = new Set<string>();
  for (const id of [...(rec.upstream ?? []), ...(rec.aliases ?? [])]) {
    if (typeof id !== 'string') continue;
    if (CVE_RE.test(id)) out.add(id);
    const m = PER_CVE_RE.exec(id);
    if (m) out.add(m[1]!);
  }
  return [...out].sort();
}

/** Every coverage key a notice fixes (each CVE x each keyable package/release entry), sorted. */
export function distroNoticeKeys(rec: OsvRecord): string[] {
  if (!isDistroNotice(rec)) return [];
  const pairs = distroPairs(rec);
  return sortedUnique(noticeCves(rec).flatMap((cve) => pairs.map((p) => distroCoverageKey(cve, p.packageName, p.distro))));
}

/**
 * Is this Debian/Ubuntu notice redundant (its fixes are all carried by per-CVE records)?
 *
 * - Without `covered` (the incremental feed, offline mirrors: no view of the whole dump) every notice is treated as
 *   redundant, as before WP-81: importing both would report each CVE twice (once under the notice id).
 * - With `covered` (the bulk import's first pass over the dump), a notice is redundant only if every
 *   (CVE, package, release) it fixes is covered. A notice that names no CVE is never redundant.
 */
export function isRedundantDistroNotice(rec: OsvRecord, covered?: DistroCoverage): boolean {
  if (!isDistroNotice(rec)) return false;
  if (!covered) return true;
  if (!noticeCves(rec).length) return false;
  return distroNoticeKeys(rec).every((k) => covered.has(k));
}

export function isMaliciousId(id: string): boolean {
  return /^MAL-/i.test(id);
}

/**
 * Maps one OSV record. Returns null when no affected package is in a supported ecosystem.
 * `affected` entries in unsupported ecosystems are dropped. Debian/Ubuntu notices are skipped (no coverage known):
 * use `mapOsvRecords` with the dump's coverage to keep the notices whose fixes no per-CVE record carries.
 */
export function mapOsvRecord(rec: OsvRecord): Advisory | null {
  if (isRedundantDistroNotice(rec)) return null;
  return mapCore(rec, rec.affected ?? [], [rec.id, ...(rec.aliases ?? []), ...derivedUpstreamIds(rec)], false);
}

/**
 * Maps one OSV record against the per-CVE coverage of its dump. Any record other than a Debian/Ubuntu notice
 * maps exactly like `mapOsvRecord` (zero or one advisory). A notice yields:
 * - nothing when every (CVE, package, release) it fixes is covered by a DEBIAN-CVE-* / UBUNTU-CVE-* record;
 * - one advisory per CVE with an uncovered triple, id = that CVE, holding only the uncovered entries (origin = the
 *   notice id) and no other alias. The notice id is not an alias: two such advisories sharing it, or one sharing
 *   it with the covered CVEs, would be unioned by the store's alias merge (see derivedUpstreamIds);
 * - one advisory under the notice's own id when it names no CVE.
 * The output is sorted by id and deterministic.
 */
export function mapOsvRecords(rec: OsvRecord, covered?: DistroCoverage): Advisory[] {
  if (!covered || !isDistroNotice(rec)) {
    const adv = mapOsvRecord(rec);
    return adv ? [adv] : [];
  }
  const cves = noticeCves(rec);
  if (!cves.length) {
    const adv = mapCore(rec, rec.affected ?? [], [rec.id], true);
    return adv ? [adv] : [];
  }
  const out: Advisory[] = [];
  for (const cve of cves) {
    const entries = (rec.affected ?? []).filter((a) => {
      const distro = a.package ? osvDistro(a.package.ecosystem) : null;
      return !!distro && !covered.has(distroCoverageKey(cve, a.package!.name, distro));
    });
    if (!entries.length) continue;
    const adv = mapCore(rec, entries, [cve], true);
    if (adv) out.push(adv);
  }
  return out.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

/**
 * Shared mapper for `entries` of `rec` under the ids `allIds` (canonical id + aliases). `notice`: a WP-81 notice
 * advisory, keyed by one of its CVEs (or by its own id when it names none).
 */
function mapCore(rec: OsvRecord, entries: readonly OsvAffected[], allIds: string[], notice: boolean): Advisory | null {
  // contracts v0.3: tag ranges with the source record so alias merges union them instead of overwriting.
  let affected = entries.map(mapOsvAffected).filter((a): a is AffectedRange => a !== null).map((a) => ({ ...a, origin: rec.id }));
  if (affected.length === 0) return null;
  const { id, aliases } = canonicalId(allIds);
  const keyedByUpstream = notice ? id !== rec.id : derivedUpstreamIds(rec).length > 0;
  // A withdrawn record keyed by another id (a distro record keyed by its CVE, or a duplicate such as PYSEC-2020-345
  // whose canonical id is CVE-2020-9402) must not withdraw that advisory: the store merges every source of the
  // canonical id into one advisory, and `withdrawn` is advisory-wide (UBUNTU-CVE-2026-56392 is withdrawn while
  // DEBIAN-CVE-2026-56392 is not; PYSEC-2020-345 is withdrawn while PYSEC-2020-36 is live). Instead it contributes
  // nothing: empty ranges, which replace its own earlier ranges (same origin) and match nothing, and no severity or
  // details that would overwrite the live records' (WP-95; scalar fields such as summary still follow the store's
  // incoming-wins merge).
  const withdrawnElsewhere = !!rec.withdrawn && (keyedByUpstream || id !== rec.id);
  if (withdrawnElsewhere) affected = affected.map(({ versions: _v, ...a }) => ({ ...a, ranges: [] }));
  const adv: Advisory = {
    id,
    aliases,
    sources: ['osv'],
    summary: rec.summary?.trim() || firstLine(rec.details) || rec.id,
    published: rec.published ?? rec.modified,
    modified: rec.modified,
    cvss: withdrawnElsewhere ? [] : mapSeverity(rec.severity),
    affected,
    references: (rec.references ?? []).map((r) => ({ type: r.type, url: r.url })),
  };
  if (rec.details && !withdrawnElsewhere) adv.details = rec.details;
  if (rec.withdrawn && !withdrawnElsewhere) adv.withdrawn = rec.withdrawn;
  if (allIds.some(isMaliciousId)) adv.malicious = true;
  return adv;
}
