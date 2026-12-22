/**
 * Feed snapshots (fixtures/feeds/*): real OSV, GHSA, NVD, KEV and EPSS payloads for CVE-2021-23337 (lodash),
 * CVE-2021-44228 (log4j-core), CVE-2023-32681 (requests), CVE-2022-32149 (golang.org/x/text, negative case)
 * and MAL-2025-25502 (malicious npm package). Provenance and trimming are documented in fixtures/feeds/SOURCES.md.
 *
 * Also exports `fixtureAdvisories()`: the same data normalized to the contracts `Advisory` shape, used by
 * buildFakeWorld() and usable as reference expectations by the advisory-plane feeds.
 */
import type { Advisory, AdvisoryEnrichment, AdvisorySourceKey, AffectedRange } from '@cvecatcher/contracts';
import { readFixtureJson, readFixtureText } from './fs.js';

// ---------------------------------------------------------------- raw payload types (subset of the official schemas)
/** OSV schema 1.x (https://ossf.github.io/osv-schema/). */
export interface OsvRecord {
  schema_version?: string;
  id: string;
  modified: string;
  published?: string;
  withdrawn?: string;
  aliases?: string[];
  related?: string[];
  summary?: string;
  details?: string;
  severity?: { type: string; score: string }[];
  affected: {
    package: { ecosystem: string; name: string; purl?: string };
    ranges?: { type: 'SEMVER' | 'ECOSYSTEM' | 'GIT'; repo?: string; events: Record<string, string>[] }[];
    versions?: string[];
    ecosystem_specific?: { imports?: { path: string; symbols?: string[] }[] } & Record<string, unknown>;
    database_specific?: Record<string, unknown>;
  }[];
  references?: { type: string; url: string }[];
  credits?: { name: string; type?: string; contact?: string[] }[];
  database_specific?: Record<string, unknown>;
}

/** GitHub REST "global security advisory" (GET /advisories/{ghsa_id}). */
export interface GhsaAdvisory {
  ghsa_id: string;
  cve_id: string | null;
  url: string;
  html_url: string;
  summary: string;
  description: string;
  type: 'reviewed' | 'unreviewed' | 'malware';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'unknown';
  repository_advisory_url: string | null;
  source_code_location: string | null;
  identifiers: { type: 'GHSA' | 'CVE'; value: string }[];
  references: string[];
  published_at: string;
  updated_at: string;
  github_reviewed_at: string | null;
  nvd_published_at: string | null;
  withdrawn_at: string | null;
  vulnerabilities: {
    package: { ecosystem: string; name: string };
    vulnerable_version_range: string;
    first_patched_version: string | null;
    vulnerable_functions: string[];
  }[];
  cvss: { vector_string: string | null; score: number | null };
  cvss_severities: { cvss_v3: { vector_string: string | null; score: number | null }; cvss_v4: { vector_string: string | null; score: number | null } };
  cwes: { cwe_id: string; name: string }[];
  epss: { percentage: number; percentile: number } | null;
  credits: unknown[];
}

export interface NvdCpeMatch {
  vulnerable: boolean;
  criteria: string;
  matchCriteriaId: string;
  versionStartIncluding?: string;
  versionStartExcluding?: string;
  versionEndIncluding?: string;
  versionEndExcluding?: string;
}

export interface NvdCvssMetricV31 {
  source: string;
  type: 'Primary' | 'Secondary';
  cvssData: { version: '3.1'; vectorString: string; baseScore: number; baseSeverity: string } & Record<string, unknown>;
  exploitabilityScore?: number;
  impactScore?: number;
}

/** NVD CVE API 2.0 response (GET /rest/json/cves/2.0?cveId=...). */
export interface NvdCveResponse {
  resultsPerPage: number;
  startIndex: number;
  totalResults: number;
  format: 'NVD_CVE';
  version: '2.0';
  timestamp: string;
  vulnerabilities: {
    cve: {
      id: string;
      sourceIdentifier: string;
      published: string;
      lastModified: string;
      vulnStatus: string;
      cisaExploitAdd?: string;
      cisaActionDue?: string;
      cisaRequiredAction?: string;
      cisaVulnerabilityName?: string;
      descriptions: { lang: string; value: string }[];
      metrics: { cvssMetricV31?: NvdCvssMetricV31[]; cvssMetricV40?: unknown[]; cvssMetricV2?: unknown[] } & Record<string, unknown>;
      weaknesses?: { source: string; type: string; description: { lang: string; value: string }[] }[];
      configurations?: { operator?: 'AND' | 'OR'; nodes: { operator: 'AND' | 'OR'; negate: boolean; cpeMatch: NvdCpeMatch[] }[] }[];
      references: { url: string; source: string; tags?: string[] }[];
    };
  }[];
}

/** CISA KEV catalog JSON. */
export interface KevCatalog {
  title: string;
  catalogVersion: string;
  dateReleased: string;
  count: number;
  vulnerabilities: {
    cveID: string;
    vendorProject: string;
    product: string;
    vulnerabilityName: string;
    dateAdded: string;
    shortDescription: string;
    requiredAction: string;
    dueDate: string;
    knownRansomwareCampaignUse: 'Known' | 'Unknown';
    notes: string;
    cwes: string[];
  }[];
}

/** FIRST EPSS API v1 response (GET https://api.first.org/data/v1/epss?cve=...). Numbers are strings on the wire. */
export interface EpssApiResponse {
  status: string;
  'status-code': number;
  version: string;
  access: string;
  total: number;
  offset: number;
  limit: number;
  data: { cve: string; epss: string; percentile: string; date: string }[];
}

// ---------------------------------------------------------------- ids in the snapshot
export const FIXTURE_CVES = ['CVE-2021-23337', 'CVE-2021-44228', 'CVE-2023-32681'] as const;
export const OSV_FIXTURE_IDS = ['GHSA-35jh-r3h4-6jhm', 'GHSA-jfh8-c2jp-5v3q', 'GHSA-j8r2-6x86-q33q', 'GO-2022-1059', 'MAL-2025-25502'] as const;
export const GHSA_FIXTURE_IDS = ['GHSA-35jh-r3h4-6jhm', 'GHSA-jfh8-c2jp-5v3q', 'GHSA-j8r2-6x86-q33q', 'GHSA-hm6q-r2jc-cpqh'] as const;
export const NVD_FIXTURE_IDS = FIXTURE_CVES;
/** OSV ecosystems that have a modified_id.csv in the snapshot. */
export const OSV_FIXTURE_ECOSYSTEMS = ['Go', 'Maven', 'npm', 'PyPI', 'RubyGems'] as const;
export const MALICIOUS_FIXTURE_ID = 'MAL-2025-25502';
export const EPSS_FIXTURE_DATE = '2026-11-27';

export type OsvFixtureId = (typeof OSV_FIXTURE_IDS)[number];
export type GhsaFixtureId = (typeof GHSA_FIXTURE_IDS)[number];
export type NvdFixtureId = (typeof NVD_FIXTURE_IDS)[number];

// ---------------------------------------------------------------- loaders (fresh objects every call)
export const loadOsv = (id: OsvFixtureId): OsvRecord => readFixtureJson<OsvRecord>('feeds', 'osv', `${id}.json`);
export const loadOsvModifiedIds = (ecosystem: (typeof OSV_FIXTURE_ECOSYSTEMS)[number]): string => readFixtureText('feeds', 'osv', 'modified_id', `${ecosystem}.csv`);
export const loadGhsa = (id: GhsaFixtureId): GhsaAdvisory => readFixtureJson<GhsaAdvisory>('feeds', 'ghsa', `${id}.json`);
/** GET /advisories?... first (and only) page, sorted by updated_at ascending. */
export const loadGhsaPage = (): GhsaAdvisory[] => readFixtureJson<GhsaAdvisory[]>('feeds', 'ghsa', 'advisories-page-1.json');
export const loadNvd = (cve: NvdFixtureId): NvdCveResponse => readFixtureJson<NvdCveResponse>('feeds', 'nvd', `${cve}.json`);
export const loadKevCatalog = (): KevCatalog => readFixtureJson<KevCatalog>('feeds', 'kev', 'known_exploited_vulnerabilities.json');
export const loadEpssApi = (): EpssApiResponse => readFixtureJson<EpssApiResponse>('feeds', 'epss', 'epss-api.json');
/** EPSS daily CSV (decompressed `epss_scores-YYYY-MM-DD.csv.gz`), including the `#model_version` comment line. */
export const loadEpssCsv = (): string => readFixtureText('feeds', 'epss', `epss_scores-${EPSS_FIXTURE_DATE}.csv`);

// ---------------------------------------------------------------- recorded HTTP responses (for RecordedHttpClient)
export interface Recording {
  status?: number;
  body: string | object;
  headers?: Record<string, string>;
}

export const FEED_URLS = {
  osvApi: (id: string) => `https://api.osv.dev/v1/vulns/${id}`,
  osvBucket: (ecosystem: string, id: string) => `https://osv-vulnerabilities.storage.googleapis.com/${ecosystem}/${id}.json`,
  osvModifiedIds: (ecosystem: string) => `https://osv-vulnerabilities.storage.googleapis.com/${ecosystem}/modified_id.csv`,
  ghsa: (id: string) => `https://api.github.com/advisories/${id}`,
  ghsaList: 'https://api.github.com/advisories?type=reviewed&per_page=100&sort=updated&direction=asc',
  nvd: (cve: string) => `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${cve}`,
  kev: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  epssApi: `https://api.first.org/data/v1/epss?cve=${FIXTURE_CVES.join(',')}`,
} as const;

const json = { 'content-type': 'application/json' };

/**
 * Recordings keyed "METHOD URL" for platform-core's RecordedHttpClient. URLs are the real public endpoints;
 * feed implementations that use different query strings can build their own map from the loaders above.
 */
export function feedRecordings(): Record<string, Recording> {
  const out: Record<string, Recording> = {};
  for (const id of OSV_FIXTURE_IDS) {
    const rec = loadOsv(id);
    out[`GET ${FEED_URLS.osvApi(id)}`] = { body: rec, headers: json };
    for (const eco of new Set(rec.affected.map((a) => a.package.ecosystem))) out[`GET ${FEED_URLS.osvBucket(eco, id)}`] = { body: rec, headers: json };
  }
  for (const eco of OSV_FIXTURE_ECOSYSTEMS) out[`GET ${FEED_URLS.osvModifiedIds(eco)}`] = { body: loadOsvModifiedIds(eco), headers: { 'content-type': 'text/csv' } };
  for (const id of GHSA_FIXTURE_IDS) out[`GET ${FEED_URLS.ghsa(id)}`] = { body: loadGhsa(id), headers: { ...json, 'x-ratelimit-remaining': '4999' } };
  out[`GET ${FEED_URLS.ghsaList}`] = { body: loadGhsaPage(), headers: { ...json, 'x-ratelimit-remaining': '4998' } };
  for (const cve of NVD_FIXTURE_IDS) out[`GET ${FEED_URLS.nvd(cve)}`] = { body: loadNvd(cve), headers: json };
  out[`GET ${FEED_URLS.kev}`] = { body: loadKevCatalog(), headers: json };
  out[`GET ${FEED_URLS.epssApi}`] = { body: loadEpssApi(), headers: json };
  return out;
}

// ---------------------------------------------------------------- normalized advisories
const semver = (events: AffectedRange['ranges'][number]['events']) => ({ type: 'SEMVER' as const, events });
const eco = (events: AffectedRange['ranges'][number]['events']) => ({ type: 'ECOSYSTEM' as const, events });

const LODASH_REFS = [
  { type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-23337' },
  { type: 'WEB', url: 'https://github.com/lodash/lodash/commit/3469357cff396a26c363f8c1b5a91dde28ba4b1c' },
  { type: 'PACKAGE', url: 'https://github.com/lodash/lodash' },
];

const ADVISORIES: Advisory[] = [
  {
    id: 'CVE-2021-23337',
    aliases: ['GHSA-35jh-r3h4-6jhm'],
    sources: ['epss', 'ghsa', 'nvd', 'osv'],
    summary: 'Command Injection in lodash',
    details: '`lodash` versions prior to 4.17.21 are vulnerable to Command Injection via the template function.',
    published: '2021-02-15T13:15:12.560Z',
    modified: '2026-10-17T02:55:38.085Z',
    cvss: [{ version: '3.1', score: 7.2, vector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' }],
    affected: [
      { ecosystem: 'npm', packageName: 'lodash', purl: 'pkg:npm/lodash', ranges: [semver([{ introduced: '0' }, { fixed: '4.17.21' }])], vulnerableSymbols: ['template'] },
      { ecosystem: 'npm', packageName: 'lodash-es', purl: 'pkg:npm/lodash-es', ranges: [semver([{ introduced: '0' }, { fixed: '4.17.21' }])], vulnerableSymbols: ['template'] },
      { ecosystem: 'npm', packageName: 'lodash.template', purl: 'pkg:npm/lodash.template', ranges: [semver([{ introduced: '0' }, { last_affected: '4.5.0' }])] },
      { ecosystem: 'npm', packageName: 'lodash-template', purl: 'pkg:npm/lodash-template', ranges: [semver([{ introduced: '0' }, { last_affected: '1.0.0' }])] },
      { ecosystem: 'rubygems', packageName: 'lodash-rails', purl: 'pkg:gem/lodash-rails', ranges: [eco([{ introduced: '0' }, { fixed: '4.17.21' }])] },
      { cpe: 'cpe:2.3:a:lodash:lodash:*:*:*:*:*:node.js:*:*', ranges: [eco([{ introduced: '0' }, { fixed: '4.17.21' }])] },
    ],
    references: LODASH_REFS,
    epss: { score: 0.20608, percentile: 0.98058, date: EPSS_FIXTURE_DATE },
  },
  {
    id: 'CVE-2021-44228',
    aliases: ['GHSA-jfh8-c2jp-5v3q'],
    sources: ['epss', 'ghsa', 'kev', 'nvd', 'osv'],
    summary: 'Remote code injection in Log4j',
    details:
      'Apache Log4j2 2.0-beta9 through 2.15.0 (excluding security releases 2.12.2, 2.12.3, and 2.3.1) JNDI features used in configuration, log messages, and parameters do not protect against attacker controlled LDAP and other JNDI related endpoints.',
    published: '2021-12-10T00:40:56.000Z',
    modified: '2026-08-11T19:33:44.513Z',
    cvss: [{ version: '3.1', score: 10, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' }],
    affected: [
      {
        ecosystem: 'maven',
        packageName: 'org.apache.logging.log4j:log4j-core',
        purl: 'pkg:maven/org.apache.logging.log4j/log4j-core',
        ranges: [
          eco([{ introduced: '2.13.0' }, { fixed: '2.15.0' }]),
          eco([{ introduced: '2.0-beta9' }, { fixed: '2.3.1' }]),
          eco([{ introduced: '2.4' }, { fixed: '2.12.2' }]),
        ],
        vulnerableSymbols: ['org.apache.logging.log4j.core.lookup.JndiLookup.lookup'],
      },
      {
        cpe: 'cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*',
        ranges: [
          eco([{ introduced: '2.0.1' }, { fixed: '2.3.1' }]),
          eco([{ introduced: '2.4.0' }, { fixed: '2.12.2' }]),
          eco([{ introduced: '2.13.0' }, { fixed: '2.15.0' }]),
        ],
      },
    ],
    references: [
      { type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228' },
      { type: 'WEB', url: 'https://github.com/apache/logging-log4j2/pull/608' },
      { type: 'WEB', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2021-44228' },
      { type: 'PACKAGE', url: 'https://github.com/apache/logging-log4j2' },
    ],
    kev: { dateAdded: '2021-12-10', dueDate: '2021-12-24', knownRansomwareUse: true },
    epss: { score: 0.99999, percentile: 1, date: EPSS_FIXTURE_DATE },
  },
  {
    id: 'CVE-2023-32681',
    aliases: ['GHSA-j8r2-6x86-q33q', 'PYSEC-2023-74'],
    sources: ['epss', 'ghsa', 'nvd', 'osv'],
    summary: 'Unintended leak of Proxy-Authorization header in requests',
    details:
      'Since Requests v2.3.0, Requests has been vulnerable to potentially leaking `Proxy-Authorization` headers to destination servers, specifically during redirects to an HTTPS origin.',
    published: '2023-05-22T20:36:32.000Z',
    modified: '2026-09-10T03:50:01.756Z',
    cvss: [{ version: '3.1', score: 6.1, vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N' }],
    affected: [
      { ecosystem: 'pypi', packageName: 'requests', purl: 'pkg:pypi/requests', ranges: [eco([{ introduced: '2.3.0' }, { fixed: '2.31.0' }])] },
      { cpe: 'cpe:2.3:a:python:requests:*:*:*:*:*:*:*:*', ranges: [eco([{ introduced: '2.3.0' }, { fixed: '2.31.0' }])] },
    ],
    references: [
      { type: 'WEB', url: 'https://github.com/psf/requests/security/advisories/GHSA-j8r2-6x86-q33q' },
      { type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2023-32681' },
      { type: 'WEB', url: 'https://github.com/psf/requests/commit/74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5' },
    ],
    epss: { score: 0.0257, percentile: 0.85906, date: EPSS_FIXTURE_DATE },
  },
  {
    id: 'CVE-2022-32149',
    aliases: ['GHSA-69ch-w2m2-3vjp', 'GO-2022-1059'],
    sources: ['osv'],
    summary: 'Denial of service via crafted Accept-Language header in golang.org/x/text/language',
    details: 'An attacker may cause a denial of service by crafting an Accept-Language header which ParseAcceptLanguage will take significant time to parse.',
    published: '2022-10-11T18:16:24.000Z',
    modified: '2026-02-04T03:39:03.311Z',
    cvss: [],
    affected: [
      {
        ecosystem: 'go',
        packageName: 'golang.org/x/text',
        purl: 'pkg:golang/golang.org/x/text',
        ranges: [semver([{ introduced: '0' }, { fixed: '0.3.8' }])],
        vulnerableSymbols: ['golang.org/x/text/language.MatchStrings', 'golang.org/x/text/language.ParseAcceptLanguage'],
      },
    ],
    references: [
      { type: 'REPORT', url: 'https://go.dev/issue/56152' },
      { type: 'FIX', url: 'https://go.dev/cl/442235' },
    ],
  },
  {
    id: 'MAL-2025-25502',
    aliases: [],
    sources: ['osv'],
    summary: 'Malicious code in lodahs (npm)',
    details: 'The package lodahs was found to contain malicious code.',
    published: '2025-08-14T18:52:04.000Z',
    modified: '2025-08-14T18:52:04.000Z',
    cvss: [],
    affected: [{ ecosystem: 'npm', packageName: 'lodahs', purl: 'pkg:npm/lodahs', ranges: [semver([{ introduced: '0' }])] }],
    references: [],
    malicious: true,
  },
];

export const FIXTURE_ADVISORY_IDS = ADVISORIES.map((a) => a.id);

/**
 * All snapshot advisories merged across sources (OSV + GHSA + NVD + KEV + EPSS), canonical id = CVE where one exists.
 * Sorted by id; fresh deep copies on every call.
 */
export function fixtureAdvisories(): Advisory[] {
  return structuredClone(ADVISORIES).sort((a, b) => a.id.localeCompare(b.id));
}

export function fixtureAdvisory(id: string): Advisory {
  const a = ADVISORIES.find((x) => x.id === id || x.aliases.includes(id));
  if (!a) throw new Error(`testkit: no fixture advisory ${id}`);
  return structuredClone(a);
}

/** KEV + EPSS as enrichment records (what the kev/epss feeds return), sorted by alias then source. */
export function fixtureEnrichments(source?: 'kev' | 'epss'): AdvisoryEnrichment[] {
  const out: AdvisoryEnrichment[] = [];
  if (source !== 'epss') {
    for (const v of loadKevCatalog().vulnerabilities) {
      out.push({ alias: v.cveID, kev: { dateAdded: v.dateAdded, dueDate: v.dueDate, knownRansomwareUse: v.knownRansomwareCampaignUse === 'Known' } });
    }
  }
  if (source !== 'kev') {
    for (const r of loadEpssApi().data) out.push({ alias: r.cve, epss: { score: Number(r.epss), percentile: Number(r.percentile), date: r.date } });
  }
  return out.sort((a, b) => a.alias.localeCompare(b.alias) || (a.kev ? 0 : 1) - (b.kev ? 0 : 1));
}

/**
 * The slice of the merged advisories each full-advisory feed contributes (no KEV/EPSS on them), for wiring
 * `StaticAdvisoryFeed`s. KEV/EPSS feeds return enrichments only.
 */
export function fixtureAdvisoriesFor(source: Extract<AdvisorySourceKey, 'osv' | 'ghsa' | 'nvd'>): Advisory[] {
  return fixtureAdvisories()
    .filter((a) => a.sources.includes(source))
    .map((a) => {
      const { kev: _k, epss: _e, ...rest } = a;
      const affected = source === 'nvd' ? a.affected.filter((r) => r.cpe) : a.affected.filter((r) => !r.cpe);
      return { ...rest, sources: [source], affected, cvss: source === 'osv' ? [] : a.cvss };
    });
}
