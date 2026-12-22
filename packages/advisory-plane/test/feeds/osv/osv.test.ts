import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import { advisoryFeedConformance } from '@cvecatcher/contracts/conformance';
import { RecordingLogger, fixedClock } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  OsvFeed,
  canonicalId,
  compareTimestamps,
  cvss3BaseScore,
  extractSymbols,
  mapOsvRecord,
  parseModifiedIdCsv,
  OSV_BASE_URL,
  type OsvRecord,
} from '../../../src/feeds/osv/index.js';

/** contracts v0.3 adds AffectedRange.origin; these shape assertions predate it and compare without it (origin has its own test). */
const stripOrigin = <T,>(x: T): T => (Array.isArray(x) ? (x.map((r) => stripOrigin(r)) as T) : x && typeof x === 'object' && 'ranges' in (x as object) ? (({ origin: _o, ...r }) => r)(x as { origin?: string }) as T : x);


const BASE = 'https://osv-vulnerabilities.storage.googleapis.com';
const fixture = (p: string) => readFileSync(new URL(`./fixtures/${p}`, import.meta.url), 'utf8');
const record = (p: string) => JSON.parse(fixture(`${p}.json`)) as OsvRecord;

const RECORDS = [
  'npm/MAL-2026-20744',
  'Go/GO-2022-0603',
  'Maven/GHSA-jfh8-c2jp-5v3q',
  'PyPI/GHSA-j8r2-6x86-q33q',
  'PyPI/PYSEC-2023-74',
  'npm/GHSA-35jh-r3h4-6jhm',
];

function recordings(extra: Record<string, { status?: number; body: string | object }> = {}) {
  const r: Record<string, { status?: number; body: string | object }> = {
    [`GET ${BASE}/modified_id.csv`]: { body: fixture('modified_id.csv') },
  };
  for (const p of RECORDS) r[`GET ${BASE}/${p}.json`] = { body: fixture(`${p}.json`) };
  // OSV publishes the same JSON under every ecosystem directory a record affects.
  r[`GET ${BASE}/RubyGems/GHSA-35jh-r3h4-6jhm.json`] = { body: fixture('npm/GHSA-35jh-r3h4-6jhm.json') };
  return { ...r, ...extra };
}

/** 2026-11-28 noon: a 30-day window starts 2026-10-29T12:00Z, so the 2026-10-01 row is outside it. */
const NOW = '2026-11-28T12:00:00.000Z';

function makeFeed(opts: { pageSize?: number; extra?: Record<string, { status?: number; body: string | object }> } = {}) {
  const http = new RecordedHttpClient(recordings(opts.extra));
  const logger = new RecordingLogger();
  const feed = new OsvFeed({ http, logger, clock: fixedClock(NOW), ...(opts.pageSize ? { pageSize: opts.pageSize } : {}) });
  return { http, logger, feed };
}

advisoryFeedConformance('OsvFeed', () => makeFeed().feed);

describe('parseModifiedIdCsv', () => {
  it('parses rows and skips malformed lines', () => {
    const rows = parseModifiedIdCsv('2026-11-28T01:30:04.830983176Z,npm/MAL-2026-20744\nnot a row\n2026-11-27T10:00:00Z,Docker Hardened Images/DHI-x\n\n');
    expect(rows).toEqual([
      { modified: '2026-11-28T01:30:04.830983176Z', ecosystem: 'npm', id: 'MAL-2026-20744' },
      { modified: '2026-11-27T10:00:00Z', ecosystem: 'Docker Hardened Images', id: 'DHI-x' },
    ]);
  });
});

describe('timestamps', () => {
  it('compares mixed sub-second precision correctly', () => {
    expect(compareTimestamps('2026-11-10T03:50:01Z', '2026-11-10T03:50:01.1Z')).toBeLessThan(0);
    expect(compareTimestamps('2026-11-10T03:50:01.100Z', '2026-11-10T03:50:01.1Z')).toBe(0);
    expect(compareTimestamps('2026-11-10T03:50:02Z', '2026-11-10T03:50:01.999999999Z')).toBeGreaterThan(0);
  });
});

describe('canonicalId', () => {
  it('prefers CVE, then GHSA, then the OSV id', () => {
    expect(canonicalId(['PYSEC-2023-74', 'GHSA-j8r2-6x86-q33q', 'CVE-2023-32681'])).toEqual({
      id: 'CVE-2023-32681',
      aliases: ['GHSA-j8r2-6x86-q33q', 'PYSEC-2023-74'],
    });
    expect(canonicalId(['MAL-2026-20744', 'GHSA-9r6j-mj8j-37g7']).id).toBe('GHSA-9r6j-mj8j-37g7');
    expect(canonicalId(['GO-2024-0001']).id).toBe('GO-2024-0001');
  });
});

describe('cvss3BaseScore', () => {
  it('matches the published base scores', () => {
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H')).toBe(7.2);
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H')).toBe(10);
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N')).toBe(6.1);
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N')).toBe(5.4);
    expect(cvss3BaseScore('CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H')).toBe(7.8);
    expect(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N')).toBe(0);
    expect(cvss3BaseScore('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toBeNull();
    expect(cvss3BaseScore('CVSS:3.1/AV:N')).toBeNull();
  });
});

describe('mapOsvRecord', () => {
  it('maps lodash (CVE-2021-23337): canonical CVE id, npm + RubyGems affected, computed CVSS', () => {
    const a = mapOsvRecord(record('npm/GHSA-35jh-r3h4-6jhm'))!;
    expect(a.id).toBe('CVE-2021-23337');
    expect(a.aliases).toEqual(['GHSA-35jh-r3h4-6jhm']);
    expect(a.sources).toEqual(['osv']);
    expect(a.summary).toBe('Command Injection in lodash');
    expect(a.cvss).toEqual([{ version: '3.1', score: 7.2, vector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' }]);
    expect(stripOrigin(a.affected[0])).toEqual({
      ecosystem: 'npm',
      packageName: 'lodash',
      purl: 'pkg:npm/lodash',
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
    });
    expect(a.affected.find((x) => x.packageName === 'lodash.template')?.ranges[0]?.events).toEqual([{ introduced: '0' }, { last_affected: '4.5.0' }]);
    const rails = a.affected.find((x) => x.packageName === 'lodash-rails')!;
    expect(rails.ecosystem).toBe('rubygems');
    expect(rails.versions?.length).toBeGreaterThan(0);
    expect(a.malicious).toBeUndefined();
  });

  it('maps log4j (CVE-2021-44228): Maven, multiple ranges, ignores temporal CVSS metrics', () => {
    const a = mapOsvRecord(record('Maven/GHSA-jfh8-c2jp-5v3q'))!;
    expect(a.id).toBe('CVE-2021-44228');
    expect(a.cvss[0]?.score).toBe(10);
    const core = a.affected.filter((x) => x.packageName === 'org.apache.logging.log4j:log4j-core');
    expect(core.map((x) => x.ranges[0]?.events)).toEqual([
      [{ introduced: '2.13.0' }, { fixed: '2.15.0' }],
      [{ introduced: '2.0-beta9' }, { fixed: '2.3.1' }],
      [{ introduced: '2.4' }, { fixed: '2.12.2' }],
    ]);
    expect(a.affected.every((x) => x.ecosystem === 'maven')).toBe(true);
  });

  it('maps requests (CVE-2023-32681) from both GHSA and PYSEC records to the same canonical id', () => {
    const g = mapOsvRecord(record('PyPI/GHSA-j8r2-6x86-q33q'))!;
    const p = mapOsvRecord(record('PyPI/PYSEC-2023-74'))!;
    expect(g.id).toBe('CVE-2023-32681');
    expect(p.id).toBe('CVE-2023-32681');
    expect(p.aliases).toEqual(['GHSA-j8r2-6x86-q33q', 'PYSEC-2023-74']);
    expect(g.cvss[0]?.score).toBe(6.1);
    // PYSEC has no summary: first line of details is used.
    expect(p.summary.startsWith('Requests is a HTTP library.')).toBe(true);
    // GIT ranges are kept (the `repo` field is not part of the domain model).
    expect(p.affected[0]?.ranges.map((r) => r.type)).toEqual(['GIT', 'ECOSYSTEM']);
    expect(p.affected[0]?.ecosystem).toBe('pypi');
  });

  it('maps Go ecosystem_specific.imports[].symbols to vulnerableSymbols', () => {
    const a = mapOsvRecord(record('Go/GO-2022-0603'))!;
    expect(a.id).toBe('CVE-2022-28948');
    expect(a.affected[0]?.vulnerableSymbols).toEqual(['Unmarshal']);
    expect(a.affected[0]?.ecosystem).toBe('go');
  });

  it('flags MAL-* records as malicious', () => {
    const a = mapOsvRecord(record('npm/MAL-2026-20744'))!;
    expect(a.malicious).toBe(true);
    expect(a.id).toBe('GHSA-9r6j-mj8j-37g7');
    expect(a.aliases).toEqual(['MAL-2026-20744']);
    expect(a.affected[0]).toMatchObject({ ecosystem: 'npm', packageName: '@jayhackpro/jayshield', versions: ['1.2.1'] });
  });

  it('drops unsupported ecosystems and returns null when nothing is left', () => {
    const rec: OsvRecord = {
      id: 'OESA-2026-0001',
      modified: '2026-11-27T10:00:00Z',
      // WP-46 maps Debian/Ubuntu/Alpine/Red Hat/Rocky/AlmaLinux, WP-130 SUSE/openSUSE/Wolfi/Chainguard; openEuler is still unsupported.
      affected: [{ package: { ecosystem: 'openEuler:24.03-LTS', name: 'openssl' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }],
    };
    expect(mapOsvRecord(rec)).toBeNull();
    const mixed: OsvRecord = {
      ...rec,
      id: 'RUSTSEC-2026-0001',
      affected: [
        ...rec.affected!,
        {
          package: { ecosystem: 'crates.io', name: 'foo' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.1' }] }],
          ecosystem_specific: { affects: { functions: ['foo::parse', 'foo::Bar::new'] } },
        },
      ],
      withdrawn: '2026-11-28T00:00:00Z',
    };
    const a = mapOsvRecord(mixed)!;
    expect(a.affected).toHaveLength(1);
    expect(a.affected[0]).toMatchObject({ ecosystem: 'cargo', vulnerableSymbols: ['foo::Bar::new', 'foo::parse'] });
    expect(a.withdrawn).toBe('2026-11-28T00:00:00Z');
    expect(a.published).toBe(rec.modified);
  });

  it('extractSymbols reads database_specific too, deduped and sorted', () => {
    expect(extractSymbols({ vulnerable_functions: ['b', 'a'] }, { symbols: ['a', 'c'] })).toEqual(['a', 'b', 'c']);
  });
});

describe('OsvFeed.fetchSince', () => {
  it('bootstraps the last 30 days, oldest first, and skips unsupported ecosystems without fetching them', async () => {
    const { feed, http } = makeFeed();
    const page = await feed.fetchSince(null);
    expect(page.hasMore).toBe(false);
    expect(page.nextCursor).toBe('2026-11-28T01:30:04.830983176Z');
    expect(page.enrichments).toEqual([]);
    expect(page.advisories.map((a) => a.id)).toEqual([
      'CVE-2021-23337', // lodash 2026-11-01 (fetched once although listed under npm and RubyGems)
      'CVE-2023-32681', // requests GHSA 2026-11-10
      'CVE-2023-32681', // requests PYSEC 2026-11-10 (merged by the store via aliases)
      'CVE-2021-44228', // log4j 2026-11-15
      'CVE-2022-28948', // GO-2022-0603 2026-11-20
      'GHSA-9r6j-mj8j-37g7', // MAL 2026-11-28
    ]);
    expect(http.requests).not.toContain(`GET ${BASE}/Debian/DSA-5999-1.json`);
    expect(http.requests).not.toContain(`GET ${BASE}/Bioconductor/GHSA-xxxx-yyyy-zzzz.json`);
    expect(http.requests.filter((r) => r.endsWith('/GHSA-35jh-r3h4-6jhm.json'))).toHaveLength(1);
    expect(http.requests).not.toContain(`GET ${BASE}/npm/GHSA-pppp-qqqq-rrrr.json`); // outside bootstrap window
  });

  it('honours the bootstrapDays option', async () => {
    const http = new RecordedHttpClient(recordings());
    const feed = new OsvFeed({ http, clock: fixedClock(NOW), bootstrapDays: 5 });
    const page = await feed.fetchSince(null);
    expect(page.advisories.map((a) => a.id)).toEqual(['GHSA-9r6j-mj8j-37g7']);
  });

  it('only returns records strictly newer than the cursor', async () => {
    const { feed } = makeFeed();
    const page = await feed.fetchSince('2026-11-15T19:37:02.616807Z');
    expect(page.advisories.map((a) => a.id)).toEqual(['CVE-2022-28948', 'GHSA-9r6j-mj8j-37g7']);
    expect(page.nextCursor).toBe('2026-11-28T01:30:04.830983176Z');
  });

  it('returns the same cursor and no advisories when nothing is new', async () => {
    const { feed } = makeFeed();
    const page = await feed.fetchSince('2026-11-28T01:30:04.830983176Z');
    expect(page).toEqual({ advisories: [], enrichments: [], nextCursor: '2026-11-28T01:30:04.830983176Z', hasMore: false });
  });

  it('pages with pageSize and never splits rows that share a timestamp', async () => {
    const { feed } = makeFeed();
    const seen: string[] = [];
    const cursors: (string | null)[] = [];
    let cursor: string | null = null;
    for (let i = 0; i < 10; i++) {
      const page = await feed.fetchSince(cursor, { pageSize: 2 });
      seen.push(...page.advisories.map((a) => a.id));
      cursor = page.nextCursor;
      cursors.push(cursor);
      if (!page.hasMore) break;
    }
    // Page 1: lodash (two rows, same timestamp, one fetch) -> pageSize 2 reached at the npm/RubyGems tie.
    // Page 2: requests GHSA + PYSEC share a timestamp.
    expect(cursors).toEqual([
      '2026-11-01T02:55:38.085813876Z',
      '2026-11-10T03:50:01.756149727Z',
      '2026-11-20T03:15:39.976408Z',
      '2026-11-28T01:30:04.830983176Z',
    ]);
    expect(seen).toEqual(['CVE-2021-23337', 'CVE-2023-32681', 'CVE-2023-32681', 'CVE-2021-44228', 'CVE-2022-28948', 'GHSA-9r6j-mj8j-37g7']);
  });

  it('extends a page past pageSize to keep a timestamp group together', async () => {
    const { feed } = makeFeed();
    const page = await feed.fetchSince('2026-11-01T02:55:38.085813876Z', { pageSize: 1 });
    expect(page.advisories).toHaveLength(2); // GHSA + PYSEC for requests share one timestamp
    expect(page.nextCursor).toBe('2026-11-10T03:50:01.756149727Z');
    expect(page.hasMore).toBe(true);
  });

  it('skips records that 404 (deleted between listing and fetch) with a warning', async () => {
    const { feed, logger } = makeFeed({ extra: { [`GET ${BASE}/Go/GO-2022-0603.json`]: { status: 404, body: 'NoSuchKey' } } });
    const page = await feed.fetchSince('2026-11-15T19:37:02.616807Z');
    expect(page.advisories.map((a) => a.id)).toEqual(['GHSA-9r6j-mj8j-37g7']);
    expect(page.nextCursor).toBe('2026-11-28T01:30:04.830983176Z');
    expect(logger.lines.some((l) => l.level === 'warn' && l.fields['osvId'] === 'GO-2022-0603')).toBe(true);
  });

  it('throws on server errors so the activity retries', async () => {
    const { feed } = makeFeed({ extra: { [`GET ${BASE}/modified_id.csv`]: { status: 503, body: 'unavailable' } } });
    await expect(feed.fetchSince(null)).rejects.toThrow(/HTTP 503/);
  });

  it('rejects malformed cursors', async () => {
    const { feed } = makeFeed();
    await expect(feed.fetchSince('yesterday')).rejects.toThrow(/Invalid timestamp/);
  });

  it('is byte-identical for identical input', async () => {
    const a = await makeFeed().feed.fetchSince('2026-11-01T00:00:00Z');
    const b = await makeFeed().feed.fetchSince('2026-11-01T00:00:00Z');
    expect(canonicalJson(a)).toBe(canonicalJson(b));
  });
});

describe('OsvFeed per-ecosystem modified_id.csv', () => {
  it('parses per-ecosystem rows and reads only the configured ecosystems', async () => {
    expect(parseModifiedIdCsv('2026-01-02T00:00:00Z,GHSA-aaaa-bbbb-cccc\n', 'npm')).toEqual([
      { modified: '2026-01-02T00:00:00Z', ecosystem: 'npm', id: 'GHSA-aaaa-bbbb-cccc' },
    ]);
    const urls: string[] = [];
    const http = { request: async (r: { url: string }) => { urls.push(r.url); return { status: 200, headers: {}, body: new TextEncoder().encode('') }; } };
    const feed = new OsvFeed({ http: http as never, ecosystems: ['PyPI', 'npm'], clock: { now: () => new Date('2026-01-10T00:00:00Z') } });
    const page = await feed.fetchSince(null);
    expect(page.advisories).toEqual([]);
    expect(urls.map((u) => u.replace(OSV_BASE_URL, ''))).toEqual(['/PyPI/modified_id.csv', '/npm/modified_id.csv']);
  });
});

describe('origin tagging (contracts v0.3)', () => {
  it('tags every affected range with its source record id', () => {
    const rec = { id: 'PYSEC-2026-199', modified: '2026-01-01T00:00:00Z', aliases: ['CVE-2026-6873'], affected: [{ package: { ecosystem: 'PyPI', name: 'django' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '5.2' }] }] }] };
    expect(mapOsvRecord(rec as never)?.affected.map((a) => a.origin)).toEqual(['PYSEC-2026-199']);
  });
});

describe('CVSS v4 / v2 scoring for score-less vectors (dogfood: vite advisories had no score)', () => {
  it('matches FIRST/NVD published base scores', async () => {
    const { cvssFromVector } = await import('../../../src/feeds/osv/cvss.js');
    expect(cvssFromVector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')).toEqual({ version: '4.0', score: 9.3, vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N' });
    expect(cvssFromVector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N')?.score).toBe(5.3);
    expect(cvssFromVector('AV:N/AC:M/Au:N/C:C/I:C/A:C')).toEqual({ version: '2.0', score: 9.3, vector: 'AV:N/AC:M/Au:N/C:C/I:C/A:C' });
    expect(cvssFromVector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 8.1)?.score).toBe(8.1); // source score wins
    expect(cvssFromVector('CVSS:4.0/garbage')).toEqual({ version: '4.0', vector: 'CVSS:4.0/garbage' });
  });
});
