import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { HttpClient } from '@cvecatcher/contracts';
import { canonicalJson } from '@cvecatcher/contracts';
import { advisoryFeedConformance } from '@cvecatcher/contracts/conformance';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  GhsaFeed,
  GhsaRateLimitError,
  convertGhsaRange,
  mapGhsaAdvisory,
  packagePurl,
  parseGhsaCursor,
  parseLinkHeader,
  type GhsaAdvisory,
} from '../../../src/feeds/ghsa/index.js';

/** contracts v0.3 adds AffectedRange.origin; these shape assertions predate it and compare without it (origin has its own test). */
const stripOrigin = <T,>(x: T): T => (Array.isArray(x) ? (x.map((r) => stripOrigin(r)) as T) : x && typeof x === 'object' && 'ranges' in (x as object) ? (({ origin: _o, ...r }) => r)(x as { origin?: string }) as T : x);


const API = 'https://api.github.com/advisories';
const fixture = (p: string) => readFileSync(new URL(`./fixtures/${p}`, import.meta.url), 'utf8');
const PAGE1 = fixture('advisories-page1.json');
const PAGE2 = fixture('advisories-page2.json');
const advisories = (p: string) => JSON.parse(fixture(p)) as GhsaAdvisory[];

const AFTER = 'Y3Vyc29yOnYyOpK0MjAyNi0xMC0wNVQxOTozNzowMlrOAAFZ1A==';
const URL_P1 = `${API}?type=reviewed&sort=updated&direction=asc&per_page=2`;
const URL_P2 = `${API}?type=reviewed&sort=updated&direction=asc&per_page=2&after=${encodeURIComponent(AFTER)}`;
const LINK_P1 = `<${URL_P2}>; rel="next"`;

type Rec = Record<string, { status?: number; body: string | object; headers?: Record<string, string> }>;
const baseRecordings: Rec = {
  [`GET ${URL_P1}`]: { body: PAGE1, headers: { Link: LINK_P1, 'Content-Type': 'application/json; charset=utf-8' } },
  [`GET ${URL_P2}`]: { body: PAGE2 },
};

function makeFeed(extra: Rec = {}, opts: { token?: string; pageSize?: number } = {}) {
  const http = new RecordedHttpClient({ ...baseRecordings, ...extra });
  const logger = new RecordingLogger();
  const feed = new GhsaFeed({ http, bootstrapDays: null, logger, pageSize: opts.pageSize ?? 2, ...(opts.token ? { token: opts.token } : {}) });
  return { http, logger, feed };
}

advisoryFeedConformance('GhsaFeed', () => makeFeed().feed);

describe('convertGhsaRange', () => {
  it('converts GitHub range syntax to OSV events', () => {
    expect(convertGhsaRange('< 4.17.21', 'SEMVER')).toEqual({ ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }], versions: [] });
    expect(convertGhsaRange('>= 2.13.0, < 2.15.0', 'ECOSYSTEM').ranges[0]?.events).toEqual([{ introduced: '2.13.0' }, { fixed: '2.15.0' }]);
    expect(convertGhsaRange('<= 4.5.0', 'SEMVER').ranges[0]?.events).toEqual([{ introduced: '0' }, { last_affected: '4.5.0' }]);
    expect(convertGhsaRange('> 1.0.0, <= 1.2.0', 'SEMVER').ranges[0]?.events).toEqual([{ introduced: '1.0.0' }, { last_affected: '1.2.0' }]);
    expect(convertGhsaRange('= 1.4.2', 'ECOSYSTEM')).toEqual({ ranges: [], versions: ['1.4.2'] });
    expect(convertGhsaRange('>= 3.0.0', 'ECOSYSTEM').ranges[0]?.events).toEqual([{ introduced: '3.0.0' }]);
    // No upper bound in the range but a patched version is known.
    expect(convertGhsaRange('>= 3.0.0', 'ECOSYSTEM', '3.0.5').ranges[0]?.events).toEqual([{ introduced: '3.0.0' }, { fixed: '3.0.5' }]);
    expect(convertGhsaRange(null, 'SEMVER').ranges[0]?.events).toEqual([{ introduced: '0' }]);
  });
});

describe('packagePurl', () => {
  it('builds versionless purls like OSV', () => {
    expect(packagePurl('npm', '@babel/core')).toBe('pkg:npm/%40babel/core');
    expect(packagePurl('pypi', 'Django_REST.framework')).toBe('pkg:pypi/django-rest-framework');
    expect(packagePurl('maven', 'org.apache.logging.log4j:log4j-core')).toBe('pkg:maven/org.apache.logging.log4j/log4j-core');
    expect(packagePurl('go', 'github.com/example/mod')).toBe('pkg:golang/github.com/example/mod');
    expect(packagePurl('rubygems', 'rails')).toBe('pkg:gem/rails');
  });
});

describe('mapGhsaAdvisory', () => {
  const [lodash, log4j] = advisories('advisories-page1.json');
  const [requests, composer, exact] = advisories('advisories-page2.json');

  it('maps lodash (CVE-2021-23337): CVE is canonical, GHSA an alias, functions become symbols', () => {
    const a = mapGhsaAdvisory(lodash!)!;
    expect(a.id).toBe('CVE-2021-23337');
    expect(a.aliases).toEqual(['GHSA-35jh-r3h4-6jhm']);
    expect(a.sources).toEqual(['ghsa']);
    expect(a.modified).toBe('2026-10-01T02:55:38Z');
    expect(a.cvss).toEqual([{ version: '3.1', score: 7.2, vector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' }]);
    expect(stripOrigin(a.affected[0])).toEqual({
      ecosystem: 'npm',
      packageName: 'lodash',
      purl: 'pkg:npm/lodash',
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
      vulnerableSymbols: ['template'],
    });
    expect(a.affected.find((x) => x.packageName === 'lodash-rails')).toMatchObject({
      ecosystem: 'rubygems',
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
    });
    expect(a.references[0]).toEqual({ type: 'ADVISORY', url: 'https://github.com/advisories/GHSA-35jh-r3h4-6jhm' });
    expect(a.references.slice(1).every((r) => r.type === 'WEB')).toBe(true);
  });

  it('maps log4j (CVE-2021-44228): v3 and v4 CVSS, Maven ECOSYSTEM ranges', () => {
    const a = mapGhsaAdvisory(log4j!)!;
    expect(a.id).toBe('CVE-2021-44228');
    expect(a.cvss.map((c) => [c.version, c.score])).toEqual([
      ['3.1', 10],
      ['4.0', 10],
    ]);
    expect(a.affected.map((x) => x.ranges[0]?.events)).toEqual([
      [{ introduced: '2.13.0' }, { fixed: '2.15.0' }],
      [{ introduced: '2.0-beta9' }, { fixed: '2.3.1' }],
      [{ introduced: '2.4' }, { fixed: '2.12.2' }],
    ]);
    expect(a.affected[0]?.purl).toBe('pkg:maven/org.apache.logging.log4j/log4j-core');
  });

  it('maps requests (CVE-2023-32681): pip -> pypi', () => {
    const a = mapGhsaAdvisory(requests!)!;
    expect(a.id).toBe('CVE-2023-32681');
    expect(stripOrigin(a.affected)).toEqual([
      {
        ecosystem: 'pypi',
        packageName: 'requests',
        purl: 'pkg:pypi/requests',
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.3.0' }, { fixed: '2.31.0' }] }],
      },
    ]);
    expect(a.cvss[0]?.score).toBe(6.1);
  });

  it('skips advisories with only unsupported ecosystems', () => {
    expect(mapGhsaAdvisory(composer!)).toBeNull();
  });

  it('keeps the GHSA id when there is no CVE, maps exact versions, withdrawn and v4-only CVSS', () => {
    const a = mapGhsaAdvisory(exact!)!;
    expect(a.id).toBe('GHSA-9wx4-h78v-vm56');
    expect(a.aliases).toEqual([]);
    expect(a.withdrawn).toBe('2026-10-12T09:30:00Z');
    expect(a.cvss).toEqual([{ version: '4.0', score: 9.3, vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N' }]);
    expect(stripOrigin(a.affected[0])).toEqual({ ecosystem: 'pypi', packageName: 'example-yanked', purl: 'pkg:pypi/example-yanked', ranges: [], versions: ['1.4.2'] });
    expect(a.affected[1]).toMatchObject({ ecosystem: 'go', vulnerableSymbols: ['(*Decoder).Decode', 'Parse'] });
    expect(a.affected[1]?.ranges[0]?.type).toBe('SEMVER');
  });

  it('marks malware advisories as malicious', () => {
    expect(mapGhsaAdvisory({ ...lodash!, type: 'malware' })?.malicious).toBe(true);
  });
});

describe('parseLinkHeader / parseGhsaCursor', () => {
  it('parses rel links', () => {
    expect(parseLinkHeader(`<https://a/x?after=1>; rel="next", <https://a/x?before=0>; rel="prev"`)).toEqual({
      next: 'https://a/x?after=1',
      prev: 'https://a/x?before=0',
    });
    expect(parseLinkHeader(undefined)).toEqual({});
  });
  it('parses plain and compound cursors', () => {
    expect(parseGhsaCursor(null)).toEqual({ updated: null });
    expect(parseGhsaCursor('2026-10-05T19:37:02Z')).toEqual({ updated: '2026-10-05T19:37:02Z' });
    expect(parseGhsaCursor('2026-10-05T19:37:02Z|abc=')).toEqual({ updated: '2026-10-05T19:37:02Z', after: 'abc=' });
    expect(() => parseGhsaCursor('soon')).toThrow(/Invalid timestamp/);
  });
});

describe('GhsaFeed.fetchSince', () => {
  it('fetches one page per pageSize and reports more via the Link header', async () => {
    const { feed, http } = makeFeed();
    const page = await feed.fetchSince(null);
    expect(http.requests).toEqual([`GET ${URL_P1}`]);
    expect(page.advisories.map((a) => a.id)).toEqual(['CVE-2021-23337', 'CVE-2021-44228']);
    expect(page.hasMore).toBe(true);
    expect(page.nextCursor).toBe('2026-10-05T19:37:02Z');
  });

  it('follows Link rel="next" across HTTP pages until pageSize advisories are collected', async () => {
    const http = new RecordedHttpClient(baseRecordings);
    const feed = new GhsaFeed({ http, bootstrapDays: null, perPage: 2 });
    const page = await feed.fetchSince(null, { pageSize: 4 });
    expect(http.requests).toEqual([`GET ${URL_P1}`, `GET ${URL_P2}`]);
    // 5 raw advisories; the composer-only one is skipped.
    expect(page.advisories.map((a) => a.id)).toEqual(['CVE-2021-23337', 'CVE-2021-44228', 'CVE-2023-32681', 'GHSA-9wx4-h78v-vm56']);
    expect(page.hasMore).toBe(false);
    expect(page.nextCursor).toBe('2026-10-12T09:30:00Z');
  });

  it('continues from an updated cursor (inclusive filter)', async () => {
    const url = `${API}?type=reviewed&sort=updated&direction=asc&updated=%3E%3D2026-10-05T19%3A37%3A02Z&per_page=2`;
    const { feed, http } = makeFeed({ [`GET ${url}`]: { body: fixture('advisories-since-log4j.json') } });
    const page = await feed.fetchSince('2026-10-05T19:37:02Z');
    expect(http.requests).toEqual([`GET ${url}`]);
    expect(page.advisories.map((a) => a.id)).toEqual(['CVE-2021-44228', 'CVE-2023-32681']);
    expect(page.nextCursor).toBe('2026-10-10T03:50:01Z');
    expect(page.hasMore).toBe(false);
  });

  it('uses the after token when a whole page shares the cursor timestamp', async () => {
    const ts = '2026-10-05T19:37:02Z';
    const same = advisories('advisories-page1.json').map((a) => ({ ...a, updated_at: ts }));
    const url1 = `${API}?type=reviewed&sort=updated&direction=asc&updated=%3E%3D2026-10-05T19%3A37%3A02Z&per_page=2`;
    const url2 = `${url1}&after=tok1`;
    const { feed, http } = makeFeed({
      [`GET ${url1}`]: { body: same, headers: { link: `<${url2}>; rel="next"` } },
      [`GET ${url2}`]: { body: advisories('advisories-page2.json').slice(0, 1) },
    });
    const p1 = await feed.fetchSince(ts);
    expect(p1.nextCursor).toBe(`${ts}|tok1`);
    expect(p1.hasMore).toBe(true);
    const p2 = await feed.fetchSince(p1.nextCursor);
    expect(http.requests).toEqual([`GET ${url1}`, `GET ${url2}`]);
    expect(p2.advisories.map((a) => a.id)).toEqual(['CVE-2023-32681']);
    expect(p2.nextCursor).toBe('2026-10-10T03:50:01Z');
  });

  it('sends the API headers and the optional token, and never logs the token', async () => {
    const seen: Record<string, string>[] = [];
    const inner = new RecordedHttpClient(baseRecordings);
    const http: HttpClient = {
      request: async (req) => {
        seen.push(req.headers ?? {});
        return inner.request(req);
      },
    };
    const logger = new RecordingLogger();
    const secret = 'ghp_exampleexampleexampleexample0000';
    await new GhsaFeed({ http, bootstrapDays: null, logger, token: secret, pageSize: 2 }).fetchSince(null);
    expect(seen[0]).toMatchObject({
      accept: 'application/vnd.github+json',
      'x-github-api-version': '2022-11-28',
      authorization: `Bearer ${secret}`,
    });
    expect(JSON.stringify(logger.lines)).not.toContain(secret);

    seen.length = 0;
    await new GhsaFeed({ http, bootstrapDays: null, pageSize: 2 }).fetchSince(null);
    expect(seen[0]?.['authorization']).toBeUndefined();
  });

  it('does not follow Link headers to another origin', async () => {
    const { feed, logger } = makeFeed({
      [`GET ${URL_P1}`]: { body: PAGE1, headers: { Link: '<https://evil.example/advisories?after=x>; rel="next"' } },
    });
    const page = await feed.fetchSince(null, { pageSize: 2 });
    expect(page.hasMore).toBe(false);
    expect(logger.lines.some((l) => l.level === 'warn')).toBe(true);
  });

  it('throws GhsaRateLimitError on rate limiting', async () => {
    const { feed } = makeFeed({
      [`GET ${URL_P1}`]: { status: 403, body: { message: 'API rate limit exceeded' }, headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1795000000' } },
    });
    const err = await feed.fetchSince(null).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(GhsaRateLimitError);
    expect((err as GhsaRateLimitError).resetAt).toBe(new Date(1795000000 * 1000).toISOString());
  });

  it('throws on other HTTP errors', async () => {
    const { feed } = makeFeed({ [`GET ${URL_P1}`]: { status: 500, body: 'oops' } });
    await expect(feed.fetchSince(null)).rejects.toThrow(/HTTP 500/);
  });

  it('is byte-identical for identical input', async () => {
    const make = () => new GhsaFeed({ http: new RecordedHttpClient(baseRecordings), bootstrapDays: null, perPage: 2 });
    const a = await make().fetchSince(null, { pageSize: 4 });
    const b = await make().fetchSince(null, { pageSize: 4 });
    expect(canonicalJson(a)).toBe(canonicalJson(b));
  });
});

describe('GhsaFeed bootstrap window', () => {
  it('a null cursor starts 30 days back by default, and null bootstrapDays reads everything', () => {
    const clock = { now: () => new Date('2026-03-31T00:00:00.000Z') };
    const urls: string[] = [];
    const spy = { request: async (r: { url: string }) => { urls.push(r.url); throw new Error('stop'); } };
    return Promise.all([
      new GhsaFeed({ http: spy as never, clock }).fetchSince(null).catch(() => {}),
      new GhsaFeed({ http: spy as never, clock, bootstrapDays: null }).fetchSince(null).catch(() => {}),
    ]).then(() => {
      expect(urls[0]).toContain(`updated=${encodeURIComponent('>=2026-03-01T00:00:00Z')}`); // Whole seconds
      expect(urls[1]).not.toContain('updated=');
    });
  });
});
