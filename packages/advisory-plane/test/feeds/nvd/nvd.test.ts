import { describe, expect, it } from 'vitest';
import type { HttpClient } from '@cvecatcher/contracts';
import { advisoryFeedConformance } from '@cvecatcher/contracts/conformance';
import { RecordingLogger, fixedClock } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  NvdFeed, NvdHttpError, decodeNvdCursor, encodeNvdCursor, mapCpeMatch, mapNvdCve, normalizeNvdTimestamp,
} from '../../../src/feeds/nvd/index.js';
import { EDGE, LOG4J, REJECTED, nvdUrl, page } from './fixtures.js';

/** contracts v0.3 adds AffectedRange.origin; these shape assertions predate it and compare without it (origin has its own test). */
const stripOrigin = <T,>(x: T): T => (Array.isArray(x) ? (x.map((r) => stripOrigin(r)) as T) : x && typeof x === 'object' && 'ranges' in (x as object) ? (({ origin: _o, ...r }) => r)(x as { origin?: string }) as T : x);


const NOW = '2026-11-28T00:00:00.000Z';

class SpyHttp implements HttpClient {
  readonly calls: { url: string; headers: Record<string, string> }[] = [];
  constructor(private readonly inner: HttpClient) {}
  request(req: Parameters<HttpClient['request']>[0]) {
    this.calls.push({ url: req.url, headers: { ...req.headers } });
    return this.inner.request(req);
  }
}

function feed(recordings: ConstructorParameters<typeof RecordedHttpClient>[0], extra: Partial<ConstructorParameters<typeof NvdFeed>[0]> = {}) {
  const sleeps: number[] = [];
  const http = new SpyHttp(new RecordedHttpClient(recordings));
  const f = new NvdFeed({ http, clock: fixedClock(NOW), sleep: async (ms) => { sleeps.push(ms); }, ...extra });
  return { f, http, sleeps };
}

// ---------------------------------------------------------------- conformance
advisoryFeedConformance('NvdFeed (recorded)', () =>
  feed({
    [nvdUrl('2026-07-31T00:00:00.000Z', NOW, 2000, 0)]: { body: page([LOG4J, EDGE, REJECTED], 0, 3, 2000) },
  }).f,
);

// ---------------------------------------------------------------- version-range mapping
describe('NVD cpeMatch -> AffectedRange', () => {
  const cpe = 'cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*';

  it('only versionEndExcluding: introduced 0, fixed', () => {
    expect(mapCpeMatch({ vulnerable: true, criteria: cpe, versionEndExcluding: '1.2.3' })).toEqual({
      cpe, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.2.3' }] }],
    });
  });

  it('only versionEndIncluding: introduced 0, last_affected', () => {
    expect(mapCpeMatch({ vulnerable: true, criteria: cpe, versionEndIncluding: '4.5' })).toEqual({
      cpe, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { last_affected: '4.5' }] }],
    });
  });

  it('start including + end excluding', () => {
    expect(mapCpeMatch({ vulnerable: true, criteria: cpe, versionStartIncluding: '2.0', versionEndExcluding: '2.5' }).ranges).toEqual([
      { type: 'ECOSYSTEM', events: [{ introduced: '2.0' }, { fixed: '2.5' }] },
    ]);
  });

  it('start including + end including', () => {
    expect(mapCpeMatch({ vulnerable: true, criteria: cpe, versionStartIncluding: '2.0', versionEndIncluding: '2.9' }).ranges).toEqual([
      { type: 'ECOSYSTEM', events: [{ introduced: '2.0' }, { last_affected: '2.9' }] },
    ]);
  });

  it('start excluding maps to introduced_exclusive (the bound itself is not affected)', () => {
    expect(mapCpeMatch({ vulnerable: true, criteria: cpe, versionStartExcluding: '3.0', versionEndExcluding: '3.4' }).ranges).toEqual([
      { type: 'ECOSYSTEM', events: [{ introduced_exclusive: '3.0' }, { fixed: '3.4' }] },
    ]);
  });

  it('only a start bound: open-ended range', () => {
    expect(mapCpeMatch({ vulnerable: true, criteria: cpe, versionStartIncluding: '7.0' }).ranges).toEqual([
      { type: 'ECOSYSTEM', events: [{ introduced: '7.0' }] },
    ]);
  });

  it('Excluding wins over Including when NVD (incorrectly) sends both end bounds', () => {
    expect(mapCpeMatch({ vulnerable: true, criteria: cpe, versionEndIncluding: '1.0', versionEndExcluding: '1.1' }).ranges[0]?.events).toEqual([
      { introduced: '0' }, { fixed: '1.1' },
    ]);
  });

  it('no bounds and wildcard version: every version affected', () => {
    expect(mapCpeMatch({ vulnerable: true, criteria: cpe })).toEqual({ cpe, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] });
  });

  it('no bounds and a concrete version: versions list, no ranges', () => {
    const exact = 'cpe:2.3:a:example:exact:1.0.1:*:*:*:*:*:*:*';
    expect(mapCpeMatch({ vulnerable: true, criteria: exact })).toEqual({ cpe: exact, ranges: [], versions: ['1.0.1'] });
  });

  it('escaped characters in the CPE version are unescaped', () => {
    expect(mapCpeMatch({ vulnerable: true, criteria: 'cpe:2.3:a:example:escaped:1.0\\:2:*:*:*:*:*:*:*' }).versions).toEqual(['1.0:2']);
  });

  it('concrete version with a concrete update: only the CPE pins it', () => {
    const c = 'cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*';
    expect(mapCpeMatch({ vulnerable: true, criteria: c })).toEqual({ cpe: c, ranges: [] });
  });

  it('NA version ("-"): neither ranges nor versions', () => {
    const c = 'cpe:2.3:h:example:box:-:*:*:*:*:*:*:*';
    expect(mapCpeMatch({ vulnerable: true, criteria: c })).toEqual({ cpe: c, ranges: [] });
  });
});

// ---------------------------------------------------------------- full record mapping
describe('mapNvdCve', () => {
  it('maps the edge-case record', () => {
    const a = mapNvdCve(EDGE);
    expect(a.id).toBe('CVE-2099-0001');
    expect(a.aliases).toEqual([]);
    expect(a.sources).toEqual(['nvd']);
    expect(a.summary).toBe('Example product before 1.2.3 allows things.');
    expect(a.details).toBe('Example product before 1.2.3 allows things. Second sentence.');
    expect(a.published).toBe('2099-01-02T03:04:05.678Z');
    expect(a.modified).toBe('2099-02-03T04:05:06.789Z');
    expect(a.withdrawn).toBeUndefined();
    // Primary v3.1 wins over Secondary; v4.0 falls back to the only (Secondary) metric; v2 is kept (contracts v0.2).
    expect(a.cvss).toEqual([
      { version: '2.0', score: 7.5, vector: 'AV:N/AC:L/Au:N/C:P/I:P/A:P' },
      { version: '3.1', score: 9.8, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
      { version: '4.0', score: 9.3, vector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N' },
    ]);
    const cpes = a.affected.map((r) => r.cpe);
    // vulnerable=false and negated nodes are dropped, the duplicate is deduped, output is sorted.
    expect(cpes).not.toContain('cpe:2.3:o:example:os:-:*:*:*:*:*:*:*');
    expect(cpes).not.toContain('cpe:2.3:a:example:negated:*:*:*:*:*:*:*:*');
    expect(cpes.filter((c) => c?.includes(':widget:'))).toHaveLength(1);
    expect(a.affected).toHaveLength(8);
    expect(a.affected.find((r) => r.cpe?.includes(':gadget:'))?.ranges).toEqual([
      { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { last_affected: '4.5' }] },
    ]);
    expect(a.references).toEqual([
      { type: 'FIX', url: 'https://example.com/patch' },
      { type: 'ADVISORY', url: 'https://example.com/advisory' },
      { type: 'EVIDENCE', url: 'https://example.com/exploit' },
      { type: 'WEB', url: 'https://example.com/blog' },
    ]);
  });

  it('is deterministic regardless of cpeMatch order', () => {
    const shuffled = structuredClone(EDGE);
    shuffled.configurations![0]!.nodes![0]!.cpeMatch!.reverse();
    expect(JSON.stringify(mapNvdCve(shuffled))).toBe(JSON.stringify(mapNvdCve(EDGE)));
  });

  it('maps the recorded log4j record, including KEV fields carried by NVD', () => {
    const a = mapNvdCve(LOG4J);
    expect(a.id).toBe('CVE-2021-44228');
    expect(a.cvss).toEqual([
      { version: '2.0', score: 9.3, vector: 'AV:N/AC:M/Au:N/C:C/I:C/A:C' },
      { version: '3.1', score: 10, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' },
    ]);
    expect(a.kev).toEqual({ dateAdded: '2021-12-10', dueDate: '2021-12-24' });
    expect(stripOrigin(a.affected)).toContainEqual({
      cpe: 'cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*',
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.13.0' }, { fixed: '2.15.0' }] }],
    });
    expect(stripOrigin(a.affected)).toContainEqual({ cpe: 'cpe:2.3:a:apache:log4j:2.0:-:*:*:*:*:*:*', ranges: [], versions: ['2.0'] });
    expect(stripOrigin(a.affected)).toContainEqual({ cpe: 'cpe:2.3:a:apache:log4j:2.0:rc1:*:*:*:*:*:*', ranges: [] });
  });

  it('marks rejected CVEs as withdrawn', () => {
    const a = mapNvdCve(REJECTED);
    expect(a.withdrawn).toBe('2099-03-01T00:00:00.000Z');
    expect(stripOrigin(a.affected)).toEqual([]);
    expect(a.cvss).toEqual([]);
  });

  it('normalizes timestamps with and without zone', () => {
    expect(normalizeNvdTimestamp('2021-12-10T10:15:09.143')).toBe('2021-12-10T10:15:09.143Z');
    expect(normalizeNvdTimestamp('2021-12-10T10:15:09.143Z')).toBe('2021-12-10T10:15:09.143Z');
    expect(normalizeNvdTimestamp('2021-12-10T11:15:09.143+01:00')).toBe('2021-12-10T10:15:09.143Z');
  });
});

// ---------------------------------------------------------------- feed: windows, paging, auth, throttling
describe('NvdFeed', () => {
  it('pages within a window with startIndex, then closes the window', async () => {
    const start = '2026-11-01T00:00:00.000Z';
    const { f, http, sleeps } = feed(
      {
        [nvdUrl(start, NOW, 2, 0)]: { body: page([LOG4J, EDGE], 0, 3, 2) },
        [nvdUrl(start, NOW, 2, 2)]: { body: page([REJECTED], 2, 3, 2) },
      },
      { delayMs: 6000 },
    );
    const p1 = await f.fetchSince(start, { pageSize: 2 });
    expect(p1.advisories.map((a) => a.id)).toEqual(['CVE-2021-44228', 'CVE-2099-0001']);
    expect(p1.enrichments).toEqual([]);
    expect(p1.hasMore).toBe(true);
    expect(p1.nextCursor).toBe(`nvd1|${start}|${NOW}|2`);

    const p2 = await f.fetchSince(p1.nextCursor, { pageSize: 2 });
    expect(p2.advisories.map((a) => a.id)).toEqual(['CVE-2099-0002']);
    expect(p2.hasMore).toBe(false);
    expect(p2.nextCursor).toBe(NOW);

    expect(http.calls).toHaveLength(2);
    expect(http.calls[0]!.headers.apiKey).toBeUndefined();
    // Fixed clock: the second request waits the full delay; the first never waits.
    expect(sleeps).toEqual([6000]);
  });

  it('splits long ranges into windows of at most 120 days', async () => {
    const start = '2026-01-01T00:00:00.000Z';
    const end = '2026-05-01T00:00:00.000Z'; // +120 days
    const { f } = feed({ [nvdUrl(start, end, 2000, 0)]: { body: page([EDGE], 0, 1, 2000) } });
    const p = await f.fetchSince(start);
    expect(p.hasMore).toBe(true);
    expect(p.nextCursor).toBe(end);
  });

  it('honours a smaller configured window', async () => {
    const start = '2026-11-01T00:00:00.000Z';
    const end = '2026-11-08T00:00:00.000Z';
    const { f } = feed({ [nvdUrl(start, end, 2000, 0)]: { body: page([], 0, 0, 2000) } }, { windowDays: 7 });
    const p = await f.fetchSince(start);
    expect(p).toEqual({ advisories: [], enrichments: [], nextCursor: end, hasMore: true });
  });

  it('bootstraps from now - bootstrapDays when the cursor is null', async () => {
    const { f, http } = feed({ [nvdUrl('2026-11-21T00:00:00.000Z', NOW, 2000, 0)]: { body: page([], 0, 0, 2000) } }, { bootstrapDays: 7 });
    const p = await f.fetchSince(null);
    expect(p.nextCursor).toBe(NOW);
    expect(p.hasMore).toBe(false);
    expect(http.calls).toHaveLength(1);
  });

  it('makes no request when already caught up', async () => {
    const { f, http } = feed({});
    expect(await f.fetchSince(NOW)).toEqual({ advisories: [], enrichments: [], nextCursor: NOW, hasMore: false });
    expect(http.calls).toHaveLength(0);
  });

  it('sends the apiKey header and never logs it', async () => {
    const logger = new RecordingLogger();
    const start = '2026-11-27T00:00:00.000Z';
    const { f, http } = feed({ [nvdUrl(start, NOW, 2000, 0)]: { body: page([EDGE], 0, 1, 2000) } }, { apiKey: 'sekrit-key', logger });
    await f.fetchSince(start);
    expect(http.calls[0]!.headers.apiKey).toBe('sekrit-key');
    expect(JSON.stringify(logger.lines)).not.toContain('sekrit-key');
    expect(logger.lines.some((l) => l.msg === 'nvd page fetched')).toBe(true);
  });

  it('uses a shorter default delay with an API key', async () => {
    const start = '2026-11-27T00:00:00.000Z';
    const { f, sleeps } = feed({ [nvdUrl(start, NOW, 2000, 0)]: { body: page([], 0, 0, 2000) } }, { apiKey: 'k' });
    await f.fetchSince(start);
    await f.fetchSince(start);
    expect(sleeps).toEqual([600]);
  });

  it('throws NvdHttpError on rate limiting', async () => {
    const start = '2026-11-27T00:00:00.000Z';
    const { f } = feed({ [nvdUrl(start, NOW, 2000, 0)]: { status: 403, body: '' } });
    await expect(f.fetchSince(start)).rejects.toBeInstanceOf(NvdHttpError);
  });

  it('round-trips and validates cursors', () => {
    expect(decodeNvdCursor(encodeNvdCursor({ start: '2026-01-01T00:00:00.000Z', end: NOW, startIndex: 4000 }))).toEqual({
      start: '2026-01-01T00:00:00.000Z', end: NOW, startIndex: 4000,
    });
    expect(() => decodeNvdCursor('garbage')).toThrow();
    expect(() => decodeNvdCursor('nvd1|2026-01-01T00:00:00.000Z|x|1')).toThrow();
    expect(() => new NvdFeed({ http: new RecordedHttpClient({}), windowDays: 121 })).toThrow(RangeError);
  });
});
