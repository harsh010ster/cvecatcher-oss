import { describe, expect, it } from 'vitest';
import type { Advisory } from '@cvecatcher/contracts';
import { advisoryFeedConformance } from '@cvecatcher/contracts/conformance';
import { fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { CsafFeed, decodeCsafCursor, parseChangesCsv, type CsafFeedOptions } from '../../../src/feeds/csaf/index.js';
import { defaultRecordings, URLS } from './helpers.js';

function setup(over: Partial<CsafFeedOptions> = {}, recordings = defaultRecordings()) {
  const http = new RecordedHttpClient(recordings);
  const logger = new RecordingLogger();
  const clock = fixedClock('2026-11-28T00:00:00.000Z');
  const feed = new CsafFeed({ http, logger, clock, ...over });
  return { feed, http, logger, clock, recordings };
}

const ALL_IDS = [
  'CVE-2026-0001', // Red Hat VEX
  'CVE-2026-113425', 'CVE-2026-121810', 'CVE-2026-123007', 'CVE-2026-123633', 'CVE-2026-123634', // Cisco
  'CVE-2026-111497', // Siemens
];

const docRequests = (http: RecordedHttpClient) => http.requests.filter((r) => r.endsWith('.json') && !r.includes('provider-metadata') && !r.includes('feed-tlp'));

advisoryFeedConformance('CsafFeed (recorded Red Hat, Cisco, Siemens)', () => setup().feed);
advisoryFeedConformance('CsafFeed (one document per page)', () => setup({ pageSize: 1 }).feed);

describe('CsafFeed discovery', () => {
  it('reads every default provider via provider-metadata.json, ROLIE and changes.csv', async () => {
    const { feed, http, logger } = setup();
    const page = await feed.fetchSince(null);
    expect(page.advisories.map((a) => a.id)).toEqual(ALL_IDS);
    expect(page.enrichments).toEqual([]);
    expect(page.hasMore).toBe(false);
    for (const a of page.advisories) expect(a.sources).toEqual(['vendor-csaf']);
    // Red Hat's errata directory is filtered out by default; the path-traversal and http:// entries are never fetched.
    expect(http.requests.some((r) => r.includes('/v2/advisories/'))).toBe(false);
    expect(http.requests.some((r) => r.includes('evil') || r.includes('example.invalid'))).toBe(false);
    // the 404 document is skipped with a warning that carries no document content
    const warn = logger.lines.find((l) => l.msg === 'csaf document not retrievable; skipped');
    expect(warn?.fields).toMatchObject({ provider: 'cisco', url: URLS.ciscoMissing, status: 404 });
    const cursor = decodeCsafCursor(page.nextCursor);
    expect(cursor.pos).toBeNull();
    expect(cursor.marks).toEqual({
      [URLS.redhatVexDir]: '2026-11-20T10:00:05.000Z',
      'https://www.cisco.com/.well-known/csaf/': '2026-11-27T20:04:38.000Z',
      [URLS.siemensFeed]: '2026-11-27T00:00:00.000Z',
    });
  });

  it('pages one document at a time without refetching and resumes from the cursor', async () => {
    const { feed, http } = setup({ pageSize: 1 });
    const seen: Advisory[] = [];
    let cursor: string | null = null;
    let pages = 0;
    for (;;) {
      const page = await feed.fetchSince(cursor);
      seen.push(...page.advisories);
      cursor = page.nextCursor;
      pages++;
      if (!page.hasMore) break;
      expect(pages).toBeLessThan(10);
    }
    expect(seen.map((a) => a.id)).toEqual(ALL_IDS);
    const docs = docRequests(http);
    expect(new Set(docs).size).toBe(docs.length);
    // listings are cached between pages (fixed clock, default TTL)
    expect(http.requests.filter((r) => r === `GET ${URLS.ciscoChanges}`)).toHaveLength(1);
  });

  it('is incremental: a finished cursor fetches nothing until a distribution changes', async () => {
    const { feed, http, recordings } = setup({ listingTtlMs: 0 });
    const first = await feed.fetchSince(null);
    const before = docRequests(http).length;
    const second = await feed.fetchSince(first.nextCursor);
    expect(second.advisories).toEqual([]);
    expect(second.hasMore).toBe(false);
    expect(second.nextCursor).toBe(first.nextCursor);
    expect(docRequests(http)).toHaveLength(before);

    // Red Hat republishes the VEX document
    recordings[`GET ${URLS.redhatVexChanges}`] = { body: '"2026/cve-2026-0001.json","2026-11-28T07:00:00+00:00"\n' };
    const third = await feed.fetchSince(second.nextCursor);
    expect(third.advisories.map((a) => a.id)).toEqual(['CVE-2026-0001']);
    expect(docRequests(http).slice(before)).toEqual([`GET ${URLS.redhatVexDoc}`]);
    expect(decodeCsafCursor(third.nextCursor).marks[URLS.redhatVexDir]).toBe('2026-11-28T07:00:00.000Z');
  });

  it('honours a bootstrap window for a null cursor', async () => {
    const { feed, http } = setup({ since: '2026-11-25T00:00:00Z' });
    const page = await feed.fetchSince(null);
    expect(page.advisories.map((a) => a.id)).toEqual(ALL_IDS.slice(1));
    expect(http.requests).not.toContain(`GET ${URLS.redhatVexDoc}`);
  });

  it('skips a provider whose metadata is missing but fails the page on a transient error', async () => {
    const gone = defaultRecordings();
    gone[`GET ${URLS.ciscoMeta}`] = { status: 404, body: '' };
    const a = setup({}, gone);
    const page = await a.feed.fetchSince(null);
    expect(page.advisories.map((x) => x.id)).toEqual(['CVE-2026-0001', 'CVE-2026-111497']);
    expect(a.logger.lines.some((l) => l.level === 'warn' && l.fields.provider === 'cisco')).toBe(true);

    const flaky = defaultRecordings();
    flaky[`GET ${URLS.siemensDoc}`] = { status: 503, body: '' };
    await expect(setup({}, flaky).feed.fetchSince(null)).rejects.toThrow(/HTTP 503/);
  });

  it('skips invalid and non-public documents', async () => {
    const rec = defaultRecordings();
    rec[`GET ${URLS.redhatVexDoc}`] = { body: '{ not json' };
    rec[`GET ${URLS.siemensDoc}`] = { body: JSON.stringify({ document: { csaf_version: '2.0', distribution: { tlp: { label: 'RED' } }, tracking: { id: 'SSA-1' } }, vulnerabilities: [{ cve: 'CVE-2026-9' }] }) };
    const { feed, logger } = setup({}, rec);
    const page = await feed.fetchSince(null);
    expect(page.advisories.map((a) => a.id)).toEqual(ALL_IDS.slice(1, 6));
    expect(logger.lines.some((l) => l.msg === 'csaf document invalid; skipped' && l.fields.url === URLS.redhatVexDoc)).toBe(true);
  });

  it('rejects malformed cursors', async () => {
    await expect(setup().feed.fetchSince('garbage')).rejects.toThrow(/malformed cursor/);
    await expect(setup().feed.fetchSince('{"v":2}')).rejects.toThrow(/unsupported cursor/);
  });
});

describe('parseChangesCsv', () => {
  it('handles quoted and unquoted rows and blank lines', () => {
    expect(parseChangesCsv('"2026/a.json","2026-01-02T00:00:00Z"\r\n\n2026/b.json,2026-01-01T00:00:00+00:00\n"2026/c ""q"".json","x"\n')).toEqual([
      { path: '2026/a.json', updated: '2026-01-02T00:00:00Z' },
      { path: '2026/b.json', updated: '2026-01-01T00:00:00+00:00' },
      { path: '2026/c "q".json', updated: 'x' },
    ]);
  });
});
