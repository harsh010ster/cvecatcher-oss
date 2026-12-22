import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { advisoryFeedConformance } from '@cvecatcher/contracts/conformance';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { CISA_KEV_GITHUB_URL, CISA_KEV_URL, KevFeed, KevHttpError, mapKevEntry } from '../../../src/feeds/kev/index.js';

/** Real CISA KEV catalog (3 entries kept), recorded 2026-11-28. */
const CATALOG = readFileSync(new URL('./fixtures/known_exploited_vulnerabilities.json', import.meta.url), 'utf8');
const RELEASED = '2026-11-27T18:03:12.5733Z';

const recorded = (body: string | object = CATALOG, status = 200) => new RecordedHttpClient({ [`GET ${CISA_KEV_URL}`]: { status, body } });

advisoryFeedConformance('KevFeed (recorded)', () => new KevFeed({ http: recorded() }));

describe('KevFeed', () => {
  it('emits sorted enrichments only, with the catalog dateReleased as cursor', async () => {
    const p = await new KevFeed({ http: recorded() }).fetchSince(null);
    expect(p.advisories).toEqual([]);
    expect(p.hasMore).toBe(false);
    expect(p.nextCursor).toBe(RELEASED);
    expect(p.enrichments.map((e) => e.alias)).toEqual(['CVE-2021-44228', 'CVE-2023-4966', 'CVE-2026-120705']);
    expect(p.enrichments[0]).toEqual({ alias: 'CVE-2021-44228', kev: { dateAdded: '2021-12-10', dueDate: '2021-12-24', knownRansomwareUse: true } });
    expect(p.enrichments[2]?.kev?.knownRansomwareUse).toBe(false);
  });

  it('returns no items when the catalog is unchanged', async () => {
    const logger = new RecordingLogger();
    const p = await new KevFeed({ http: recorded(), logger }).fetchSince(RELEASED);
    expect(p).toEqual({ advisories: [], enrichments: [], nextCursor: RELEASED, hasMore: false });
    expect(logger.lines.map((l) => l.msg)).toEqual(['kev catalog unchanged']);
  });

  it('re-emits the catalog when it was re-released', async () => {
    const p = await new KevFeed({ http: recorded() }).fetchSince('2026-11-20T00:00:00.000Z');
    expect(p.enrichments).toHaveLength(3);
    expect(p.nextCursor).toBe(RELEASED);
  });

  it('maps ransomware use and omits absent optional fields', () => {
    expect(mapKevEntry({ cveID: 'cve-2020-0001 ', dateAdded: '2020-01-01' })).toEqual({ alias: 'CVE-2020-0001', kev: { dateAdded: '2020-01-01' } });
    expect(mapKevEntry({ cveID: 'CVE-2020-0002', dateAdded: '2020-01-01', knownRansomwareCampaignUse: 'Unknown' }).kev?.knownRansomwareUse).toBe(false);
  });

  it('dedupes entries and skips malformed ones', async () => {
    const body = {
      dateReleased: '2026-01-01T00:00:00Z',
      vulnerabilities: [
        { cveID: 'CVE-2020-0002', dateAdded: '2020-01-02' },
        { cveID: 'CVE-2020-0001', dateAdded: '2020-01-01' },
        { cveID: 'CVE-2020-0002', dateAdded: '2020-01-03' },
        { dateAdded: '2020-01-01' },
      ],
    };
    const p = await new KevFeed({ http: recorded(body) }).fetchSince(null);
    expect(p.enrichments).toEqual([
      { alias: 'CVE-2020-0001', kev: { dateAdded: '2020-01-01' } },
      { alias: 'CVE-2020-0002', kev: { dateAdded: '2020-01-03' } },
    ]);
  });

  it('throws on HTTP errors and malformed catalogs', async () => {
    await expect(new KevFeed({ http: recorded('', 503) }).fetchSince(null)).rejects.toBeInstanceOf(KevHttpError);
    await expect(new KevFeed({ http: recorded({ nope: true }) }).fetchSince(null)).rejects.toThrow(/unexpected shape/);
  });

  it("falls back to CISA's GitHub copy when cisa.gov refuses (hosting providers' addresses)", async () => {
    const http = new RecordedHttpClient({ [`GET ${CISA_KEV_URL}`]: { status: 403, body: '' }, [`GET ${CISA_KEV_GITHUB_URL}`]: { status: 200, body: CATALOG } });
    const logger = new RecordingLogger();
    const p = await new KevFeed({ http, logger }).fetchSince(null);
    expect(p.enrichments.length).toBeGreaterThan(0);
    expect(p.nextCursor).toBe(RELEASED);
    expect(JSON.stringify(logger.lines)).toContain('fallback');
  });

  it('a mirror url (air-gap) has no fallback; the first error is the one reported', async () => {
    const mirror = 'https://mirror.local/kev.json';
    const http = new RecordedHttpClient({ [`GET ${mirror}`]: { status: 503, body: '' }, [`GET ${CISA_KEV_GITHUB_URL}`]: { status: 200, body: CATALOG } });
    await expect(new KevFeed({ http, url: mirror }).fetchSince(null)).rejects.toBeInstanceOf(KevHttpError);
  });
});
