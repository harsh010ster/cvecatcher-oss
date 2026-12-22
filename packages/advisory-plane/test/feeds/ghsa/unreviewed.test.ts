/** WP-130 sources: GitHub unreviewed advisories (lower confidence, never critical without review). */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { advisoryFeedConformance } from '@cvecatcher/contracts/conformance';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { GhsaFeed, decodeGhsaCompositeCursor, encodeGhsaCompositeCursor, parseGhsaCursor } from '../../../src/feeds/ghsa/index.js';

const API = 'https://api.github.com/advisories';
const fixture = (p: string) => readFileSync(new URL(`./fixtures/${p}`, import.meta.url), 'utf8');
const REVIEWED = `${API}?type=reviewed&sort=updated&direction=asc&per_page=2`;
const UNREVIEWED = `${API}?type=unreviewed&sort=updated&direction=asc&per_page=2`;

function feed(extra: Record<string, { body: string; headers?: Record<string, string> }> = {}) {
  const http = new RecordedHttpClient({
    [`GET ${REVIEWED}`]: { body: fixture('advisories-page2.json') },
    [`GET ${UNREVIEWED}`]: { body: fixture('unreviewed-page1.json') },
    ...extra,
  });
  return { http, feed: new GhsaFeed({ http, bootstrapDays: null, pageSize: 2, includeUnreviewed: true }) };
}

advisoryFeedConformance('GhsaFeed (includeUnreviewed)', () => feed().feed);

describe('GhsaFeed includeUnreviewed', () => {
  it('reads reviewed first, then unreviewed; unreviewed ranges carry reviewed:false; package-less ones are skipped', async () => {
    const page = await feed().feed.fetchSince(null);
    const unrev = page.advisories.filter((a) => a.affected.some((r) => (r as { reviewed?: boolean }).reviewed === false));
    expect(unrev.map((a) => a.id)).toEqual(['CVE-2026-90001']);
    expect(unrev[0]!.aliases).toEqual(['GHSA-2c2c-3h3h-4j4j']);
    expect(page.advisories.some((a) => a.id === 'CVE-2026-90002')).toBe(false);
    // Reviewed advisories are unchanged (no reviewed flag).
    expect(page.advisories.filter((a) => !unrev.includes(a)).every((a) => a.affected.every((r) => !('reviewed' in r)))).toBe(true);
    const c = decodeGhsaCompositeCursor(page.nextCursor);
    expect(c.unreviewed).toBe('2026-11-22T00:00:00Z');
    expect(c.reviewed).not.toBeNull();
  });

  it('does not read the unreviewed stream while the reviewed stream has more pages', async () => {
    const next = `${API}?type=reviewed&sort=updated&direction=asc&per_page=2&after=X`;
    const { http, feed: f } = feed({ [`GET ${REVIEWED}`]: { body: fixture('advisories-page2.json'), headers: { Link: `<${next}>; rel="next"` } } });
    const page = await f.fetchSince(null);
    expect(page.hasMore).toBe(true);
    expect(http.requests.some((k) => k.includes('type=unreviewed'))).toBe(false);
    expect(decodeGhsaCompositeCursor(page.nextCursor).unreviewed).toBeNull();
  });

  it('turning includeUnreviewed off again keeps reading from the composite cursor (integrator review)', async () => {
    const { http, feed: on } = feed();
    const cursor = (await on.fetchSince(null)).nextCursor;
    const off = new GhsaFeed({ http, bootstrapDays: null, pageSize: 2 });
    const reviewed = decodeGhsaCompositeCursor(cursor).reviewed;
    // Before the fix this threw a cursor parse error; now it asks for the reviewed stream at the stored position.
    const url = off.buildUrl(parseGhsaCursor(reviewed), 2);
    await expect(off.fetchSince(cursor)).rejects.toThrow(`no recording for GET ${url}`);
  });

  it('composite cursors round-trip; a pre-WP-130 cursor is the reviewed cursor', () => {
    expect(decodeGhsaCompositeCursor(encodeGhsaCompositeCursor('2026-01-01T00:00:00Z|abc', null))).toEqual({ reviewed: '2026-01-01T00:00:00Z|abc', unreviewed: null });
    expect(decodeGhsaCompositeCursor('2026-01-01T00:00:00Z')).toEqual({ reviewed: '2026-01-01T00:00:00Z', unreviewed: null });
    expect(() => decodeGhsaCompositeCursor('ghsa2|not-a-date|')).toThrow();
  });
});
