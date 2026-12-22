/**
 * Live staging advisory sync failed with "GhsaFeed: GET /advisories failed with HTTP 422" (attempt 9 and
 * counting). The bootstrap window sent `updated=>=<Date.toISOString()>`, i.e. milliseconds (`.000Z`), and the stored
 * cursor kept that form. The bound is now whole seconds with Z; a failing request logs at error level with the status
 * and GitHub's message, and the error carries the message (never the token).
 */
import { describe, expect, it } from 'vitest';
import type { HttpClient } from '@cvecatcher/contracts';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { GhsaFeed, ghsaDateBound, githubErrorMessage } from '../../../src/feeds/ghsa/index.js';

const TOKEN = 'ghp_' + 'z'.repeat(36);

class Capture implements HttpClient {
  readonly urls: string[] = [];
  constructor(private readonly status = 200, private readonly body: unknown = []) {}
  async request(req: Parameters<HttpClient['request']>[0]) {
    this.urls.push(req.url);
    return { status: this.status, headers: {}, body: new TextEncoder().encode(JSON.stringify(this.body)) };
  }
}

describe('GHSA updated filter', () => {
  it('the exact first request of a fresh feed: whole seconds, Z, no fraction', async () => {
    const http = new Capture();
    const feed = new GhsaFeed({ http, clock: { now: () => new Date('2026-12-03T20:15:00.123Z') } });
    const page = await feed.fetchSince(null);
    expect(http.urls).toEqual([
      'https://api.github.com/advisories?type=reviewed&sort=updated&direction=asc&updated=%3E%3D2026-11-03T20%3A15%3A00Z&per_page=100',
    ]);
    expect(decodeURIComponent(http.urls[0]!)).not.toMatch(/\.\d{3}Z/);
    // An empty page keeps the bound as the cursor; the next call still sends whole seconds.
    await feed.fetchSince(page.nextCursor);
    expect(http.urls[1]).toContain('updated=%3E%3D2026-11-03T20%3A15%3A00Z&');
  });

  it('a cursor stored with milliseconds by an earlier version is sent without them (rounded down: inclusive bound)', async () => {
    const http = new Capture();
    await new GhsaFeed({ http }).fetchSince('2026-11-03T20:15:00.999Z');
    expect(http.urls[0]).toContain(`updated=${encodeURIComponent('>=2026-11-03T20:15:00Z')}&`);
    expect(ghsaDateBound('2026-10-05T19:37:02Z')).toBe('2026-10-05T19:37:02Z');
    expect(ghsaDateBound('2026-10-05T19:37:02.5+02:00')).toBe('2026-10-05T17:37:02Z');
    expect(() => ghsaDateBound('yesterday')).toThrow(/invalid timestamp/);
  });

  it('a refused request is visible: error log with status and GitHub\'s message, no token', async () => {
    const logger = new RecordingLogger();
    const http = new Capture(422, { message: 'Validation Failed', errors: [{ resource: 'Advisory', field: 'updated', code: 'invalid' }], documentation_url: 'https://docs.github.com/rest' });
    const err = await new GhsaFeed({ http, token: TOKEN, logger, clock: { now: () => new Date('2026-12-03T20:15:00Z') } }).fetchSince(null).then(() => new Error("expected a failure"), (e: unknown) => e as Error);
    expect(err.message).toBe('GhsaFeed: GET /advisories failed with HTTP 422: Validation Failed; updated: invalid');
    const line = logger.lines.find((e) => e.level === 'error');
    expect(line).toMatchObject({ msg: 'ghsa request failed', fields: { status: 422, github_message: 'Validation Failed; updated: invalid' } });
    expect(JSON.stringify(logger.lines)).not.toContain(TOKEN);
    expect(githubErrorMessage(new TextEncoder().encode('<html>oops'))).toBe('');
  });
});
