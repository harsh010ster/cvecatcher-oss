/** GET /v1/scan-progress: real sub-progress for big repositories, plain failure reasons, stale matching, RBAC. */
import { afterEach, describe, expect, it } from 'vitest';
import { InMemoryScanProgressStore } from '@cvecatcher/inventory';
import { parseTargets, scanDetail, scanProgressRoutes, scanProgressView } from '../src/routes/scan-progress.js';
import { ctxA, ctxOther, startRepoWorld, VIEWER, type RepoWorld } from './repos-world.js';

let w: RepoWorld;
afterEach(async () => w?.close());

const A = 'repo-aaaaaaaaaaaa';
const B = 'repo-bbbbbbbbbbbb';
const C = 'repo-cccccccccccc';
const at = (iso: string) => new Date(iso);

describe('scan progress views', () => {
  it('real counts, never a percentage', () => {
    expect(scanDetail({ targetId: A, stage: 'reading', done: 312, total: 901, updatedAt: '' })).toBe('Reading 312 of 901 dependency files');
    expect(scanDetail({ targetId: A, stage: 'reading', done: 0, total: 1, updatedAt: '' })).toBe('Reading 0 of 1 dependency file');
    expect(scanDetail({ targetId: A, stage: 'matching', packages: 12_000, updatedAt: '' })).toBe('Matching 12,000 packages');
    expect(scanDetail({ targetId: A, stage: 'done', packages: 1, updatedAt: '' })).toBe('Checked 1 package');
    expect(scanDetail({ targetId: A, stage: 'queued', updatedAt: '' })).toBe('Waiting for a free scanner');
    expect(scanDetail({ targetId: A, stage: 'failed', reason: 'Fetching the files took too long (more than 10 minutes).', updatedAt: '' }))
      .toBe('Fetching the files took too long (more than 10 minutes).');
  });

  it('reading is the fetching step; unknown without a row; matching past its budget is failed, not forever', () => {
    const now = at('2026-12-02T10:00:00.000Z');
    expect(scanProgressView(A, { targetId: A, stage: 'reading', done: 312, total: 901, skippedFixtures: 880, updatedAt: '2026-12-02T09:59:00.000Z' }, now))
      .toEqual({ targetId: A, stage: 'fetching', detail: 'Reading 312 of 901 dependency files', done: 312, total: 901, packages: null, skippedFixtures: 880, reason: null, cause: null, updatedAt: '2026-12-02T09:59:00.000Z' });
    expect(scanProgressView(A, undefined, now)).toMatchObject({ stage: 'unknown', detail: null });
    // 12,000 packages: budget 5 min + 12,000 x 20 ms = 9 min.
    const matching = { targetId: A, stage: 'matching' as const, packages: 12_000, updatedAt: '2026-12-02T09:52:00.000Z' };
    expect(scanProgressView(A, matching, now)).toMatchObject({ stage: 'matching', detail: 'Matching 12,000 packages' });
    expect(scanProgressView(A, { ...matching, updatedAt: '2026-12-02T09:50:00.000Z' }, now)).toMatchObject({
      stage: 'failed', reason: 'Matching the packages against advisories took too long (more than 9 minutes).', cause: 'took_too_long',
    });
  });

  it('a failed record\'s cause code passes through (WP-141 stores it); malformed or absent is null', () => {
    const now = at('2026-12-02T10:00:00.000Z');
    const failed = { targetId: A, stage: 'failed' as const, reason: 'Too many files.', updatedAt: '2026-12-02T09:59:00.000Z' };
    expect(scanProgressView(A, { ...failed, cause: 'too_many_files' } as typeof failed, now)).toMatchObject({ stage: 'failed', cause: 'too_many_files', reason: 'Too many files.' });
    expect(scanProgressView(A, failed, now).cause).toBeNull();
    expect(scanProgressView(A, { ...failed, cause: '<script>' } as typeof failed, now).cause).toBeNull();
    expect(scanProgressView(A, { targetId: A, stage: 'queued', cause: 'internal', updatedAt: '' } as unknown as typeof failed, now).cause).toBeNull();
  });

  it('targets: required, valid ids, at most 100, deduplicated and sorted', () => {
    expect(parseTargets(new URL(`http://x/v1/scan-progress?targets=${B},${A},${B}`))).toEqual([A, B]);
    expect(parseTargets(new URL(`http://x/v1/scan-progress?targets=${B}&targets=${A}`))).toEqual([A, B]);
    expect(() => parseTargets(new URL('http://x/v1/scan-progress'))).toThrow();
    expect(() => parseTargets(new URL('http://x/v1/scan-progress?targets=../etc'))).toThrow();
    const many = Array.from({ length: 101 }, (_, i) => `repo-${i.toString(16).padStart(12, '0')}`).join(',');
    expect(() => parseTargets(new URL(`http://x/v1/scan-progress?targets=${many}`))).toThrow();
  });
});

describe('GET /v1/scan-progress', () => {
  it('answers each requested target, in order, tenant-scoped; viewers may read', async () => {
    const scanProgress = new InMemoryScanProgressStore();
    w = await startRepoWorld({ deps: { scanProgress }, extraRoutes: scanProgressRoutes });
    const now = w.deps.clock.now().toISOString();
    await scanProgress.put(ctxA(), { targetId: A, stage: 'reading', done: 312, total: 901, skippedFixtures: 880, updatedAt: now });
    await scanProgress.put(ctxA(), { targetId: B, stage: 'failed', reason: 'This repository is too large for one scan: 45,000 packages; the limit is 30,000.', updatedAt: now });
    await scanProgress.put(ctxOther(), { targetId: C, stage: 'done', packages: 5, updatedAt: now });
    const r = await w.api('GET', `/v1/scan-progress?targets=${C},${B},${A}`, { token: VIEWER() });
    expect(r.status).toBe(200);
    expect(r.json.items.map((i: { targetId: string; stage: string; detail: string | null }) => [i.targetId, i.stage, i.detail])).toEqual([
      [A, 'fetching', 'Reading 312 of 901 dependency files'],
      [B, 'failed', 'This repository is too large for one scan: 45,000 packages; the limit is 30,000.'],
      [C, 'unknown', null],
    ]);
    expect(r.text).not.toMatch(/%/);
  });

  it('400 without targets, 401 without a token, every target unknown when the store is not wired', async () => {
    w = await startRepoWorld({ extraRoutes: scanProgressRoutes });
    expect((await w.api('GET', '/v1/scan-progress')).status).toBe(400);
    expect((await w.api('GET', `/v1/scan-progress?targets=${A}`, { token: null })).status).toBe(401);
    expect((await w.api('GET', `/v1/scan-progress?targets=${A}`)).json.items).toEqual([expect.objectContaining({ targetId: A, stage: 'unknown' })]);
  });
});
