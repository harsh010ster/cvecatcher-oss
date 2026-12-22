/**
 * GET /v1/scans (why a scan stopped: cause code + sentence) and POST /v1/scans/:targetId/retry ("retry now",
 * no double start) on the composed hosted API; one test per cause through the stored sentence.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { TenantContext, TenantId } from '@cvecatcher/contracts';
import { sampleTarget } from '@cvecatcher/contracts/fakes';
import { SCAN_FAILURE_CAUSES, SCAN_FAILURE_SENTENCES, ScanStageTimeoutError, ScanTooLargeError, type ScanFailureCause } from '@cvecatcher/inventory';
import type { ApiDeps } from '../src/deps.js';
import { FAILED_RETRY_COOLDOWN_MS, RETRY_COOLDOWN_MS, retryState, scanStatusView } from '../src/routes/scans.js';
import { NOW, startHostedWorld, type HostedWorld } from './hosted-world.js';

let w: HostedWorld;
let cookie: string;
let csrf: Record<string, string>;
let ctx: TenantContext;
const T1 = 'repo-0000000000a1';
const T2 = 'repo-0000000000a2';

beforeAll(async () => {
  w = await startHostedWorld();
  const s = await w.signIn('github');
  cookie = s.cookie;
  csrf = s.csrf;
  ctx = { tenantId: String(s.me.json.tenantId) as TenantId, region: 'eu', logger: w.logger };
  for (const id of [T1, T2]) await w.api.modules.repoTargets.upsert(ctx, { ...sampleTarget({ tenantId: ctx.tenantId }), id, ref: `acme/${id}` });
}, 60_000);
afterAll(async () => { await w?.close(); });

const at = (ms: number) => new Date(Date.parse(NOW) + ms).toISOString();
const deps = () => w.api.deps as ApiDeps;

const SENTENCE: Record<ScanFailureCause, string> = {
  ...SCAN_FAILURE_SENTENCES,
  too_many_files: new ScanTooLargeError(60_000, 50_000).message,
  took_too_long: new ScanStageTimeoutError('fetch', 600_000).message,
};

describe('GET /v1/scans', () => {
  it.each([...SCAN_FAILURE_CAUSES])('%s: the stored sentence comes back with its stable code', async (cause) => {
    await deps().scanProgress!.put(ctx, { targetId: T1, stage: 'failed', reason: SENTENCE[cause], updatedAt: at(-10 * 60_000) });
    const r = await w.call('GET', `/v1/scans?targets=${T1}`, { cookie });
    expect(r.status, r.text).toBe(200);
    expect(r.json.items[0]).toMatchObject({
      targetId: T1, stage: 'failed', cause, reason: SENTENCE[cause],
      needsAction: cause === 'github_access_lost' || cause === 'repo_not_found', retry: { allowed: true },
    });
  });

  it('a running scan has no cause and cannot be retried; unknown targets are `unknown`', async () => {
    await deps().scanProgress!.put(ctx, { targetId: T1, stage: 'fetching', updatedAt: NOW });
    const r = await w.call('GET', `/v1/scans?targets=${T1},${T2}`, { cookie });
    expect(r.json.items).toMatchObject([
      { targetId: T1, stage: 'fetching', cause: null, retry: { allowed: false, reason: 'scan_running' } },
      { targetId: T2, stage: 'unknown', cause: null, retry: { allowed: true } },
    ]);
  });

  it('pure views: the cooldown and a stale running scan', () => {
    const now = new Date(NOW);
    expect(retryState({ targetId: T1, stage: 'done', updatedAt: at(-30_000) }, now)).toEqual({ allowed: false, reason: 'retry_too_soon', retryAfterSeconds: (RETRY_COOLDOWN_MS - 30_000) / 1000 });
    // A stopped scan waits only out a double click.
    expect(retryState({ targetId: T1, stage: 'failed', updatedAt: at(-4_000) }, now)).toEqual({ allowed: false, reason: 'retry_too_soon', retryAfterSeconds: (FAILED_RETRY_COOLDOWN_MS - 4_000) / 1000 });
    expect(retryState({ targetId: T1, stage: 'failed', updatedAt: at(-FAILED_RETRY_COOLDOWN_MS) }, now).allowed).toBe(true);
    expect(retryState({ targetId: T1, stage: 'reading', updatedAt: at(-3_600_000) }, now).allowed).toBe(true);
    expect(scanStatusView(T1, undefined, now)).toMatchObject({ stage: 'unknown', cause: null, needsAction: false });
  });
});

describe('POST /v1/scans/:targetId/retry', () => {
  it('starts the scan, marks it queued, refuses a second start while it runs', async () => {
    await deps().scanProgress!.put(ctx, { targetId: T2, stage: 'failed', reason: SCAN_FAILURE_SENTENCES.rate_limited, updatedAt: at(-3_600_000) });
    const before = w.temporal.starts.length;
    const r = await w.call('POST', `/v1/scans/${T2}/retry`, { cookie, headers: csrf });
    expect(r.status, r.text).toBe(202);
    expect(w.temporal.starts.slice(before)).toMatchObject([{ tenantId: ctx.tenantId, args: [{ tenantId: ctx.tenantId, targetIds: [T2] }] }]);
    expect((await deps().scanProgress!.list(ctx, [T2]))[0]?.stage).toBe('queued');
    const again = await w.call('POST', `/v1/scans/${T2}/retry`, { cookie, headers: csrf });
    expect(again.status).toBe(409);
    expect(again.json.details.code).toBe('scan_running');
  });

  it('within the cooldown after a failure: 429 with retryAfterSeconds', async () => {
    await deps().scanProgress!.put(ctx, { targetId: T2, stage: 'failed', reason: SCAN_FAILURE_SENTENCES.internal, updatedAt: at(-3_000) });
    const r = await w.call('POST', `/v1/scans/${T2}/retry`, { cookie, headers: csrf });
    expect(r.status).toBe(429);
    expect(r.json.details).toMatchObject({ code: 'retry_too_soon', retryAfterSeconds: 7 });
  });

  it('another workspace\'s repository, or a malformed id: 404', async () => {
    expect((await w.call('POST', '/v1/scans/repo-0000000000ff/retry', { cookie, headers: csrf })).status).toBe(404);
    expect((await w.call('POST', '/v1/scans/..%2Fx/retry', { cookie, headers: csrf })).status).toBe(404);
  });
});
