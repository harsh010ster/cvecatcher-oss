import { describe, expect, it } from 'vitest';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { ensureSchedules, scheduleDefinitions, scheduleHash } from '../src/schedules.js';
import { FakeScheduleGateway, TENANT } from './helpers.js';

const ONLINE = ['osv', 'ghsa', 'nvd', 'kev', 'epss', 'vendor-csaf'] as const;

describe('scheduleDefinitions', () => {
  it('matches the snapshot (advisory sync per feed hourly, KEV/EPSS daily, inventory nightly, detect hourly)', () => {
    expect(scheduleDefinitions({ tenantId: TENANT, feeds: ONLINE })).toMatchSnapshot();
  });

  it('air-gapped: only the feeds in the mirror bundle get a sync schedule', () => {
    const ids = scheduleDefinitions({ tenantId: TENANT, feeds: ['osv', 'nvd', 'kev', 'epss'] }).map((d) => d.scheduleId);
    expect(ids).toEqual(['vc-advisory-sync-epss', 'vc-advisory-sync-kev', 'vc-advisory-sync-nvd', 'vc-advisory-sync-osv', `vc-detect-${TENANT}`, `vc-inventory-${TENANT}`]);
  });

  it('is deterministic regardless of feed order and duplicates', () => {
    const a = scheduleDefinitions({ tenantId: TENANT, feeds: ONLINE });
    const b = scheduleDefinitions({ tenantId: TENANT, feeds: [...ONLINE].reverse().concat(['osv']) });
    expect(b).toEqual(a);
    expect(a.map(scheduleHash)).toEqual(b.map(scheduleHash));
  });

  it('every schedule skips overlapping runs and targets the contract task queues', () => {
    for (const d of scheduleDefinitions({ tenantId: TENANT, feeds: ONLINE })) {
      expect(d.overlap).toBe('SKIP');
      expect(['vc-advisory', 'vc-detect']).toContain(d.taskQueue);
    }
  });
});

describe('ensureSchedules (create-or-update, idempotent)', () => {
  it('creates on first start, leaves unchanged schedules alone on restart, updates changed ones', async () => {
    const gw = new FakeScheduleGateway();
    const log = new RecordingLogger();
    const defs = scheduleDefinitions({ tenantId: TENANT, feeds: ['osv', 'kev'] });

    const first = await ensureSchedules(gw, defs, log);
    expect(Object.values(first)).toEqual(['created', 'created', 'created', 'created']);

    gw.calls.length = 0;
    const second = await ensureSchedules(gw, defs, log);
    expect(Object.values(second)).toEqual(['unchanged', 'unchanged', 'unchanged', 'unchanged']);
    expect(gw.calls.every((c) => c.startsWith('describe'))).toBe(true);

    const changed = defs.map((d) => (d.scheduleId === 'vc-advisory-sync-osv' ? { ...d, cronExpressions: ['0 * * * *'] } : d));
    const third = await ensureSchedules(gw, changed, log);
    expect(third['vc-advisory-sync-osv']).toBe('updated');
    expect(Object.values(third).filter((o) => o === 'unchanged')).toHaveLength(3);
    expect(gw.stored.get('vc-advisory-sync-osv')!.def.cronExpressions).toEqual(['0 * * * *']);
  });

  it('a schedule created concurrently by another replica is updated, not duplicated', async () => {
    const gw = new FakeScheduleGateway();
    const [def] = scheduleDefinitions({ tenantId: TENANT, feeds: ['kev'] });
    gw.raceOn.add(def!.scheduleId);
    const out = await ensureSchedules(gw, [def!], new RecordingLogger());
    expect(out[def!.scheduleId]).toBe('updated');
    expect(gw.stored.get(def!.scheduleId)!.hash).toBe(scheduleHash(def!));
  });

  it('a schedule created by hand (no hash memo) is adopted via update', async () => {
    const gw = new FakeScheduleGateway();
    const [def] = scheduleDefinitions({ tenantId: TENANT, feeds: ['kev'] });
    gw.stored.set(def!.scheduleId, { def: def!, hash: '' });
    expect(await ensureSchedules(gw, [def!], new RecordingLogger())).toEqual({ [def!.scheduleId]: 'updated' });
  });
});
