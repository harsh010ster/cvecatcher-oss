import { describe, expect, it } from 'vitest';
import type { Target } from '@cvecatcher/contracts';
import { InMemoryTargetRepository, RecordingLogger, tenantContext } from '@cvecatcher/contracts/fakes';
import { createHostedActivities, type HostedActivityDeps } from '../src/hosted/activities.js';

// The scheduled rescan re-checks repository visibility first.
function deps(over: Partial<HostedActivityDeps>): HostedActivityDeps {
  const targets = new InMemoryTargetRepository();
  return {
    tenants: { list: async () => [], get: async () => null } as unknown as HostedActivityDeps['tenants'],
    context: async (tenantId: string) => tenantContext(tenantId),
    region: 'eu', excludeTenantIds: [],
    limits: { limits: async () => { throw new Error('unused'); }, grantProducts: async () => undefined } as unknown as HostedActivityDeps['limits'],
    targets, findings: {} as HostedActivityDeps['findings'], teams: {} as HostedActivityDeps['teams'],
    schedules: () => { throw new Error('unused'); }, logger: new RecordingLogger(),
    ...over,
  };
}

describe('hostedRescanTargets: repository visibility', () => {
  it('syncs visibility once per rescan', async () => {
    const calls: string[] = [];
    const d = deps({ repoVisibility: async (ctx) => { calls.push(`sync:${ctx.tenantId}`); return { changed: 1 }; } });
    const t: Target = { id: 't1', tenantId: 'w1', kind: 'repo', ref: 'acme/a', internetFacing: false, environment: 'prod' };
    await d.targets.upsert(tenantContext('w1'), t);
    const a = createHostedActivities(d);
    expect(await a.hostedRescanTargets('w1')).toEqual({ targetIds: ['t1'] });
    expect(calls).toEqual(['sync:w1']);
  });

  it('a failing visibility check never blocks the rescan', async () => {
    const d = deps({ repoVisibility: async () => { throw new Error('host down'); } });
    await d.targets.upsert(tenantContext('w1'), { id: 't1', tenantId: 'w1', kind: 'repo', ref: 'acme/a', internetFacing: false, environment: 'prod' });
    expect(await createHostedActivities(d).hostedRescanTargets('w1')).toEqual({ targetIds: ['t1'] });
  });
});
