/** Watch reads manifest constraints through the target's own Git host. */
import { describe, expect, it } from 'vitest';
import type { GitHostClient, GitHubClient, TenantContext } from '@cvecatcher/contracts';
import { buildFakeWorld } from '@cvecatcher/testkit';
import { createWatchActivities } from '../../src/index.js';
import { GatedAdapter, seedFinding, watchDeps } from '../helpers.js';

const AT = '2026-11-28T12:00:00.000Z';
const noGitHub = { readFile: async () => { throw new Error('github used'); } } as unknown as GitHubClient;

describe('checkFixAvailability on another Git host', () => {
  it('reads the constraint through git.forTarget(target)', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const f = await seedFinding(w);
    const ctx = { tenantId: w.tenantId, region: 'eu', logger: w.logger } as TenantContext;
    const target = (await w.inventory.targets.get(ctx, f.asset.location.targetId))!;
    await w.inventory.targets.upsert(ctx, { ...target, provider: 'gitlab' });
    const gated = new GatedAdapter(w.ecosystems.get('npm'));
    gated.release();
    const asked: string[] = [];
    const gitlab = { key: 'gitlab', readFile: async (_c: TenantContext, repo: string, path: string) => { asked.push(`${repo}:${path}`); return JSON.stringify({ dependencies: { lodash: '^4.17.0' } }); } } as unknown as GitHostClient;
    const git = { forTarget: (t: { provider?: string }) => { if (t.provider !== 'gitlab') throw new Error('wrong provider'); return gitlab; } };
    const a = createWatchActivities(watchDeps(w, { ecosystems: [gated], manifests: { targets: w.inventory.targets, github: noGitHub, git } }));
    const fix = await a.checkFixAvailability(w.tenantId, f.id, AT);
    expect(asked).toHaveLength(1);
    expect(gated.calls[0]!.constraint).toBe('^4.17.0');
    expect(fix!.withinConstraint).toBe(true);
  });

  it('a host without a client or connection only loses the constraint', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const f = await seedFinding(w);
    const git = { forTarget: () => { const e = new Error('No gitlab connection'); e.name = 'GitConnectionMissingError'; throw e; } };
    const a = createWatchActivities(watchDeps(w, { manifests: { targets: w.inventory.targets, github: noGitHub, git } }));
    expect(await a.checkFixAvailability(w.tenantId, f.id, AT)).not.toBeNull();
  });
});
