import { afterEach, describe, expect, it } from 'vitest';
import { startAuthWorld } from './auth-world.js';

// WP-89 finding: the router used to build ctx.tenant from the deployment's fixed tenant, so a hosted session for
// workspace B read workspace A's findings. ctx.tenant now comes from the authenticated principal.
describe('hosted sessions are isolated per workspace', () => {
  let world: Awaited<ReturnType<typeof startAuthWorld>> | undefined;
  afterEach(async () => { await world?.close?.(); world = undefined; });

  it('a new workspace sees none of the seeded tenant findings', async () => {
    world = await startAuthWorld({ allowAnyTenant: true });
    const { cookie } = await world.signIn('github');
    const r = await world.call('GET', '/v1/findings', { cookie });
    expect(r.status).toBe(200);
    expect(Object.keys(world.base.seeded).length).toBeGreaterThan(0); // the deployment tenant does have findings
    expect((r.json as { items: unknown[] }).items).toEqual([]);
  });

  // teams/ownership, privacy, triage and usage read ctx.deps.tenantId (the deployment tenant)
  // until they were switched to ctx.tenant.tenantId; a hosted workspace then read the operator's ownership.yaml.
  it('a new workspace does not read the deployment tenant ownership.yaml', async () => {
    world = await startAuthWorld({ allowAnyTenant: true });
    await world.base.deps.ownershipDocs.put(world.base.deps.tenantId, 'teams: []\n');
    expect(await world.base.deps.ownershipDocs.get(world.base.deps.tenantId)).not.toBeNull();
    const { cookie } = await world.signIn('github');
    const r = await world.call('GET', '/v1/ownership', { cookie });
    expect(r.status).toBe(404);
  });
});
