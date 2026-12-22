import { describe, expect, it } from 'vitest';
import { InMemoryTargetRepository, RecordingLogger, T, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { TargetRepositoryLocator, contextFactory } from '../src/lookups.js';

describe('TargetRepositoryLocator (GitHub webhooks)', () => {
  it('matches GitHub targets only, never another host with the same owner/name (WP-91 finding)', async () => {
    const targets = new InMemoryTargetRepository();
    await targets.upsert(tenantContext(T), sampleTarget({ id: 'gh', ref: 'acme/payments' }));
    await targets.upsert(tenantContext(T), sampleTarget({ id: 'gl', ref: 'acme/payments', provider: 'gitlab' }));
    const loc = new TargetRepositoryLocator(targets, contextFactory(new RecordingLogger(), async () => 'eu'));
    expect(await loc.targetIdsForRepo(T, 'Acme/Payments')).toEqual(['gh']);
  });
});

describe('WebhookBridge host routes (Wave 13 integration)', () => {
  it('dispatches host paths to their handler, and a host GitHub handler replaces the plain one', async () => {
    const { WebhookBridge } = await import('../src/server.js');
    const { json } = await import('../src/types.js');
    const tag = (name: string) => ({ handle: async () => json(202, { by: name }) });
    const bridge = new WebhookBridge({ github: tag('plain'), hosts: { '/webhooks/gitlab': tag('gitlab'), '/webhooks/github': tag('host-github') } }, new RecordingLogger());
    const call = (path: string) => bridge.dispatch({ method: 'POST', path, headers: {}, rawBody: Buffer.from('{}') });
    expect((await call('/webhooks/gitlab')).body).toEqual({ by: 'gitlab' });
    expect((await call('/webhooks/github')).body).toEqual({ by: 'host-github' });
    expect((await call('/webhooks/bitbucket')).status).toBe(404);
  });
});
