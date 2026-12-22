import { describe, expect, it } from 'vitest';
import { signals } from '@cvecatcher/contracts/temporal';
import { InMemorySecretStore, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { loadOrCreatePepper, PERSONAL_REF_PEPPER_SECRET } from '../src/main.js';
import { TemporalWorkflowSignaler, WorkflowNotRunningError, type TemporalClientLike } from '../src/temporal.js';

describe('TemporalWorkflowSignaler', () => {
  it('signals through the client handle and maps WorkflowNotFoundError', async () => {
    const calls: unknown[] = [];
    const client: TemporalClientLike = {
      workflow: {
        getHandle: (id) => ({
          signal: async (def, ...args) => {
            if (id === 'gone') throw Object.assign(new Error('workflow not found'), { name: 'WorkflowNotFoundError' });
            calls.push([id, def.name, ...args]);
          },
        }),
      },
    };
    const s = new TemporalWorkflowSignaler(client);
    await s.signal('lifecycle:f1', signals.assign, { actorRef: 'pr_1' });
    expect(calls).toEqual([['lifecycle:f1', 'assign', { actorRef: 'pr_1' }]]);
    await expect(s.signal('gone', signals.assign, { actorRef: 'pr_1' })).rejects.toBeInstanceOf(WorkflowNotRunningError);
    expect(await s.ready()).toBe(true);
  });
});

describe('loadOrCreatePepper', () => {
  it('creates a pepper once and reuses it', async () => {
    const secrets = new InMemorySecretStore();
    const logger = new RecordingLogger();
    const a = await loadOrCreatePepper(secrets, 't', logger);
    expect(Buffer.from(a, 'base64')).toHaveLength(32);
    expect(await loadOrCreatePepper(secrets, 't', logger)).toBe(a);
    expect(await secrets.get('t', PERSONAL_REF_PEPPER_SECRET)).toBe(a);
    expect(JSON.stringify(logger.lines)).not.toContain(a);
  });
});
