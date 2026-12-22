import { describe, expect, it } from 'vitest';
import { InMemoryTeamRepository, RecordingLogger, tenantContext } from '@cvecatcher/contracts/fakes';
import { ensureDefaultTeam } from '@cvecatcher/ownership';
import { WorkspaceSetupAccounts } from '../src/hosted/adapters.js';
import type { AccountsPort } from '../src/auth/ports.js';

describe('WorkspaceSetupAccounts default team', () => {
  const inner = { createWorkspace: async () => ({ tenantId: 't-new' }) } as unknown as AccountsPort;

  it('a new workspace has the default team', async () => {
    const teams = new InMemoryTeamRepository();
    const a = new WorkspaceSetupAccounts(inner, async () => undefined, new RecordingLogger(), (t) => ensureDefaultTeam(tenantContext(t), teams));
    await a.createWorkspace({ name: 'x', ownerId: 'u', region: 'eu' }, 'now');
    const ctx = tenantContext('t-new');
    expect(await teams.defaultTeamId(ctx)).toBe('everyone');
    expect(await teams.get(ctx, 'everyone')).toMatchObject({ name: 'Everyone', channels: { email: 'members' } });
  });

  it('a failing seed never fails sign-up and is logged by name', async () => {
    const logger = new RecordingLogger();
    const a = new WorkspaceSetupAccounts(inner, async () => undefined, logger, async () => { throw new TypeError('db'); });
    expect(await a.createWorkspace({ name: 'x', ownerId: 'u', region: 'eu' }, 'now')).toEqual({ tenantId: 't-new' });
    expect(logger.lines.find((l) => l.level === 'error')?.fields).toMatchObject({ tenant_id: 't-new', error: 'TypeError' });
  });
});
