import { describe, expect, it } from 'vitest';
import { InMemoryTeamRepository, sampleTeam, tenantContext } from '@cvecatcher/contracts/fakes';
import { ensureDefaultTeam, WORKSPACE_DEFAULT_TEAM_ID } from '../src/index.js';

const ctx = tenantContext('w1');

describe('ensureDefaultTeam', () => {
  it('a workspace without a team gets "Everyone" as default, emailing its members', async () => {
    const teams = new InMemoryTeamRepository();
    expect(await ensureDefaultTeam(ctx, teams)).toBe(true);
    expect(await teams.defaultTeamId(ctx)).toBe(WORKSPACE_DEFAULT_TEAM_ID);
    expect(await teams.get(ctx, WORKSPACE_DEFAULT_TEAM_ID)).toMatchObject({ name: 'Everyone', channels: { email: 'members' }, tenantId: 'w1' });
  });

  it('is idempotent and never changes an existing team', async () => {
    const teams = new InMemoryTeamRepository();
    await ensureDefaultTeam(ctx, teams);
    const before = JSON.stringify(await teams.list(ctx));
    expect(await ensureDefaultTeam(ctx, teams)).toBe(false);
    expect(JSON.stringify(await teams.list(ctx))).toBe(before);
  });

  it('leaves a configured default team alone', async () => {
    const teams = new InMemoryTeamRepository();
    await teams.upsert(ctx, sampleTeam('payments', { tenantId: 'w1' }));
    await teams.setDefaultTeamId(ctx, 'payments');
    expect(await ensureDefaultTeam(ctx, teams)).toBe(false);
    expect(await teams.list(ctx)).toHaveLength(1);
  });

  it('other teams exist but the default id points nowhere: creates Everyone as default', async () => {
    const teams = new InMemoryTeamRepository();
    await teams.upsert(ctx, sampleTeam('payments', { tenantId: 'w1' }));
    expect(await ensureDefaultTeam(ctx, teams)).toBe(true);
    expect(await teams.defaultTeamId(ctx)).toBe('everyone');
    expect((await teams.list(ctx)).map((t) => t.id).sort()).toEqual(['everyone', 'payments']);
  });

  it('is per workspace', async () => {
    const teams = new InMemoryTeamRepository();
    await ensureDefaultTeam(ctx, teams);
    expect(await teams.list(tenantContext('w2'))).toEqual([]);
  });
});
