import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { TenantIsolationError } from '@cvecatcher/contracts';
import { InMemoryTeamRepository, sampleTeam, tenantContext } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { loadOwnershipConfig, OWNERSHIP_MIGRATIONS_DIR, PgTeamRepository, syncTeamsFromConfig } from '../src/index.js';
import { EXAMPLE } from './fixtures.js';

let db: Db;
let repo: PgTeamRepository;
const acme = tenantContext('t-acme');
const globex = tenantContext('t-globex');

beforeAll(async () => {
  db = await createPgliteDb();
  expect(await migrate(db, [OWNERSHIP_MIGRATIONS_DIR])).toEqual(['ownership_0100_teams.sql', 'ownership_0200_team_members.sql', 'ownership_0210_assignment_seen.sql']);
  repo = new PgTeamRepository(db);
});
afterAll(async () => { await db.close(); });

describe('PgTeamRepository', () => {
  it('round-trips a team and lists by id', async () => {
    const team = sampleTeam('payments', { onCallSlackGroup: '@pay-oncall', channels: { slack: '#payments-sec', jira: 'PAY' } });
    await repo.upsert(acme, team);
    await repo.upsert(acme, sampleTeam('analytics', { department: undefined, channels: {} }));
    expect(await repo.get(acme, 'payments')).toEqual(team);
    expect(await repo.get(acme, 'nope')).toBeNull();
    expect((await repo.list(acme)).map((t) => t.id)).toEqual(['analytics', 'payments']);
    expect(await repo.get(acme, 'analytics')).toEqual({ id: 'analytics', tenantId: 't-acme', name: 'analytics', channels: {}, notifyThreshold: 'medium' });
  });

  it('upsert replaces fields', async () => {
    await repo.upsert(acme, sampleTeam('payments', { notifyThreshold: 'critical', channels: { slack: '#pay2' } }));
    expect(await repo.get(acme, 'payments')).toMatchObject({ notifyThreshold: 'critical', channels: { slack: '#pay2' } });
    expect((await repo.get(acme, 'payments'))?.onCallSlackGroup).toBeUndefined();
  });

  it('isolates tenants (RLS) and refuses cross-tenant writes', async () => {
    expect(await repo.list(globex)).toEqual([]);
    expect(await repo.get(globex, 'payments')).toBeNull();
    await expect(repo.upsert(globex, sampleTeam('payments'))).rejects.toBeInstanceOf(TenantIsolationError);
    await expect(db.withTenant('t-globex', (sql) => sql.query(
      `INSERT INTO teams (tenant_id, id, name, notify_threshold) VALUES ('t-acme', 'evil', 'evil', 'low')`,
    ))).rejects.toThrow(/row-level security/);
    // Same team id in another tenant is a different row.
    await repo.upsert(globex, sampleTeam('payments', { tenantId: 't-globex', channels: { slack: '#globex' } }));
    expect((await repo.get(acme, 'payments'))?.channels.slack).toBe('#pay2');
    expect((await repo.get(globex, 'payments'))?.channels.slack).toBe('#globex');
  });

  it('default team: fallback, set, switch', async () => {
    expect(await repo.defaultTeamId(acme)).toBe('security-triage');
    await repo.setDefaultTeamId(acme, 'analytics');
    expect(await repo.defaultTeamId(acme)).toBe('analytics');
    await repo.setDefaultTeamId(acme, 'payments');
    expect(await repo.defaultTeamId(acme)).toBe('payments');
    expect(await repo.defaultTeamId(globex)).toBe('security-triage');
    await expect(repo.setDefaultTeamId(acme, 'missing')).rejects.toThrow(/does not exist/);
    expect(await repo.defaultTeamId(acme)).toBe('payments');
  });
});

describe('syncTeamsFromConfig', () => {
  const ctx = tenantContext('t-sync');

  it('writes configured teams, placeholder teams and the default; idempotent', async () => {
    const config = loadOwnershipConfig(EXAMPLE);
    const first = await syncTeamsFromConfig(ctx, repo, config);
    expect(first).toEqual({ upserted: ['it-ops', 'payments', 'platform'], placeholders: ['security-triage'], defaultTeamId: 'security-triage' });
    expect(await repo.defaultTeamId(ctx)).toBe('security-triage');
    expect(await repo.get(ctx, 'payments')).toEqual({
      id: 'payments', tenantId: 't-sync', name: 'payments', channels: { slack: '#payments-sec', jira: 'PAY' }, notifyThreshold: 'medium',
    });
    expect(await repo.get(ctx, 'security-triage')).toEqual({ id: 'security-triage', tenantId: 't-sync', name: 'security-triage', channels: {}, notifyThreshold: 'high' });

    // An admin configures the placeholder elsewhere; a re-sync must not clobber it.
    await repo.upsert(ctx, { id: 'security-triage', tenantId: 't-sync', name: 'Security', channels: { slack: '#sec' }, notifyThreshold: 'low' });
    const second = await syncTeamsFromConfig(ctx, repo, config);
    expect(second.placeholders).toEqual([]);
    expect((await repo.get(ctx, 'security-triage'))?.channels).toEqual({ slack: '#sec' });
    expect((await repo.list(ctx)).map((t) => t.id)).toEqual(['it-ops', 'payments', 'platform', 'security-triage']);
  });

  it('works with a store that cannot record a default (warns)', async () => {
    const mem = new InMemoryTeamRepository();
    const res = await syncTeamsFromConfig(ctx, mem, loadOwnershipConfig('teams:\n  a: {}\ndefault: a\n'));
    expect(res).toEqual({ upserted: ['a'], placeholders: [], defaultTeamId: 'a' });
    expect(await mem.get(ctx, 'a')).toMatchObject({ id: 'a', notifyThreshold: 'high' });
  });
});
