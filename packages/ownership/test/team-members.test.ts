import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { tenantContext } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { InMemoryTeamMemberStore, OWNERSHIP_MIGRATIONS_DIR, PgTeamMemberStore, PgTeamRepository, type TeamMemberStore } from '../src/index.js';

const acme = tenantContext('t-acme');
const globex = tenantContext('t-globex');
const AT = '2026-12-04T10:00:00.000Z';

let db: Db;
beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, [OWNERSHIP_MIGRATIONS_DIR]);
});
afterAll(async () => {
  await db.close();
});

const stores: [string, () => TeamMemberStore][] = [
  ['PgTeamMemberStore', () => new PgTeamMemberStore(db)],
  ['InMemoryTeamMemberStore', () => new InMemoryTeamMemberStore()],
];

for (const [name, make] of stores) {
  describe(name, () => {
    let s: TeamMemberStore;
    beforeAll(() => {
      s = make();
    });

    it('adds once, lists by team then member, and answers teamsOf', async () => {
      expect(await s.add(acme, 'payments', 'pr_b', 'pr_admin', AT)).toBe(true);
      expect(await s.add(acme, 'payments', 'pr_b', 'pr_admin', AT)).toBe(false);
      await s.add(acme, 'payments', 'pr_a', 'pr_admin', AT);
      await s.add(acme, 'platform', 'pr_b', 'pr_admin', AT);
      expect(await s.list(acme)).toEqual([
        { teamId: 'payments', memberRef: 'pr_a', addedBy: 'pr_admin', addedAt: AT },
        { teamId: 'payments', memberRef: 'pr_b', addedBy: 'pr_admin', addedAt: AT },
        { teamId: 'platform', memberRef: 'pr_b', addedBy: 'pr_admin', addedAt: AT },
      ]);
      expect(await s.teamsOf(acme, 'pr_b')).toEqual(['payments', 'platform']);
    });

    it('isolates tenants', async () => {
      expect(await s.list(globex)).toEqual([]);
      expect(await s.teamsOf(globex, 'pr_b')).toEqual([]);
      expect(await s.remove(globex, 'payments', 'pr_a')).toBe(false);
    });

    it('removes one membership, a whole team, or a person everywhere', async () => {
      expect(await s.remove(acme, 'payments', 'pr_a')).toBe(true);
      expect(await s.remove(acme, 'payments', 'pr_a')).toBe(false);
      expect(await s.removeMember(acme, 'pr_b')).toBe(2);
      await s.add(acme, 'payments', 'pr_c', 'pr_admin', AT);
      expect(await s.removeTeam(acme, 'payments')).toBe(1);
      expect(await s.list(acme)).toEqual([]);
    });

    it('remembers when a person last opened "Assigned to me", per tenant', async () => {
      expect(await s.assignmentsSeenAt(acme, 'pr_a')).toBeNull();
      await s.markAssignmentsSeen(acme, 'pr_a', AT);
      await s.markAssignmentsSeen(acme, 'pr_a', '2026-12-05T00:00:00.000Z');
      expect(await s.assignmentsSeenAt(acme, 'pr_a')).toBe('2026-12-05T00:00:00.000Z');
      expect(await s.assignmentsSeenAt(globex, 'pr_a')).toBeNull();
    });
  });
}

describe('PgTeamRepository.remove', () => {
  it('deletes a team of the tenant only', async () => {
    const repo = new PgTeamRepository(db);
    await repo.upsert(acme, { id: 'gone', tenantId: 't-acme', name: 'Gone', channels: {}, notifyThreshold: 'high' });
    expect(await repo.remove(globex, 'gone')).toBe(false);
    expect(await repo.remove(acme, 'gone')).toBe(true);
    expect(await repo.get(acme, 'gone')).toBeNull();
    expect(await repo.remove(acme, 'gone')).toBe(false);
  });
});
