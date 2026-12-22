// WP-101 defect 3 (PR #93 request 2): a removed repo was still scanned on schedule, because the deactivation lived in a
// SecretStore list (`repos.deactivated_targets`) that only the API read. Removing a repo or a connection now calls
// TargetRepository.deactivate (contracts v0.9), which every reader of TargetRepository.list() sees.
import { afterEach, describe, expect, it } from 'vitest';
import type { TenantContext, TenantId } from '@cvecatcher/contracts';
import { InMemorySecretStore, InMemoryTargetRepository, RecordingLogger, sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import {
  LEGACY_DEACTIVATED_TARGETS_SECRET, migrateDeactivatedTargetsSecret, repoTargetId, TargetRepositoryRepoTargets,
} from '../src/routes/repos.js';
import { ctxA, ctxOther, OTHER, startRepoWorld, type RepoWorld } from './repos-world.js';

let w: RepoWorld;
afterEach(async () => w?.close());

/**
 * Fake of the worker's ScheduleGateway (apps/worker schedules.ts) and the scheduled rescan it fires. apps/api does not
 * depend on apps/worker, so the planner mirrors hostedRescanTargets: the schedule is per workspace and lists the
 * workspace's targets from TargetRepository.list() each time it fires.
 */
class FakeScheduleGateway {
  readonly stored = new Map<string, { tenantId: TenantId }>();
  constructor(private readonly targets: InMemoryTargetRepository) {}
  async currentHash(id: string) { return this.stored.has(id) ? 'h' : null; }
  async create(def: { scheduleId: string; tenantId: TenantId }) { this.stored.set(def.scheduleId, { tenantId: def.tenantId }); return 'created' as const; }
  async update() {}
  /** What one firing of the workspace's rescan schedule scans. */
  async fire(scheduleId: string, ctx: (t: TenantId) => TenantContext): Promise<string[]> {
    const s = this.stored.get(scheduleId);
    if (!s) throw new Error('no schedule');
    return (await this.targets.list(ctx(s.tenantId))).map((t) => t.id).sort();
  }
}

async function worldOverTargetRepository() {
  const targets = new InMemoryTargetRepository();
  w = await startRepoWorld({ deps: { repoTargets: new TargetRepositoryRepoTargets(targets) } });
  const schedules = new FakeScheduleGateway(targets);
  await schedules.create({ scheduleId: `rescan:${T}`, tenantId: T });
  const gh = await w.connections.create(ctxA(), { provider: 'github', auth: 'app', account: '1', secretRef: 'ref-gh', createdBy: 'u' }, '2026-01-01T00:00:00Z');
  return { targets, schedules, gh };
}

describe('removed repos stop scanning', () => {
  it('DELETE /v1/repos/:id: gone from list(), from GET /v1/repos and from the scheduled rescan; history kept', async () => {
    const { targets, schedules, gh } = await worldOverTargetRepository();
    const add = await w.api('POST', '/v1/repos', { body: { repos: [{ connectionId: gh.id, fullName: 'acme/payments' }, { connectionId: gh.id, fullName: 'acme/web' }] } });
    expect(add.status).toBe(201);
    const pay = repoTargetId('github', undefined, 'acme/payments');
    const web = repoTargetId('github', undefined, 'acme/web');
    expect(await schedules.fire(`rescan:${T}`, tenantContext)).toEqual([pay, web].sort());

    const del = await w.api('DELETE', `/v1/repos/${pay}`);
    expect(del).toMatchObject({ status: 200, json: { deactivated: pay } });
    expect((await targets.list(ctxA())).map((t) => t.id)).toEqual([web]);
    expect(await schedules.fire(`rescan:${T}`, tenantContext)).toEqual([web]);
    expect((await w.api('GET', '/v1/repos')).json.items.map((r: { id: string }) => r.id)).toEqual([web]);
    expect((await w.api('DELETE', `/v1/repos/${pay}`)).status).toBe(404); // already removed
    expect(await targets.get(ctxA(), pay)).toMatchObject({ id: pay, active: false }); // history: the row stays

    // Re-adding the repo reactivates it.
    expect((await w.api('POST', '/v1/repos', { body: { connectionId: gh.id, fullName: 'acme/payments' } })).status).toBe(201);
    expect(await schedules.fire(`rescan:${T}`, tenantContext)).toEqual([pay, web].sort());
  });

  it('DELETE /v1/connections/:id deactivates every target read through it', async () => {
    const { targets, schedules, gh } = await worldOverTargetRepository();
    await w.api('POST', '/v1/repos', { body: { repos: [{ connectionId: gh.id, fullName: 'acme/payments' }, { connectionId: gh.id, fullName: 'acme/web' }] } });
    await targets.upsert(ctxA(), sampleTarget({ id: 'tgt-upload', ref: 'uploaded', provider: 'generic' }));
    const r = await w.api('DELETE', `/v1/connections/${gh.id}`);
    expect(r.status).toBe(200);
    expect(r.json.deactivatedTargets).toHaveLength(2);
    expect(await schedules.fire(`rescan:${T}`, tenantContext)).toEqual(['tgt-upload']);
  });

  it('another workspace cannot remove (or see) this workspace\'s target', async () => {
    const { targets } = await worldOverTargetRepository();
    await targets.upsert(ctxOther(), sampleTarget({ id: 'repo-aaaaaaaaaaaa', tenantId: OTHER, ref: 'x/y' }));
    expect((await w.api('DELETE', '/v1/repos/repo-aaaaaaaaaaaa')).status).toBe(404);
    expect((await targets.list(ctxOther())).map((t) => t.id)).toEqual(['repo-aaaaaaaaaaaa']);
  });
});

describe('migrateDeactivatedTargetsSecret (start-up, once)', () => {
  it('moves the SecretStore list into TargetRepository.deactivate and removes the secret; idempotent; per-tenant failures isolated', async () => {
    const targets = new InMemoryTargetRepository();
    const secrets = new InMemorySecretStore();
    const logger = new RecordingLogger();
    const a = tenantContext(T);
    const b = tenantContext(OTHER);
    await targets.upsert(a, sampleTarget({ id: 'gone' }));
    await targets.upsert(a, sampleTarget({ id: 'kept' }));
    await targets.upsert(b, sampleTarget({ id: 'gone', tenantId: OTHER }));
    await secrets.put(T, LEGACY_DEACTIVATED_TARGETS_SECRET, JSON.stringify(['gone', 'missing']));
    await secrets.put('t-broken' as TenantId, LEGACY_DEACTIVATED_TARGETS_SECRET, '["x"]');
    const context = async (t: TenantId) => {
      if (t === 't-broken') throw new Error('region unknown');
      return tenantContext(t);
    };
    const r = await migrateDeactivatedTargetsSecret({ tenants: [T, OTHER, 't-broken' as TenantId], secrets, targets, context, logger });
    expect(r).toEqual({ tenants: 1, deactivated: 1, failed: 1 });
    expect((await targets.list(a)).map((t) => t.id)).toEqual(['kept']);
    expect((await targets.list(b)).map((t) => t.id)).toEqual(['gone']); // other tenant untouched
    expect(await secrets.get(T, LEGACY_DEACTIVATED_TARGETS_SECRET)).toBe('[]'); // InMemorySecretStore cannot delete
    expect(await secrets.get('t-broken' as TenantId, LEGACY_DEACTIVATED_TARGETS_SECRET)).toBe('["x"]'); // retried next start
    expect(await migrateDeactivatedTargetsSecret({ tenants: [T, OTHER], secrets, targets, context, logger })).toEqual({ tenants: 1, deactivated: 0, failed: 0 });
    expect(JSON.stringify(logger.lines)).not.toContain('region unknown');
  });
});
