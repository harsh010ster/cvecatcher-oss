// End to end, a GitLab push from a person-scoped connection is routed through the real Postgres router
// (PgGitConnectionStore.routeByRepository -> git_repo_route_hashed) on keyed route digests, across two workspaces,
// before and after a routing-key rotation. The bridge gets the routing key from the EnvelopeKms it builds on its Db.
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import type { TenantId } from '@cvecatcher/contracts';
import { sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { INVENTORY_MIGRATIONS_DIR, PgTargetRepository, rehashRepoRoutes } from '@cvecatcher/inventory';
import { createPgliteDb, LocalKms, migrate, PgGitConnectionStore, RepoRouteKey, repoRoutesPending, type Db } from '@cvecatcher/platform-core';
import { BETA, fixture, hostRequest, SECRETS, world } from './world.js';

const PLATFORM_CORE_MIGRATIONS = fileURLToPath(new URL('../../../../packages/platform-core/migrations', import.meta.url));
const REPO = 'acme-group/backend/api';

let db: Db | undefined;
afterEach(async () => { await db?.close(); db = undefined; });

async function keyedWorld() {
  db = await createPgliteDb();
  await migrate(db, [PLATFORM_CORE_MIGRATIONS, INVENTORY_MIGRATIONS_DIR]);
  const kms = new LocalKms(db, new Uint8Array(32).fill(42));
  const router = new PgGitConnectionStore(db); // routing key resolved from the Db's EnvelopeKms, as in main.ts
  const pgTargets = new PgTargetRepository(db);
  const ownSecrets = new Map<string, string>();
  const w = await world({
    extra: {
      secrets: { github: SECRETS.github },
      connectionSecret: async (r) => ownSecrets.get(`${r.tenantId}/${r.connectionId}`) ?? null,
      repoRoutes: router,
    },
  });
  const base = { provider: 'gitlab' as const, auth: 'token' as const, secretRef: 's', createdBy: 'u' };
  const a = tenantContext(T);
  const b = tenantContext(BETA, 'us');
  await w.connections.remove(a, w.conn.gitlab.id);
  const connA = await w.connections.create(a, { ...base, account: 'user:1001' }, '2026-01-01T00:00:00Z');
  const connB = await w.connections.create(b, { ...base, account: 'user:2002' }, '2026-01-01T00:00:00Z');
  ownSecrets.set(`${T}/${connA.id}`, 'secret-of-workspace-a');
  ownSecrets.set(`${BETA}/${connB.id}`, 'secret-of-workspace-b');
  const ta = sampleTarget({ id: 'tgt-gl', ref: REPO, provider: 'gitlab', connectionId: connA.id });
  const tb = sampleTarget({ id: 'tgt-beta-gl', tenantId: BETA, ref: 'Acme-Group/Backend/API', provider: 'gitlab', connectionId: connB.id });
  // The bridge reads targets from its locator (in-memory here) and routes through Postgres: write both.
  for (const [ctx, t] of [[a, ta], [b, tb]] as const) {
    await w.targets.upsert(ctx, t);
    await pgTargets.upsert(ctx, t);
  }
  return { ...w, a, b, kms, router, pgTargets };
}

const startedFor = (w: { gateway: { starts: { tenantId: string; args: unknown[] }[] } }) =>
  w.gateway.starts.map((s) => `${s.tenantId}:${(s.args[0] as { targetIds: string[] }).targetIds.join(',')}`).sort();

describe('webhook routing on the keyed route hash', () => {
  it('routes a push to each workspace that scans the repo (case-insensitive), with keyed digests only in the database', async () => {
    const w = await keyedWorld();
    const versions = (await db!.admin((sql) => sql.query<{ v: number | null }>(`SELECT ref_route_version AS v FROM targets ORDER BY tenant_id`))).rows;
    expect(versions).toEqual([{ v: 1 }, { v: 1 }]);
    const push = fixture('gitlab-push');
    expect(await w.send(hostRequest('gitlab', 'Push Hook', push, { secret: 'secret-of-workspace-a' }))).toMatchObject({ status: 200, body: { ok: true, started: 1 } });
    expect(await w.send(hostRequest('gitlab', 'Push Hook', push, { secret: 'secret-of-workspace-b' }))).toMatchObject({ status: 200, body: { ok: true, started: 1 } });
    expect(startedFor(w)).toEqual([`${T}:tgt-gl`, `${BETA}:tgt-beta-gl`]);
    // An unknown repository finds nothing.
    const r = await w.send(hostRequest('gitlab', 'Push Hook', push.replace(/acme-group\/backend\/api/g, 'stranger/repo'), { secret: 'secret-of-workspace-a' }));
    expect(r).toEqual({ status: 202, body: { ok: true, ignored: 'unknown account' } });
  });

  it('keeps routing through a routing-key rotation and the rehash', async () => {
    const w = await keyedWorld();
    const key = RepoRouteKey.of(w.kms);
    expect(await key.rotate((v) => repoRoutesPending(db!, v))).toBe(2);
    const push = fixture('gitlab-push');
    // Rows still on version 1: found through the previous version's digest.
    expect(await w.send(hostRequest('gitlab', 'Push Hook', push, { secret: 'secret-of-workspace-b', delivery: 'd1' }))).toMatchObject({ status: 200, body: { started: 1 } });
    await rehashRepoRoutes(db!, key, T as TenantId);
    await rehashRepoRoutes(db!, key, BETA);
    expect(await repoRoutesPending(db!, 2)).toBe(0);
    expect(await w.send(hostRequest('gitlab', 'Push Hook', push, { secret: 'secret-of-workspace-a', delivery: 'd2' }))).toMatchObject({ status: 200, body: { started: 1 } });
    expect(startedFor(w)).toEqual([`${T}:tgt-gl`, `${BETA}:tgt-beta-gl`]);
  });
});
