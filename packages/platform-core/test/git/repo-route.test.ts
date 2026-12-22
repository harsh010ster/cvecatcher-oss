// Person-scoped connections (stored per user) and webhook routing by repository (platform_core_0800).
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { tenantContext } from '@cvecatcher/contracts/fakes';
import {
  ensureRepoRouteAccess, isPersonalConnection, personalAccount, PgGitConnectionStore, repoRoutesPending,
} from '../../src/git/index.js';
import { LocalKms, RepoRouteKey } from '../../src/kms/index.js';
import { createPgliteDb, migrate, type Db } from '../../src/runtime/db.js';
import { MIGRATIONS_DIR } from '../tenancy/db-fixture.js';

const INVENTORY_MIGRATIONS = fileURLToPath(new URL('../../../inventory/migrations', import.meta.url));
const NOW = '2026-01-01T00:00:00.000Z';

let db: Db | undefined;
afterEach(async () => {
  await db?.close();
  db = undefined;
});

async function dbWithTargets(): Promise<Db> {
  db = await createPgliteDb();
  // Same order as production: platform_core migrations run before inventory's (MIGRATION_PREFIX).
  await migrate(db, [MIGRATIONS_DIR, INVENTORY_MIGRATIONS]);
  return db;
}

async function addTarget(d: Db, t: { tenant: string; id: string; ref: string; provider?: string | null; host?: string | null; active?: boolean; kind?: string }) {
  await d.withTenant(t.tenant, (sql) => sql.query(
    `INSERT INTO targets (tenant_id, id, kind, ref, environment, provider, host, active) VALUES ($1, $2, $3, $4, 'prod', $5, $6, $7)`,
    [t.tenant, t.id, t.kind ?? 'repo', t.ref, t.provider ?? null, t.host ?? null, t.active ?? true],
  ));
}

describe('person-scoped connections', () => {
  it('personalAccount / isPersonalConnection', () => {
    expect(personalAccount('4711')).toBe('user:4711');
    expect(() => personalAccount(' ')).toThrow();
    expect(() => personalAccount('a b')).toThrow();
    expect(isPersonalConnection({ provider: 'gitlab', auth: 'oauth', account: 'user:1' })).toBe(true);
    expect(isPersonalConnection({ provider: 'gitea', auth: 'token', account: '*' })).toBe(true);
    expect(isPersonalConnection({ provider: 'bitbucket', auth: 'oauth', account: '*' })).toBe(true);
    // Organisation / installation scoped: keep routing by account.
    expect(isPersonalConnection({ provider: 'gitlab', auth: 'token', account: 'acme-group' })).toBe(false);
    expect(isPersonalConnection({ provider: 'azure-devops', auth: 'oauth', account: '*' })).toBe(false);
    expect(isPersonalConnection({ provider: 'github', auth: 'app', account: '42' })).toBe(false);
    expect(isPersonalConnection({ provider: 'generic', auth: 'deploy-key', account: 'SHA256:x' })).toBe(false);
  });

  it('two workspaces store their own connection to gitlab.com (account = user id), and two people in one workspace too', async () => {
    const d = await dbWithTargets();
    const store = new PgGitConnectionStore(d);
    const base = { provider: 'gitlab' as const, auth: 'token' as const, secretRef: 's', createdBy: 'u' };
    await store.create(tenantContext('t-a'), { ...base, account: personalAccount('1') }, NOW);
    await store.create(tenantContext('t-b'), { ...base, account: personalAccount('2') }, NOW);
    await store.create(tenantContext('t-b'), { ...base, account: personalAccount('3') }, NOW);
    expect((await store.list(tenantContext('t-b'))).map((c) => c.account).sort()).toEqual(['user:2', 'user:3']);
  });
});

describe('PgGitConnectionStore.routeByRepository (platform_core_0800)', () => {
  it('on a fresh database the inventory_0700 migration grants the router its columns; ensureRepoRouteAccess is idempotent', async () => {
    const d = await dbWithTargets();
    const store = new PgGitConnectionStore(d);
    await addTarget(d, { tenant: 't-a', id: 'tgt-a', ref: 'acme/api', provider: 'gitlab' });
    // platform_core_0800 ran before inventory created `targets`; inventory_0700 (integrator, contract request 2) grants it.
    expect(await store.routeByRepository('gitlab', 'acme/api')).toEqual([{ tenantId: 't-a', targetId: 'tgt-a' }]);
    expect(await ensureRepoRouteAccess(d)).toBe(true);
    expect(await ensureRepoRouteAccess(d)).toBe(true);
    expect(await store.routeByRepository('gitlab', 'acme/api')).toEqual([{ tenantId: 't-a', targetId: 'tgt-a' }]);
  });

  it('returns ids of every workspace using the repo; exact provider and host; case-insensitive ref; active repo targets only', async () => {
    const d = await dbWithTargets();
    await ensureRepoRouteAccess(d);
    const store = new PgGitConnectionStore(d);
    await addTarget(d, { tenant: 't-a', id: 'tgt-a', ref: 'Acme/API', provider: 'gitlab' });
    await addTarget(d, { tenant: 't-b', id: 'tgt-b', ref: 'acme/api', provider: 'gitlab' });
    await addTarget(d, { tenant: 't-c', id: 'tgt-c-removed', ref: 'acme/api', provider: 'gitlab', active: false });
    await addTarget(d, { tenant: 't-d', id: 'tgt-d-selfmanaged', ref: 'acme/api', provider: 'gitlab', host: 'https://gitlab.example.com' });
    await addTarget(d, { tenant: 't-e', id: 'tgt-e-gitea', ref: 'acme/api', provider: 'gitea' });
    await addTarget(d, { tenant: 't-f', id: 'tgt-f-github', ref: 'acme/api', provider: null });
    await addTarget(d, { tenant: 't-g', id: 'tgt-g-image', ref: 'acme/api', provider: 'gitlab', kind: 'image' });

    expect(await store.routeByRepository('gitlab', 'acme/api')).toEqual([
      { tenantId: 't-a', targetId: 'tgt-a' },
      { tenantId: 't-b', targetId: 'tgt-b' },
    ]);
    expect(await store.routeByRepository('gitlab', 'ACME/api', 'https://GitLab.example.com/')).toEqual([{ tenantId: 't-d', targetId: 'tgt-d-selfmanaged' }]);
    expect(await store.routeByRepository('github', 'acme/api')).toEqual([{ tenantId: 't-f', targetId: 'tgt-f-github' }]);
    expect(await store.routeByRepository('gitlab', 'acme/other')).toEqual([]);
    expect(await store.routeByRepository('gitlab', '')).toEqual([]);
    expect(await store.routeByRepository('gitlab', 'acme/api', 'not a url')).toEqual([]);
    expect(await store.routeByRepository('svn' as never, 'acme/api')).toEqual([]);
  });

  it('the app role still cannot read targets of other tenants; the function returns ids only', async () => {
    const d = await dbWithTargets();
    await ensureRepoRouteAccess(d);
    await addTarget(d, { tenant: 't-a', id: 'tgt-a', ref: 'acme/api', provider: 'gitlab' });
    expect((await d.withPublic((sql) => sql.query(`SELECT * FROM targets`))).rows).toEqual([]);
    expect((await d.withTenant('t-b', (sql) => sql.query(`SELECT * FROM targets`))).rows).toEqual([]);
    const fn = await d.withPublic((sql) => sql.query(`SELECT * FROM git_repo_route('gitlab', '', 'acme/api')`));
    expect(Object.keys(fn.rows[0] as object).sort()).toEqual(['target_id', 'tenant_id']);
  });
});

describe('routeByRepository with the keyed routing hash (WP-121, platform_core_0920)', () => {
  async function keyedTarget(d: Db, key: RepoRouteKey, t: { tenant: string; id: string; ref: string; provider?: string }) {
    const h = (await key.current())!;
    await d.withTenant(t.tenant, (sql) => sql.query(
      // ref_enc stands in for the encrypted ref (opaque here; the router never reads it).
      `INSERT INTO targets (tenant_id, id, kind, ref, ref_enc, environment, provider, ref_route, ref_route_version) VALUES ($1, $2, 'repo', NULL, '\\x00', 'prod', $3, $4, $5)`,
      [t.tenant, t.id, t.provider ?? null, h.digest(t.ref), h.version],
    ));
  }

  it('computes the digest in the app; the hashed function returns ids only; keyed and legacy rows are merged', async () => {
    const d = await dbWithTargets();
    const kms = new LocalKms(d, new Uint8Array(32).fill(5));
    const key = RepoRouteKey.of(kms);
    const store = new PgGitConnectionStore(d);
    await keyedTarget(d, key, { tenant: 't-a', id: 'tgt-a', ref: 'Acme/API', provider: 'gitlab' });
    await addTarget(d, { tenant: 't-b', id: 'tgt-b', ref: 'acme/api', provider: 'gitlab' }); // not keyed yet (plaintext)
    expect(await store.routeByRepository('gitlab', 'ACME/api')).toEqual([{ tenantId: 't-a', targetId: 'tgt-a' }, { tenantId: 't-b', targetId: 'tgt-b' }]);
    // routeKey: null asks the legacy function only.
    expect(await new PgGitConnectionStore(d, { routeKey: null }).routeByRepository('gitlab', 'acme/api')).toEqual([{ tenantId: 't-b', targetId: 'tgt-b' }]);
    const digest = (await key.lookupDigests('acme/api'))[0]!.route.toString('hex');
    const fn = await d.withPublic((sql) => sql.query(`SELECT * FROM git_repo_route_hashed('gitlab', '', ARRAY[decode($1, 'hex')])`, [digest]));
    expect(fn.rows).toEqual([{ tenant_id: 't-a', target_id: 'tgt-a' }]);
    expect(await repoRoutesPending(d, null)).toBe(1);
    expect(await repoRoutesPending(d, 2)).toBe(2);
    // The app role still reads no other workspace's rows.
    expect((await d.withPublic((sql) => sql.query(`SELECT * FROM targets`))).rows).toEqual([]);

    // Once the plain-name function is dropped (inventory_0990), routing keeps working through the keyed digest only.
    await d.admin((sql) => sql.query(`DROP FUNCTION git_repo_route(TEXT, TEXT, TEXT)`));
    expect(await store.routeByRepository('gitlab', 'acme/api')).toEqual([{ tenantId: 't-a', targetId: 'tgt-a' }]);
    expect(await store.routeByRepository('gitlab', 'acme/api')).toEqual([{ tenantId: 't-a', targetId: 'tgt-a' }]);
    expect(await ensureRepoRouteAccess(d)).toBe(true);
  });
});
