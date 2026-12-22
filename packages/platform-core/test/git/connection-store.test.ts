import { describe, expect, it } from 'vitest';
import { tenantContext } from '@cvecatcher/contracts/fakes';
import { PgGitConnectionStore, storedHost } from '../../src/git/index.js';
import { freshDb } from '../tenancy/db-fixture.js';

const NOW = '2026-01-01T00:00:00.000Z';

describe('PgGitConnectionStore', () => {
  it('creates, lists, gets and removes within one tenant (RLS isolates tenants)', async () => {
    const db = await freshDb();
    const store = new PgGitConnectionStore(db);
    const acme = tenantContext('t-acme');
    const other = tenantContext('t-other');
    const c = await store.create(acme, { provider: 'gitlab', host: 'https://GitLab.Example.com/', auth: 'oauth', account: 'acme', secretRef: 'git.gitlab.1', createdBy: 'u1' }, NOW);
    expect(c).toEqual({ id: c.id, tenantId: 't-acme', provider: 'gitlab', host: 'https://gitlab.example.com', auth: 'oauth', account: 'acme', secretRef: 'git.gitlab.1', createdAt: NOW, createdBy: 'u1' });
    expect(c.id).toMatch(/^gc_[A-Za-z0-9_-]{22}$/);
    const gh = await store.create(acme, { provider: 'github', auth: 'app', account: '42', secretRef: 'github.installation_id', createdBy: 'u1' }, '2026-01-02T00:00:00.000Z');
    expect(gh.host).toBeUndefined();
    expect((await store.list(acme)).map((x) => x.id)).toEqual([c.id, gh.id]);
    expect(await store.get(acme, c.id)).toEqual(c);
    expect(await store.list(other)).toEqual([]);
    expect(await store.get(other, c.id)).toBeNull();
    await store.remove(other, c.id); // no effect across tenants
    expect(await store.get(acme, c.id)).not.toBeNull();
    await store.remove(acme, c.id);
    await store.remove(acme, c.id); // idempotent
    expect((await store.list(acme)).map((x) => x.id)).toEqual([gh.id]);
    await db.close();
  });

  it('rejects duplicates and invalid input', async () => {
    const db = await freshDb();
    const store = new PgGitConnectionStore(db);
    const acme = tenantContext('t-acme');
    const input = { provider: 'gitea' as const, host: 'https://codeberg.org', auth: 'token' as const, account: 'acme', secretRef: 's', createdBy: 'u1' };
    await store.create(acme, input, NOW);
    await expect(store.create(acme, { ...input, host: 'https://codeberg.org/' }, NOW)).rejects.toThrow();
    await expect(store.create(acme, { ...input, provider: 'svn' as never }, NOW)).rejects.toThrow(/unknown git provider/);
    await expect(store.create(acme, { ...input, account: 'x', host: 'https://u:p@codeberg.org' }, NOW)).rejects.toThrow(/credentials/);
    await expect(store.create(acme, { ...input, account: 'x', host: 'file:///etc' }, NOW)).rejects.toThrow(/https or ssh/);
    await db.close();
  });

  it('routeByAccount returns ids only, across tenants, exact host match, null when ambiguous', async () => {
    const db = await freshDb();
    const store = new PgGitConnectionStore(db);
    const a = await store.create(tenantContext('t-a'), { provider: 'github', auth: 'app', account: '42', secretRef: 's', createdBy: 'u1' }, NOW);
    const b = await store.create(tenantContext('t-b'), { provider: 'gitlab', host: 'https://gitlab.example.com', auth: 'token', account: 'grp', secretRef: 's', createdBy: 'u2' }, NOW);
    expect(await store.routeByAccount('github', '42')).toEqual({ tenantId: 't-a', connectionId: a.id });
    expect(await store.routeByAccount('gitlab', 'grp', 'https://GITLAB.example.com/')).toEqual({ tenantId: 't-b', connectionId: b.id });
    expect(await store.routeByAccount('gitlab', 'grp')).toBeNull(); // gitlab.com is not the self-managed host
    expect(await store.routeByAccount('github', '43')).toBeNull();
    expect(await store.routeByAccount('gitlab', 'grp', 'not a url')).toBeNull();
    // Two workspaces connected the same group: we cannot tell which one a webhook is for.
    await store.create(tenantContext('t-c'), { provider: 'gitlab', host: 'https://gitlab.example.com', auth: 'token', account: 'grp', secretRef: 's', createdBy: 'u3' }, NOW);
    expect(await store.routeByAccount('gitlab', 'grp', 'https://gitlab.example.com')).toBeNull();
    await db.close();
  });

  it('the app role cannot read other tenants directly, only through the routing function', async () => {
    const db = await freshDb();
    const store = new PgGitConnectionStore(db);
    await store.create(tenantContext('t-a'), { provider: 'github', auth: 'app', account: '42', secretRef: 'secret-name', createdBy: 'u1' }, NOW);
    const rows = await db.withPublic((sql) => sql.query(`SELECT * FROM git_connections`));
    expect(rows.rows).toEqual([]);
    const viaTenant = await db.withTenant('t-b', (sql) => sql.query(`SELECT * FROM git_connections`));
    expect(viaTenant.rows).toEqual([]);
    const fn = await db.withPublic((sql) => sql.query(`SELECT * FROM git_connection_route('github', '42', '')`));
    expect(Object.keys(fn.rows[0] as object).sort()).toEqual(['connection_id', 'tenant_id']);
    await db.close();
  });

  it('storedHost normalises', () => {
    expect(storedHost(undefined)).toBe('');
    expect(storedHost('https://Dev.Azure.com/Coll/')).toBe('https://dev.azure.com/coll');
  });
});
