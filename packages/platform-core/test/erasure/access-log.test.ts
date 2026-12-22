import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { GitConnection, GitHostClient, TenantId } from '@cvecatcher/contracts';
import { tenantContext } from '@cvecatcher/contracts/fakes';
import type { Db } from '../../src/runtime/db.js';
import { AccessDeniedError, AccessLoggingGitHostClient, MemoryAccessLog, PgAccessLog, classifyPath, type AccessPurpose } from '../../src/erasure/index.js';
import { freshDb } from '../tenancy/db-fixture.js';

const T = 't-acme' as TenantId;
const ctx = tenantContext(T);
const NOW = '2026-11-30T12:00:00.000Z';
// Stand-in for packages/inventory isDependencyFile.
const isDep = (p: string) => /(^|\/)(package\.json|package-lock\.json|go\.mod|go\.sum|requirements\.txt)$/.test(p);

const FILES: Record<string, string> = {
  'package.json': '{}', 'package-lock.json': '{}', 'src/index.ts': 'secret source', '.github/CODEOWNERS': '* @acme/core', 'README.md': '# hi',
};

function fakeInner(reads: string[]): GitHostClient {
  return {
    key: 'github',
    async readFile(_c, _r, path) { reads.push(path); return FILES[path] ?? null; },
    async checkout() { reads.push('*'); return { path: '/tmp/x', async cleanup() {} }; },
    async checkoutFiles(_c, _r, _ref, match) {
      const files = Object.keys(FILES).filter(match).map((path) => ({ path }));
      reads.push(...files.map((f) => f.path));
      return { path: '/tmp/x', commit: 'c0ffee', files, async cleanup() {} };
    },
    async listRepos(_c, _conn: GitConnection) { return []; },
    async listRepoTeams() { return []; },
  };
}

function client(purpose: AccessPurpose, reads: string[], log = new MemoryAccessLog(), mode: 'enforce' | 'record' = 'enforce') {
  return { log, c: new AccessLoggingGitHostClient(fakeInner(reads), { log, purpose, isDependencyFile: isDep, now: () => NOW, mode }) };
}

describe('classifyPath', () => {
  it('sorts paths into dependency, ownership, checkout and other', () => {
    expect(classifyPath('services/api/package-lock.json', isDep)).toBe('dependency');
    expect(classifyPath('.github/CODEOWNERS', isDep)).toBe('ownership');
    expect(classifyPath('CODEOWNERS', isDep)).toBe('ownership');
    expect(classifyPath('src/CODEOWNERS', isDep)).toBe('other');
    expect(classifyPath('*', isDep)).toBe('checkout');
    expect(classifyPath('src/index.ts', isDep)).toBe('other');
  });
});

describe('AccessLoggingGitHostClient', () => {
  it('inventory reads only dependency files; anything else is refused and logged as denied', async () => {
    const reads: string[] = [];
    const { c, log } = client('inventory', reads);
    expect(await c.readFile(ctx, 'acme/api', 'package.json', 'main')).toBe('{}');
    expect(await c.readFile(ctx, 'acme/api', 'src/index.ts', 'main')).toBeNull();
    expect(await c.readFile(ctx, 'acme/api', 'go.mod', 'main')).toBeNull(); // allowed but absent
    await expect(c.checkout(ctx, 'acme/api', 'main')).rejects.toBeInstanceOf(AccessDeniedError);
    const res = await c.checkoutFiles!(ctx, 'acme/api', 'main', () => true);
    expect(res.files.map((f) => f.path).sort()).toEqual(['package-lock.json', 'package.json']);
    // The inner client never saw a non-dependency path.
    expect(reads.every((p) => isDep(p))).toBe(true);

    const page = await log.list(T, { limit: 100 });
    const read = page.items.filter((e) => e.outcome === 'read');
    expect(read.every((e) => e.fileClass === 'dependency' && e.purpose === 'inventory')).toBe(true);
    expect(read.find((e) => e.path === 'package-lock.json')).toMatchObject({ commit: 'c0ffee', repo: 'acme/api', provider: 'github', at: NOW });
    expect(page.items.filter((e) => e.outcome === 'denied').map((e) => e.path).sort()).toEqual(['*', 'src/index.ts']);
    expect(page.items.find((e) => e.path === 'go.mod')?.outcome).toBe('missing');
  });

  it('ownership reads CODEOWNERS only; fix may check out the tree', async () => {
    const reads: string[] = [];
    const own = client('ownership', reads);
    expect(await own.c.readFile(ctx, 'acme/api', '.github/CODEOWNERS')).toContain('@acme/core');
    expect(await own.c.readFile(ctx, 'acme/api', 'package.json')).toBeNull();
    const fix = client('fix', reads);
    await fix.c.checkout(ctx, 'acme/api', 'main');
    expect((await fix.log.list(T)).items[0]).toMatchObject({ path: '*', fileClass: 'checkout', purpose: 'fix', outcome: 'read' });
  });

  it('record mode logs out-of-policy reads instead of refusing them', async () => {
    const reads: string[] = [];
    const { c, log } = client('inventory', reads, new MemoryAccessLog(), 'record');
    expect(await c.readFile(ctx, 'acme/api', 'README.md')).toBe('# hi');
    expect((await log.list(T)).items[0]).toMatchObject({ path: 'README.md', fileClass: 'other', outcome: 'read' });
  });

  it('keeps optional methods absent when the inner client has none', () => {
    const inner = fakeInner([]);
    delete (inner as { checkoutFiles?: unknown }).checkoutFiles;
    const c = new AccessLoggingGitHostClient(inner, { log: new MemoryAccessLog(), purpose: 'inventory', isDependencyFile: isDep });
    expect(c.checkoutFiles).toBeUndefined();
    expect(c.openPullRequest).toBeUndefined();
  });
});

describe('PgAccessLog', () => {
  let db: Db;
  beforeEach(async () => { db = await freshDb(); });
  afterEach(async () => { await db.close(); });

  it('stores per workspace (RLS), pages newest first, prunes by age', async () => {
    const log = new PgAccessLog(db);
    const entries = Array.from({ length: 5 }, (_, i) => ({
      at: `2026-11-${String(20 + i).padStart(2, '0')}T00:00:00.000Z`, provider: 'github' as const, repo: 'acme/api', path: `p${i}/package.json`,
      commit: 'c1', purpose: 'inventory' as const, fileClass: 'dependency' as const, outcome: 'read' as const,
    }));
    await log.record(T, entries);
    await log.record('t-other' as TenantId, entries.slice(0, 1));
    const p1 = await log.list(T, { limit: 3 });
    expect(p1.items.map((e) => e.path)).toEqual(['p4/package.json', 'p3/package.json', 'p2/package.json']);
    const p2 = await log.list(T, { limit: 3, before: p1.cursor! });
    expect(p2.items.map((e) => e.path)).toEqual(['p1/package.json', 'p0/package.json']);
    expect(p2.cursor).toBeNull();
    expect((await log.list('t-other' as TenantId)).items).toHaveLength(1);
    expect(await log.prune(T, '2026-11-22T00:00:00.000Z')).toBe(2);
    expect((await log.list(T)).items).toHaveLength(3);
  });
});
