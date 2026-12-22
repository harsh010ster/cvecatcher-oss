import { describe, expect, it } from 'vitest';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createPgliteDb, migrate, splitSql } from '../src/runtime/db.js';

describe('db runtime', () => {
  it('splits SQL outside $$ blocks', () => {
    expect(splitSql(`select 1; DO $$ BEGIN PERFORM 1; END $$; select ';'`)).toEqual(['select 1', 'DO $$ BEGIN PERFORM 1; END $$', "select ';'"]);
  });
  it('migrates in package order and enforces RLS through withTenant', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'mig-'));
    await writeFile(join(dir, 'platform_core_0001_t.sql'), `
      CREATE TABLE things (tenant_id TEXT NOT NULL, v INT);
      ALTER TABLE things ENABLE ROW LEVEL SECURITY; ALTER TABLE things FORCE ROW LEVEL SECURITY;
      CREATE POLICY tenant_isolation ON things USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
      GRANT SELECT, INSERT ON things TO vc_app;`);
    const db = await createPgliteDb();
    expect(await migrate(db, [dir])).toEqual(['platform_core_0001_t.sql']);
    expect(await migrate(db, [dir])).toEqual([]);
    await db.withTenant('a', (sql) => sql.query(`INSERT INTO things VALUES ('a', 1)`));
    expect((await db.withTenant('b', (sql) => sql.query(`SELECT * FROM things`))).rows).toEqual([]);
    await expect(db.withTenant('b', (sql) => sql.query(`INSERT INTO things VALUES ('a', 2)`))).rejects.toThrow(/row-level security/);
    expect((await db.withTenant('a', (sql) => sql.query(`SELECT v FROM things`))).rows).toEqual([{ v: 1 }]);
    await db.close();
  });
});

describe('NodeCommandRunner environment (dogfood D4: tools behind an egress proxy)', () => {
  it('inherits only the allowlisted, non-secret settings', async () => {
    const { inheritedEnv } = await import('../src/runtime/commands.js');
    const env = inheritedEnv({ PATH: '/bin', HTTPS_PROXY: 'http://proxy:3128', NODE_EXTRA_CA_CERTS: '/ca.pem', HOME: '/home/w', DATABASE_URL: 'postgres://secret', GITHUB_TOKEN: 'ghp_x', VC_KMS_LOCAL_MASTER_KEY: 'k' });
    expect(env).toEqual({ PATH: '/bin', HTTPS_PROXY: 'http://proxy:3128', NODE_EXTRA_CA_CERTS: '/ca.pem', HOME: '/home/w' });
    expect(inheritedEnv({})).toEqual({ PATH: '' });
  });
  it('passes the allowlist and cmd.env to the child, nothing else', async () => {
    const { NodeCommandRunner } = await import('../src/runtime/commands.js');
    const prev = { ...process.env };
    process.env.HTTPS_PROXY = 'http://proxy.test:3128';
    process.env.VC_TEST_SECRET = 'must-not-leak';
    try {
      const r = await new NodeCommandRunner().run({ bin: process.execPath, args: ['-e', 'console.log(JSON.stringify(process.env))'], env: { EXTRA: '1' } });
      const env = JSON.parse(r.stdout) as Record<string, string>;
      expect(env.HTTPS_PROXY).toBe('http://proxy.test:3128');
      expect(env.EXTRA).toBe('1');
      expect(env.VC_TEST_SECRET).toBeUndefined();
    } finally {
      process.env = prev;
    }
  });
});
