import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { FEATURE_FLAGS, type TenantId } from '@cvecatcher/contracts';
import { InMemoryAuditLog } from '@cvecatcher/contracts/fakes';
import type { Db } from '../../src/runtime/db.js';
import { DeploymentConfigError } from '../../src/runtime/config.js';
import { BUILT_IN_FLAG_DEFAULTS, FeatureFlagError, flagDefaultsFromEnv, flagEnvName, PgFeatureFlags } from '../../src/flags/index.js';
import { freshDb } from '../tenancy/db-fixture.js';

const A = 't-acme' as TenantId;
const B = 't-beta' as TenantId;
const OP = 'op_ref_1';

// One database per file (lesson 14); tables are emptied before each test.
let db: Db;
beforeAll(async () => { db = await freshDb(); });
afterAll(async () => { await db.close(); });
beforeEach(async () => {
  await db.admin(async (sql) => {
    await sql.query('DELETE FROM feature_flags');
    await sql.query('DELETE FROM feature_flag_changes');
  });
});

function clockAt(ms: number) {
  const c = { t: ms, now: () => new Date(c.t) };
  return c;
}

describe('built-in defaults', () => {
  it('has a default for every flag', () => {
    expect(Object.keys(BUILT_IN_FLAG_DEFAULTS).sort()).toEqual([...FEATURE_FLAGS].sort());
  });

  it('an empty database answers the defaults', async () => {
    const flags = new PgFeatureFlags(db);
    expect(await flags.snapshot(A)).toEqual(BUILT_IN_FLAG_DEFAULTS);
    expect(await flags.snapshot()).toEqual(BUILT_IN_FLAG_DEFAULTS);
  });
});

describe('flagDefaultsFromEnv', () => {
  it('VC_FLAG_<KEY>=on|off overrides the built-in default', () => {
    const d = flagDefaultsFromEnv({ VC_FLAG_AI: 'on', VC_FLAG_EMAIL_DIGEST: 'off', VC_FLAG_HOST_AZURE_DEVOPS: 'true', OTHER: 'x' });
    expect(d.ai).toBe(true);
    expect(d['email-digest']).toBe(false);
    expect(d['host-azure-devops']).toBe(true);
    expect(d['auto-fix']).toBe(false);
    expect(flagEnvName('login-email')).toBe('VC_FLAG_LOGIN_EMAIL');
  });

  it('reports every malformed or unknown flag together', () => {
    try {
      flagDefaultsFromEnv({ VC_FLAG_SLACK: 'maybe', VC_FLAG_SLAK: 'on' });
      expect.unreachable();
    } catch (e) {
      expect(e).toBeInstanceOf(DeploymentConfigError);
      const problems = (e as DeploymentConfigError).problems;
      expect(problems).toHaveLength(2);
      expect(problems.join('\n')).toContain('VC_FLAG_SLACK must be on or off');
      expect(problems.join('\n')).toContain('VC_FLAG_SLAK is not a known feature flag');
    }
  });
});

describe('precedence', () => {
  it('workspace override > global > default', async () => {
    const flags = new PgFeatureFlags(db, { cacheTtlMs: 0 });
    expect(await flags.isEnabled('ai', A)).toBe(false); // default
    await flags.setGlobal('ai', true, OP);
    expect(await flags.isEnabled('ai', A)).toBe(true); // global
    expect(await flags.isEnabled('ai')).toBe(true);
    await flags.setForTenant('ai', A, false, OP);
    expect(await flags.isEnabled('ai', A)).toBe(false); // override wins over global
    expect(await flags.isEnabled('ai', B)).toBe(true);
    await flags.setForTenant('ai', A, null, OP);
    expect(await flags.isEnabled('ai', A)).toBe(true); // cleared: follows global again
  });

  it('a beta workspace gets a feature while everyone else keeps the default', async () => {
    const flags = new PgFeatureFlags(db, { cacheTtlMs: 0 });
    await flags.setForTenant('auto-fix', B, true, OP);
    expect((await flags.snapshot(B))['auto-fix']).toBe(true);
    expect((await flags.snapshot(A))['auto-fix']).toBe(false);
    expect((await flags.snapshot())['auto-fix']).toBe(false);
  });

  it('configured defaults apply only to untouched flags', async () => {
    const flags = new PgFeatureFlags(db, { cacheTtlMs: 0, defaults: flagDefaultsFromEnv({ VC_FLAG_SLACK: 'on' }) });
    expect(await flags.isEnabled('slack', A)).toBe(true);
    await flags.setGlobal('slack', false, OP);
    expect(await flags.isEnabled('slack', A)).toBe(false);
  });
});

describe('audit', () => {
  it('records who changed what and when, old and new value; no-op writes record nothing', async () => {
    const clock = clockAt(Date.parse('2026-11-30T10:00:00Z'));
    const flags = new PgFeatureFlags(db, { cacheTtlMs: 0, clock });
    await flags.setGlobal('auto-fix', true, OP);
    clock.t += 60_000;
    await flags.setGlobal('auto-fix', true, OP); // no-op
    await flags.setForTenant('auto-fix', A, false, 'op_ref_2');
    clock.t += 60_000;
    await flags.setForTenant('auto-fix', A, null, 'op_ref_2');
    await flags.setForTenant('auto-fix', A, null, 'op_ref_2'); // no-op
    const changes = await flags.changes({ flag: 'auto-fix' });
    expect(changes.map((c) => [c.tenantId ?? 'global', c.from, c.to, c.by, c.at])).toEqual([
      [A, false, null, 'op_ref_2', '2026-11-30T10:02:00.000Z'],
      [A, null, false, 'op_ref_2', '2026-11-30T10:01:00.000Z'],
      ['global', null, true, OP, '2026-11-30T10:00:00.000Z'],
    ]);
    expect(await flags.changes({ tenantId: A })).toHaveLength(2);
    expect(await flags.changes({ flag: 'comply' })).toHaveLength(0);
  });

  it('writes to the hash-chained audit log: global changes in the platform tenant, overrides in the workspace', async () => {
    const audit = new InMemoryAuditLog();
    const flags = new PgFeatureFlags(db, { cacheTtlMs: 0, audit, platformTenantId: 't-platform' as TenantId });
    await flags.setGlobal('comply', true, OP);
    await flags.setForTenant('comply', A, false, OP);
    const platform = await audit.list('t-platform' as TenantId);
    const acme = await audit.list(A);
    expect(platform.map((e) => [e.action, e.subject.id, e.actor.ref])).toEqual([['feature_flag.global_set', 'comply', OP]]);
    expect(acme.map((e) => [e.action, e.data['to']])).toEqual([['feature_flag.workspace_set', false]]);
  });

  it('overview lists default, global, effective value and the overriding workspaces', async () => {
    const flags = new PgFeatureFlags(db, { cacheTtlMs: 0 });
    await flags.setGlobal('ai', true, OP);
    await flags.setForTenant('ai', B, false, OP);
    await flags.setForTenant('ai', A, false, OP);
    const ai = (await flags.overview()).find((o) => o.flag === 'ai')!;
    expect(ai).toMatchObject({ default: false, global: true, effective: true, updatedBy: OP });
    expect(ai.overrides.map((o) => [o.tenantId, o.enabled])).toEqual([[A, false], [B, false]]);
    const scan = (await flags.overview()).find((o) => o.flag === 'email-digest')!;
    expect(scan).toMatchObject({ default: true, global: null, effective: true, overrides: [] });
  });

  it('rejects unknown flags, empty actors and malformed values', async () => {
    const flags = new PgFeatureFlags(db);
    await expect(flags.setGlobal('nope' as never, true, OP)).rejects.toBeInstanceOf(FeatureFlagError);
    await expect(flags.setGlobal('auto-fix', true, ' ')).rejects.toBeInstanceOf(FeatureFlagError);
    await expect(flags.setGlobal('auto-fix', 'yes' as never, OP)).rejects.toBeInstanceOf(FeatureFlagError);
    await expect(flags.setForTenant('auto-fix', '' as TenantId, true, OP)).rejects.toBeInstanceOf(FeatureFlagError);
    expect(() => new PgFeatureFlags(db, { audit: new InMemoryAuditLog() })).toThrow(FeatureFlagError);
  });
});

describe('cache', () => {
  it('serves reads from the snapshot until the TTL passes or invalidate() is called', async () => {
    const clock = clockAt(0);
    const flags = new PgFeatureFlags(db, { cacheTtlMs: 10_000, clock });
    const other = new PgFeatureFlags(db, { cacheTtlMs: 0, clock }); // another replica
    expect(await flags.isEnabled('ai', A)).toBe(false);
    await other.setGlobal('ai', true, OP);
    expect(await flags.isEnabled('ai', A)).toBe(false); // cached
    flags.invalidate();
    expect(await flags.isEnabled('ai', A)).toBe(true); // explicit invalidation
    await other.setGlobal('ai', false, OP);
    clock.t += 9_999;
    expect(await flags.isEnabled('ai', A)).toBe(true);
    clock.t += 2;
    expect(await flags.isEnabled('ai', A)).toBe(false); // TTL expired
  });

  it('a write from this process is visible immediately', async () => {
    const flags = new PgFeatureFlags(db, { cacheTtlMs: 60_000 });
    expect(await flags.isEnabled('auto-fix', A)).toBe(false);
    await flags.setForTenant('auto-fix', A, true, OP);
    expect(await flags.isEnabled('auto-fix', A)).toBe(true);
  });

  it('concurrent reads share one load', async () => {
    let queries = 0;
    const counting: Db = { ...db, withPublic: (fn) => { queries++; return db.withPublic(fn); } };
    const flags = new PgFeatureFlags(counting, { cacheTtlMs: 10_000 });
    await Promise.all(Array.from({ length: 20 }, (_, i) => flags.isEnabled('auto-fix', `t-${i}` as TenantId)));
    expect(queries).toBe(1);
  });
});
