import { beforeAll, describe, expect, it } from 'vitest';
import { RecordingLogger, fixedClock } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, RecordedHttpClient, ScriptedCommandRunner, TenantPayloadCodec, type Db } from '@cvecatcher/platform-core';
import { bootstrapTenant, composeWorker, migrationDirs, startupWarnings } from '../src/compose.js';
import { config, entitlements, fakeModules, TENANT } from './helpers.js';

let db: Db;
let applied: string[];
const clock = fixedClock('2026-11-28T12:00:00.000Z');

beforeAll(async () => {
  db = await createPgliteDb();
  applied = await migrate(db, migrationDirs());
});

function compose(env: Record<string, string | undefined> = {}, extra = {}) {
  const modules = fakeModules();
  const logger = new RecordingLogger();
  const comp = composeWorker({
    config: config(env), extra, db, logger, clock, modules,
    http: new RecordedHttpClient({}), runner: new ScriptedCommandRunner({}),
  });
  return { comp, modules, logger };
}

describe('migrations', () => {
  it('applies every package that owns tables, in MIGRATION_PREFIX order, and is idempotent', async () => {
    const prefixes = [...new Set(applied.map((f) => f.replace(/_\d{4}_.*$/, '')))];
    expect(prefixes).toEqual(['platform_core', 'advisory_plane', 'inventory', 'ai', 'ownership', 'detect', 'accounts', 'notify', 'telemetry']);
    expect(await migrate(db, migrationDirs())).toEqual([]);
  });
});

describe('composeWorker: config -> wiring', () => {
  it('detect-only, AI disabled: three queues, deterministic reachability only, only detect constructed', () => {
    const { comp, modules } = compose();
    expect(comp.products).toEqual(['detect']);
    expect(modules.created).toEqual(['detect']);
    expect(comp.activities.watch).toBeUndefined();
    expect(comp.activities.fix).toBeUndefined();
    expect(comp.workers.map((w) => w.taskQueue)).toEqual(['vc-advisory', 'vc-detect', 'vc-ai']);
    expect(comp.registries.aiProvider).toBeNull();
    expect(comp.registries.reachability.list().map((a) => a.key)).toEqual(['govulncheck', 'osv-callanalysis']);
    expect(comp.registries.feeds.list().map((f) => f.key)).toEqual(['osv', 'ghsa', 'nvd', 'kev', 'epss', 'vendor-csaf']);
    // Every ecosystem with an adapter (packages/ecosystems/src/stack.ts, the same set the CLI uses).
    expect(comp.registries.ecosystems.list().map((e) => e.key)).toEqual(['npm', 'pypi', 'maven', 'go', 'oci', 'cargo', 'nuget', 'rubygems', 'composer', 'hex', 'hackage', 'cran', 'pub', 'swift']);
    expect(comp.registries.notifiers.list().map((n) => n.key)).toEqual(['slack']);
    expect(comp.registries.remediators.list().map((r) => r.key)).toEqual(['renovate', 'base-image-bump', 'lockfile-edit']);
    expect(comp.registries.ownershipSources.list().map((s) => s.key)).toEqual(['codeowners', 'ownership-yaml', 'github-teams']);
    expect(comp.registries.inventorySources.list().map((s) => s.key)).toEqual(['upload', 'cdxgen-repo', 'syft-oci']);
    expect(comp.schedules.map((s) => s.scheduleId)).toHaveLength(8);
    expect(comp.codec).toBeInstanceOf(TenantPayloadCodec);
    expect(comp.codec.tenantId).toBe(TENANT);
    expect(comp.workers.every((w) => w.maxConcurrentActivityTaskExecutions > 0)).toBe(true);
  });

  it('all products + bedrock-eu: five queues and the AI reachability analyzer last', () => {
    const { comp, modules } = compose({
      VC_ENTITLEMENTS: entitlements('detect', 'watch', 'fix', 'comply'),
      VC_AI_PROVIDER: 'bedrock-eu', VC_AI_BEDROCK_REGION: 'eu-central-1', VC_AI_TOKEN_BUDGET: '100000',
    });
    expect(comp.products).toEqual(['detect', 'watch', 'fix']);
    expect(modules.created).toEqual(['detect', 'watch', 'fix']);
    expect(comp.workers.map((w) => w.taskQueue)).toEqual(['vc-advisory', 'vc-detect', 'vc-watch', 'vc-fix', 'vc-ai']);
    expect(comp.registries.aiProvider?.key).toBe('bedrock-eu');
    expect(comp.registries.reachability.list().map((a) => a.key)).toEqual(['govulncheck', 'osv-callanalysis', 'ai-reachability']);
  });

  it('an expired trial does not register its product', () => {
    const { comp } = compose({ VC_ENTITLEMENTS: JSON.stringify([{ product: 'watch', trial: true, expiresAt: '2026-11-01T00:00:00Z' }]) });
    expect(comp.products).toEqual(['detect']);
  });

  it('air-gapped: feeds come from the mirror bundle and AI is off', () => {
    const { comp } = compose({ VC_AIRGAP: 'true', VC_FEED_MIRROR_DIR: '/var/lib/cvecatcher/feeds/current' });
    expect(comp.registries.feeds.list().map((f) => f.key)).toEqual(['osv', 'nvd', 'kev', 'epss']);
    expect(comp.registries.aiProvider).toBeNull();
    expect(comp.schedules.filter((s) => s.taskQueue === 'vc-advisory').map((s) => s.scheduleId)).toEqual([
      'vc-advisory-sync-epss', 'vc-advisory-sync-kev', 'vc-advisory-sync-nvd', 'vc-advisory-sync-osv',
    ]);
    expect(comp.warnings.join('\n')).toMatch(/air-gapped mode/);
  });
});

describe('startup warnings', () => {
  it('warns for EU tenants on anthropic-api (ZDR agreement required), not for US or other providers', () => {
    const eu = startupWarnings(config({ VC_AI_PROVIDER: 'anthropic-api', ANTHROPIC_API_KEY: 'sk-test' }), {});
    expect(eu.some((w) => /zero-data-retention \(ZDR\)/.test(w))).toBe(true);
    expect(eu.join(' ')).not.toContain('sk-test');
    const us = startupWarnings(config({ VC_REGION: 'us', VC_AI_PROVIDER: 'anthropic-api', ANTHROPIC_API_KEY: 'sk-test' }), {});
    expect(us.some((w) => /ZDR/.test(w))).toBe(false);
    expect(startupWarnings(config({ VC_AI_PROVIDER: 'bedrock-eu', VC_AI_BEDROCK_REGION: 'eu-west-1' }), {}).some((w) => /ZDR/.test(w))).toBe(false);
  });

  it('warns about missing optional integrations and an ignored task-queue override', () => {
    const w = startupWarnings(config({ VC_TEMPORAL_TASK_QUEUE: 'cvecatcher' }), {});
    expect(w.join('\n')).toMatch(/GitHub App/);
    expect(w.join('\n')).toMatch(/Dependency-Track/);
    expect(w.join('\n')).toMatch(/VC_TEMPORAL_TASK_QUEUE is ignored/);
    expect(startupWarnings(config(), { githubApp: { appId: '1', privateKeyPem: 'x' }, dependencyTrackUrl: 'https://dt' })).toEqual([]);
  });
});

describe('bootstrapTenant + platform activities on Postgres (PGlite)', () => {
  it('upserts the tenant from config; entitlements gate hasEntitlement; restarts keep createdAt', async () => {
    const { comp } = compose({ VC_ENTITLEMENTS: entitlements('detect', 'watch') });
    const t1 = await bootstrapTenant(comp.deps.tenants, config({ VC_ENTITLEMENTS: entitlements('detect', 'watch') }), clock);
    expect(t1.createdAt).toBe('2026-11-28T12:00:00.000Z');
    const at = '2026-11-28T12:00:00.000Z';
    expect(await comp.activities.platform.hasEntitlement(TENANT, 'detect', at)).toBe(true);
    expect(await comp.activities.platform.hasEntitlement(TENANT, 'watch', at)).toBe(true);
    expect(await comp.activities.platform.hasEntitlement(TENANT, 'fix', at)).toBe(false);

    const later = fixedClock('2027-01-01T00:00:00.000Z');
    const t2 = await bootstrapTenant(comp.deps.tenants, config(), later); // watch removed from config
    expect(t2.createdAt).toBe(t1.createdAt);
    expect(await comp.activities.platform.hasEntitlement(TENANT, 'watch', at)).toBe(false);
    await comp.activities.platform.audit(TENANT, 'worker.test', { type: 'tenant', id: TENANT }, {});
    expect(await comp.deps.audit.verify(TENANT)).toEqual({ ok: true });
  });

  it('the payload codec round-trips through the configured LocalKms and only emits ciphertext', async () => {
    const { comp } = compose();
    await bootstrapTenant(comp.deps.tenants, config(), clock);
    const plain = { metadata: { encoding: new TextEncoder().encode('json/plain') }, data: new TextEncoder().encode('{"secret":"lodash"}') };
    const [enc] = await comp.codec.encode([plain]);
    expect(new TextDecoder().decode(enc!.metadata!.encoding!)).toBe('binary/encrypted');
    expect(Buffer.from(enc!.data!).toString('utf8')).not.toContain('lodash');
    const [dec] = await comp.codec.decode([enc!]);
    expect(new TextDecoder().decode(dec!.data!)).toBe('{"secret":"lodash"}');
  });

  it('aiProviderFor: null when the tenant has no AI budget', async () => {
    const env = { VC_AI_PROVIDER: 'bedrock-eu', VC_AI_BEDROCK_REGION: 'eu-central-1', VC_AI_TOKEN_BUDGET: '0' };
    const { comp } = compose(env);
    await bootstrapTenant(comp.deps.tenants, config(env), clock);
    expect(await comp.deps.aiProviderFor(TENANT)).toBeNull();
    const env2 = { ...env, VC_AI_TOKEN_BUDGET: '5000' };
    const c2 = compose(env2).comp;
    await bootstrapTenant(c2.deps.tenants, config(env2), clock);
    expect((await c2.deps.aiProviderFor(TENANT))?.key).toBe('bedrock-eu');
  });
});
