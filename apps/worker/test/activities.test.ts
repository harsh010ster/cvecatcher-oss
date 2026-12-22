import { describe, expect, it } from 'vitest';
import { DEFAULT_RETENTION, type Finding, type Tenant } from '@cvecatcher/contracts';
import {
  InMemoryAuditLog,
  InMemoryEntitlementService,
  InMemoryFindingRepository,
  InMemoryTenantRepository,
  RecordingLogger,
  fixedClock,
} from '@cvecatcher/contracts/fakes';
import { createActivityContextFactory, TenantRegionMismatchError, UnknownTenantError } from '../src/context.js';
import { AI_ACTOR, createPlatformActivities, WORKER_ACTOR } from '../src/platform-activities.js';

const tenant = (id: string, region: 'eu' | 'us'): Tenant => ({
  id, name: id, region, entitlements: [{ product: 'detect' }], aiProvider: 'disabled', aiTokenBudget: 0, retention: DEFAULT_RETENTION, createdAt: '2026-01-01T00:00:00.000Z',
});

function finding(id = 'f1', tenantId = 't-acme'): Finding {
  return {
    id, tenantId, advisoryId: 'GHSA-35jh-r3h4-6jhm', aliases: ['CVE-2021-23337'],
    asset: { id: 'a1', tenantId, kind: 'package', ecosystem: 'npm', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' } as Finding['asset'],
    targetRef: 'acme/payments', owner: { teamId: 'payments', resolvedBy: 'codeowners' } as Finding['owner'], state: 'NEW',
    priority: { score: 70, tier: 'high', factors: {} } as unknown as Finding['priority'],
    createdAt: '2026-01-01T00:00:00.000Z', updatedAt: '2026-01-01T00:00:00.000Z',
  };
}

async function setup() {
  const tenants = new InMemoryTenantRepository();
  await tenants.upsert(tenant('t-acme', 'eu'));
  await tenants.upsert(tenant('t-us', 'us'));
  const logger = new RecordingLogger();
  const context = createActivityContextFactory({ tenants, logger, region: 'eu' });
  const entitlements = new InMemoryEntitlementService();
  const findings = new InMemoryFindingRepository();
  const audit = new InMemoryAuditLog(fixedClock());
  const platform = createPlatformActivities({ entitlements, findings, audit, context });
  return { tenants, logger, context, entitlements, findings, audit, platform };
}

describe('ActivityContextFactory', () => {
  it('takes the region from the TenantRepository and gives a tenant-scoped child logger', async () => {
    const { context, logger } = await setup();
    const ctx = await context('t-acme');
    expect(ctx).toMatchObject({ tenantId: 't-acme', region: 'eu' });
    ctx.logger.info('hello');
    expect(logger.lines.at(-1)!.fields).toEqual({ tenant_id: 't-acme' });
  });

  it('refuses unknown tenants and tenants pinned to another region', async () => {
    const { context } = await setup();
    await expect(context('t-nope')).rejects.toBeInstanceOf(UnknownTenantError);
    await expect(context('')).rejects.toBeInstanceOf(UnknownTenantError);
    await expect(context('t-us')).rejects.toBeInstanceOf(TenantRegionMismatchError);
  });

  it('caches the (immutable) region', async () => {
    const { tenants, logger } = await setup();
    let reads = 0;
    const counting = { ...tenants, get: async (id: string) => { reads++; return tenants.get(id); }, upsert: tenants.upsert.bind(tenants), list: tenants.list.bind(tenants) };
    const context = createActivityContextFactory({ tenants: counting, logger });
    await context('t-acme');
    await context('t-acme');
    expect(reads).toBe(1);
  });
});

describe('PlatformActivities', () => {
  it('hasEntitlement evaluates at the workflow-supplied time', async () => {
    const { platform, entitlements } = await setup();
    await entitlements.grant('t-acme', { product: 'watch', trial: true, expiresAt: '2026-06-01T00:00:00.000Z' });
    expect(await platform.hasEntitlement('t-acme', 'watch', '2026-05-31T00:00:00.000Z')).toBe(true);
    expect(await platform.hasEntitlement('t-acme', 'watch', '2026-06-02T00:00:00.000Z')).toBe(false);
    expect(await platform.hasEntitlement('t-acme', 'fix', '2026-05-31T00:00:00.000Z')).toBe(false);
  });

  it('upserts, reads and transitions findings; transitions are audited with ids and states only', async () => {
    const { platform, audit } = await setup();
    await platform.upsertFinding('t-acme', finding());
    expect((await platform.getFinding('t-acme', 'f1'))!.state).toBe('NEW');
    const after = await platform.transitionFinding('t-acme', 'f1', 'AFFECTED', { updatedAt: '2026-02-01T00:00:00.000Z' });
    expect(after.state).toBe('AFFECTED');
    const events = await audit.list('t-acme');
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ action: 'finding.transition', actor: WORKER_ACTOR, subject: { type: 'finding', id: 'f1' }, data: { from: 'NEW', to: 'AFFECTED' } });
    expect(await audit.verify('t-acme')).toEqual({ ok: true });
  });

  it('labels transitions carrying an AI verdict with the ai actor', async () => {
    const { platform, audit } = await setup();
    await platform.upsertFinding('t-acme', finding());
    const verdict = { state: 'not_affected', source: 'ai', justification: 'vulnerable_code_not_in_execute_path', confidence: 0.9, evidence: [] } as unknown as Finding['verdict'];
    await platform.transitionFinding('t-acme', 'f1', 'NOT_AFFECTED', { verdict });
    expect((await audit.list('t-acme'))[0]!.actor).toEqual(AI_ACTOR);
  });

  it('rejects invalid transitions and cross-tenant writes', async () => {
    const { platform } = await setup();
    await platform.upsertFinding('t-acme', finding());
    await expect(platform.transitionFinding('t-acme', 'f1', 'FIXED')).rejects.toThrow();
    await expect(platform.upsertFinding('t-acme', finding('f2', 't-other'))).rejects.toThrow(/does not match/);
  });

  it('audit() defaults to the system worker actor and refuses foreign-region tenants', async () => {
    const { platform, audit } = await setup();
    await platform.audit('t-acme', 'vex.pushed', { type: 'finding', id: 'f1' }, { docId: 'd1' });
    expect((await audit.list('t-acme'))[0]).toMatchObject({ action: 'vex.pushed', actor: WORKER_ACTOR });
    await expect(platform.audit('t-us', 'x', { type: 't', id: '1' }, {})).rejects.toBeInstanceOf(TenantRegionMismatchError);
  });
});
