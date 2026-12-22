import type {
  ActivityContextFactory,
  AuditActor,
  AuditLog,
  EntitlementService,
  Finding,
  FindingRepository,
  FindingState,
  Product,
  TenantId,
} from '@cvecatcher/contracts';
import type { PlatformActivities } from '@cvecatcher/contracts/temporal';

export interface PlatformActivityDeps {
  entitlements: EntitlementService;
  findings: FindingRepository;
  /** PgAuditLog in production (hash-chained, append-only). */
  audit: AuditLog;
  context: ActivityContextFactory;
}

/** Actor recorded when a workflow audits without naming one. */
export const WORKER_ACTOR: AuditActor = { type: 'system', ref: 'worker' };
/** Actor recorded for transitions whose patch carries an AI-derived verdict (labelled, never merged on its own). */
export const AI_ACTOR: AuditActor = { type: 'ai', ref: 'ai-reachability' };

/**
 * PlatformActivities (contracts temporal.ts): entitlements, findings and audit for workflows.
 * - hasEntitlement is evaluated at the caller-supplied `at` (workflow time), so replays are deterministic.
 * - Finding access goes through the FindingRepository with a TenantContext from the ActivityContextFactory
 *   (region check + tenant-scoped logger); the Pg repository enforces RLS via db.withTenant.
 * - transitionFinding validates the transition in the repository (assertTransition) and audits it.
 */
export function createPlatformActivities(deps: PlatformActivityDeps): PlatformActivities {
  const { entitlements, findings, audit, context } = deps;
  return {
    async hasEntitlement(tenantId: TenantId, product: Product, at: string): Promise<boolean> {
      await context(tenantId); // refuses unknown / other-region tenants
      return entitlements.has(tenantId, product, at);
    },

    async getFinding(tenantId: TenantId, findingId: string): Promise<Finding | null> {
      return findings.get(await context(tenantId), findingId);
    },

    async upsertFinding(tenantId: TenantId, finding: Finding): Promise<void> {
      if (finding.tenantId !== tenantId) throw new Error('upsertFinding: finding.tenantId does not match the activity tenant');
      await findings.upsert(await context(tenantId), finding);
    },

    async transitionFinding(tenantId: TenantId, findingId: string, to: FindingState, patch?: Partial<Finding>): Promise<Finding> {
      const ctx = await context(tenantId);
      const before = await findings.get(ctx, findingId);
      const after = await findings.transition(ctx, findingId, to, patch);
      // Ids and states only: no finding content (it can carry code-derived evidence).
      await audit.append({
        tenantId,
        actor: patch?.verdict?.source === 'ai' ? AI_ACTOR : WORKER_ACTOR,
        action: 'finding.transition',
        subject: { type: 'finding', id: findingId },
        data: { from: before?.state ?? null, to },
      });
      ctx.logger.info('finding transitioned', { finding_id: findingId, from: before?.state ?? null, to });
      return after;
    },

    async audit(
      tenantId: TenantId,
      action: string,
      subject: { type: string; id: string },
      data: Record<string, unknown>,
      actor?: AuditActor,
    ): Promise<void> {
      await context(tenantId);
      await audit.append({ tenantId, actor: actor ?? WORKER_ACTOR, action, subject, data });
    },
  };
}
