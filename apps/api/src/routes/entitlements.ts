import {
  PRODUCTS,
  TERMINAL_STATES,
  workflowIds,
  type Entitlement,
  type FindingState,
  type Product,
} from '@cvecatcher/contracts';
import { signals, type EntitlementChangedSignal } from '@cvecatcher/contracts/temporal';
import { collectFindings, FINDING_STATES } from '../findings-query.js';
import { HttpError, isoParam, isRecord, readJson, requireRecord } from '../http.js';
import type { RequestContext, Route } from '../router.js';
import { WorkflowNotRunningError } from '../temporal.js';

const OPEN_STATES: readonly FindingState[] = FINDING_STATES.filter((s) => !TERMINAL_STATES.includes(s));
const SIGNAL_CONCURRENCY = 16;

export function parseEntitlements(raw: unknown): Entitlement[] {
  const list = requireRecord(raw)['entitlements'];
  if (!Array.isArray(list)) throw new HttpError(400, 'body must be { "entitlements": [{ "product": ..., "expiresAt"?: ..., "trial"?: ... }] }');
  const seen = new Set<Product>();
  const out = list.map((e: unknown, i: number): Entitlement => {
    if (!isRecord(e)) throw new HttpError(400, `entitlements[${i}] must be an object`);
    const unknown = Object.keys(e).filter((k) => !['product', 'expiresAt', 'trial'].includes(k));
    if (unknown.length) throw new HttpError(400, `entitlements[${i}] has unknown fields: ${unknown.sort().join(', ')}`);
    const product = e['product'];
    if (!PRODUCTS.includes(product as Product)) throw new HttpError(400, `entitlements[${i}].product must be one of ${PRODUCTS.join(', ')}`);
    if (seen.has(product as Product)) throw new HttpError(400, `duplicate entitlement for ${String(product)}`);
    seen.add(product as Product);
    if (e['trial'] !== undefined && typeof e['trial'] !== 'boolean') throw new HttpError(400, `entitlements[${i}].trial must be a boolean`);
    return {
      product: product as Product,
      ...(e['expiresAt'] !== undefined && e['expiresAt'] !== null ? { expiresAt: isoParam(e['expiresAt'], `entitlements[${i}].expiresAt`) } : {}),
      ...(e['trial'] === true ? { trial: true } : {}),
    };
  });
  return out.sort((a, b) => PRODUCTS.indexOf(a.product) - PRODUCTS.indexOf(b.product));
}

const same = (a: Entitlement | undefined, b: Entitlement | undefined) => !!a && !!b && a.expiresAt === b.expiresAt && !!a.trial === !!b.trial;

async function activeProducts(ctx: RequestContext, at: string): Promise<Product[]> {
  const out: Product[] = [];
  for (const p of PRODUCTS) if (await ctx.deps.entitlements.has(ctx.tenant.tenantId, p, at)) out.push(p);
  return out;
}

/** Signals entitlementChanged to every open finding's lifecycle workflow; returns delivery counts. */
async function broadcast(ctx: RequestContext, changes: EntitlementChangedSignal[]): Promise<{ signalled: number; notRunning: number; failed: number }> {
  const result = { signalled: 0, notRunning: 0, failed: 0 };
  if (!changes.length) return result;
  // Signals go to every open finding regardless of the caller's team scope: this is a tenant-wide change.
  const open = await collectFindings(ctx.deps.findings, ctx.tenant, { kind: 'tenant' }, { states: OPEN_STATES });
  const jobs = open.flatMap((f) => changes.map((c) => ({ id: workflowIds.lifecycle(f.id), c })));
  let next = 0;
  const worker = async () => {
    while (next < jobs.length) {
      const job = jobs[next++]!;
      try {
        await ctx.deps.workflows.signal(job.id, signals.entitlementChanged, job.c);
        result.signalled++;
      } catch (e) {
        if (e instanceof WorkflowNotRunningError) result.notRunning++;
        else {
          result.failed++;
          ctx.logger.warn('entitlementChanged signal failed', { error: e instanceof Error ? e.name : 'unknown' });
        }
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(SIGNAL_CONCURRENCY, jobs.length) }, worker));
  return result;
}

export const entitlementRoutes: Route[] = [
  {
    method: 'GET',
    path: '/v1/entitlements',
    permission: 'entitlements.read',
    async handler(ctx) {
      const list = await ctx.deps.entitlements.list(ctx.tenant.tenantId);
      return { json: { entitlements: [...list].sort((a, b) => PRODUCTS.indexOf(a.product) - PRODUCTS.indexOf(b.product)), active: await activeProducts(ctx, ctx.now()) } };
    },
  },
  {
    method: 'PUT',
    path: '/v1/entitlements',
    permission: 'entitlements.write',
    async handler(ctx) {
      const desired = parseEntitlements(await readJson(ctx.req, ctx.deps.maxBodyBytes));
      const tenantId = ctx.tenant.tenantId;
      const now = ctx.now();
      const before = await ctx.deps.entitlements.list(tenantId);
      const activeBefore = await activeProducts(ctx, now);
      const byProduct = (l: Entitlement[]) => new Map(l.map((e) => [e.product, e]));
      const b = byProduct(before);
      const d = byProduct(desired);
      const revoked = before.filter((e) => !d.has(e.product)).map((e) => e.product);
      const granted = desired.filter((e) => !same(b.get(e.product), e));
      for (const p of revoked) await ctx.deps.entitlements.revoke(tenantId, p);
      for (const e of granted) await ctx.deps.entitlements.grant(tenantId, e);
      const activeAfter = await activeProducts(ctx, now);
      const changes: EntitlementChangedSignal[] = PRODUCTS.flatMap((p) => {
        const was = activeBefore.includes(p);
        const is = activeAfter.includes(p);
        return was === is ? [] : [{ product: p, granted: is }];
      });
      // Audit before fan-out: the configuration change is what happened; delivery counts are reported below.
      await ctx.audit('entitlements.changed', { type: 'tenant', id: tenantId }, {
        granted: granted.map((e) => e.product),
        revoked,
        activeBefore,
        activeAfter,
        entitlements: desired,
      });
      const delivery = await broadcast(ctx, changes);
      if (delivery.failed) ctx.logger.warn('some entitlementChanged signals failed', delivery);
      return { json: { entitlements: desired, active: activeAfter, changes, delivery } };
    },
  },
];
