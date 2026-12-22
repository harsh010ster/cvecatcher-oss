/**
 * The tiers behind the resolved inventory source. Per build without a lockfile:
 *   1. the sandbox (real resolver, label 'resolved') when enabled;
 *   2. otherwise, or when it fails, the deps.dev estimate (label 'estimated');
 *   3. otherwise a failed outcome naming both reasons (the inventory turns it into a named gap).
 * Units run one at a time (each sandbox gets the full CPU/memory budget). Never throws for a unit's failure.
 */
import type { TenantContext } from '@cvecatcher/contracts';
import { planResolutions, type PlanOptions } from './plan.js';
import type { DependencyEstimator, DependencyFile, DependencyResolutionPort, ResolverSandbox, UnitOutcome } from './types.js';

export interface TieredResolverOptions extends PlanOptions {
  /** null/undefined = sandbox tier off (the default: opt-in per workspace). */
  sandbox?: ResolverSandbox | null;
  estimator?: DependencyEstimator | null;
}

export function createTieredResolver(o: TieredResolverOptions): DependencyResolutionPort {
  return {
    async resolveAll(ctx: TenantContext, files: readonly DependencyFile[]): Promise<UnitOutcome[]> {
      const plan = planResolutions(files, o);
      const out: UnitOutcome[] = [];
      for (const unit of plan.units) {
        let first: UnitOutcome | null = null;
        if (o.sandbox) {
          first = await o.sandbox.resolve(ctx, unit, files).catch(
            (): UnitOutcome => ({ unit, status: 'failed', reason: 'sandbox-unavailable', detail: 'the sandbox raised an error' }),
          );
          if (first.status === 'resolved') {
            out.push(first);
            continue;
          }
        }
        const est = o.estimator
          ? await o.estimator.estimate(ctx, unit, files).catch((): UnitOutcome => ({ unit, status: 'failed', reason: 'estimate-failed', detail: 'the estimate raised an error' }))
          : null;
        if (est?.status === 'resolved') {
          out.push(first && first.status === 'failed' ? { ...est, notes: [...est.notes, `sandbox: ${first.reason} (${first.detail})`].sort() } : est);
          continue;
        }
        const reasons = [first, est].filter((x): x is Extract<UnitOutcome, { status: 'failed' }> => x?.status === 'failed');
        const primary = reasons[0];
        out.push(
          primary
            ? { unit, status: 'failed', reason: primary.reason, detail: reasons.map((r) => `${r === first ? 'sandbox' : 'estimate'}: ${r.reason} (${r.detail})`).join('; ') }
            : { unit, status: 'failed', reason: 'disabled', detail: 'resolution is off for this workspace' },
        );
      }
      for (const unit of plan.skipped) out.push({ unit, status: 'failed', reason: 'disabled', detail: `more than ${o.maxUnits ?? 25} builds without a lockfile; this one was not resolved` });
      return out;
    },
  };
}
