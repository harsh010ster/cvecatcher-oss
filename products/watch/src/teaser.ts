/**
 * Upsell teaser for tenants without the "watch" entitlement: "7 of your findings have a fix available".
 * Pure and deterministic. Returns counts only, never versions or other fix details.
 */
import type { Advisory, Finding, FindingState, PriorityTier } from '@cvecatcher/contracts';

/** Findings that still need a fix (same set as FindingRepository.findWatching). */
export const FIXABLE_STATES: readonly FindingState[] = ['AFFECTED', 'FIX_AVAILABLE'];

export interface FixableCounts {
  /** Open findings considered (AFFECTED + FIX_AVAILABLE). */
  open: number;
  /** Open findings with a fix available. */
  fixable: number;
  /** `fixable` by priority tier (all tiers present, fixed key order). */
  byTier: Record<PriorityTier, number>;
}

export interface CountFixableOptions {
  /**
   * Advisory lookup by id. Tenants without Watch never run fixWatchWorkflow, so `finding.fix` is unset; with this,
   * an AFFECTED finding counts as fixable when its advisory publishes a `fixed` version for the package.
   */
  advisories?: ReadonlyMap<string, Advisory> | ((advisoryId: string) => Advisory | undefined);
}

function advisoryHasFix(advisory: Advisory | undefined, finding: Finding): boolean {
  if (!advisory) return false;
  const { name, ecosystem, purl } = finding.asset;
  return advisory.affected.some((r) => {
    const samePkg = (r.packageName !== undefined && r.packageName === name && (!r.ecosystem || !ecosystem || r.ecosystem === ecosystem)) ||
      (r.purl !== undefined && purl !== undefined && purl.startsWith(r.purl));
    return samePkg && r.ranges.some((range) => range.events.some((e) => 'fixed' in e && !!e.fixed));
  });
}

export function countFixable(findings: readonly Finding[], opts: CountFixableOptions = {}): FixableCounts {
  const lookup = opts.advisories;
  const get = (id: string): Advisory | undefined =>
    lookup === undefined ? undefined : typeof lookup === 'function' ? lookup(id) : lookup.get(id);

  const byTier: Record<PriorityTier, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  let open = 0;
  let fixable = 0;
  const seen = new Set<string>();
  for (const f of findings) {
    if (seen.has(f.id) || !FIXABLE_STATES.includes(f.state)) continue;
    seen.add(f.id);
    open++;
    const hasFix = f.state === 'FIX_AVAILABLE' || !!f.fix || advisoryHasFix(get(f.advisoryId), f);
    if (!hasFix) continue;
    fixable++;
    byTier[f.priority.tier]++;
  }
  return { open, fixable, byTier };
}
