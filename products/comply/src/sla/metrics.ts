import type { Finding, PriorityTier } from '@cvecatcher/contracts';
import { cmp, hoursBetween, isOpen, round2 } from '../util.js';

export const TIERS: readonly PriorityTier[] = ['critical', 'high', 'medium', 'low'];

/** Default remediation SLAs in days per tier (overridable per tenant). */
export const DEFAULT_SLA_DAYS: Readonly<Record<PriorityTier, number>> = { critical: 7, high: 30, medium: 90, low: 180 };

export interface Metrics {
  /** Findings in a non-terminal state. */
  open: number;
  /** Open findings older than the tier's SLA at `asOf`. */
  openOverdue: number;
  oldestOpenAgeHours: number | null;
  /** Remediated findings (state FIXED). */
  fixed: number;
  /** Closed as NOT_AFFECTED (triage, not remediation; excluded from MTTR). */
  notAffected: number;
  /** Mean time to remediate, hours, over FIXED findings. */
  mttrHours: number | null;
  medianTtrHours: number | null;
  /** Share of FIXED findings remediated within SLA (0..1). */
  fixedWithinSlaRatio: number | null;
}

export interface TierMetrics extends Metrics {
  tier: PriorityTier;
}

export interface TeamMetrics {
  teamId: string;
  total: Metrics;
  byTier: TierMetrics[];
}

export interface SlaReport {
  asOf: string;
  slaDays: Record<PriorityTier, number>;
  total: Metrics;
  byTier: TierMetrics[];
  byTeam: TeamMetrics[];
}

function median(sorted: number[]): number | null {
  if (!sorted.length) return null;
  const mid = sorted.length >> 1;
  return sorted.length % 2 ? sorted[mid]! : (sorted[mid - 1]! + sorted[mid]!) / 2;
}

/** createdAt -> fixedAt (contracts v0.2); falls back to updatedAt for findings fixed before fixedAt existed. */
export function timeToRemediateHours(f: Finding): number {
  return Math.max(0, hoursBetween(f.createdAt, f.fixedAt ?? f.updatedAt));
}

function metricsFor(findings: readonly Finding[], asOf: string, sla: Record<PriorityTier, number>): Metrics {
  let open = 0;
  let openOverdue = 0;
  let oldest: number | null = null;
  let notAffected = 0;
  let withinSla = 0;
  const ttr: number[] = [];
  for (const f of findings) {
    const slaHours = sla[f.priority.tier] * 24;
    if (isOpen(f)) {
      open++;
      const age = Math.max(0, hoursBetween(f.createdAt, asOf));
      if (age > slaHours) openOverdue++;
      if (oldest === null || age > oldest) oldest = age;
    } else if (f.state === 'FIXED') {
      const h = timeToRemediateHours(f);
      ttr.push(h);
      if (h <= slaHours) withinSla++;
    } else {
      notAffected++;
    }
  }
  ttr.sort((a, b) => a - b);
  const sum = ttr.reduce((a, b) => a + b, 0);
  return {
    open,
    openOverdue,
    oldestOpenAgeHours: oldest === null ? null : round2(oldest),
    fixed: ttr.length,
    notAffected,
    mttrHours: ttr.length ? round2(sum / ttr.length) : null,
    medianTtrHours: ttr.length ? round2(median(ttr)!) : null,
    fixedWithinSlaRatio: ttr.length ? round2(withinSla / ttr.length) : null,
  };
}

function tierBreakdown(findings: readonly Finding[], asOf: string, sla: Record<PriorityTier, number>): TierMetrics[] {
  return TIERS.map((tier) => ({ tier, ...metricsFor(findings.filter((f) => f.priority.tier === tier), asOf, sla) }));
}

/**
 * Pure SLA metrics: open counts, overdue counts and MTTR per priority tier, overall and per owning team.
 * Deterministic: findings are sorted by id first, output tiers follow TIERS order and teams are sorted by id.
 */
export function computeSlaMetrics(findings: readonly Finding[], opts: { asOf: string; slaDays?: Partial<Record<PriorityTier, number>> }): SlaReport {
  if (Number.isNaN(Date.parse(opts.asOf))) throw new RangeError('asOf must be an ISO-8601 timestamp');
  const sla: Record<PriorityTier, number> = { ...DEFAULT_SLA_DAYS, ...opts.slaDays };
  const sorted = [...findings].sort((a, b) => cmp(a.id, b.id));
  const teams = [...new Set(sorted.map((f) => f.owner.teamId))].sort(cmp);
  const total = (fs: readonly Finding[]): Metrics => metricsFor(fs, opts.asOf, sla);
  return {
    asOf: opts.asOf,
    slaDays: sla,
    total: total(sorted),
    byTier: tierBreakdown(sorted, opts.asOf, sla),
    byTeam: teams.map((teamId) => {
      const fs = sorted.filter((f) => f.owner.teamId === teamId);
      return { teamId, total: total(fs), byTier: tierBreakdown(fs, opts.asOf, sla) };
    }),
  };
}
