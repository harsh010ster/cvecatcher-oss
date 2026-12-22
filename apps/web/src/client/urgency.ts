/**
 * WP-115 dynamic urgency, new vs known vs fixed, and the weekly trend: pure and browser-safe.
 *
 * Mirrors apps/api/src/routes/reports.ts (`urgencyOf`, `weeklyTrend`, `overdueStreak`) so the report can re-rank on
 * every view with the browser's clock and today's exploitation data from GET /v1/reports/summary. The same fixtures
 * are tested on both sides (test/urgency.test.ts here, apps/api/test/reports.test.ts there).
 *
 *   urgency = priority score (0..100) + 100 when exploited now (KEV) + EPSS today x 50
 *           + up to 20 as the finding ages towards its due date + 3 per day overdue (at most 100)
 *
 * Due dates per priority: owner defaults exploited 2 days (from the later of first seen and the KEV date), critical 7,
 * high 30, medium 90, low none. Each workspace can set its own (Settings, GET /v1/settings/due-policy); the report
 * summary returns the policy in force as `duePolicy`, which callers pass in here.
 */
import type { Finding, PriorityTier } from '@cvecatcher/contracts';

export const DAY_MS = 86_400_000;

export interface DuePolicy {
  exploited: number;
  critical: number | null;
  high: number | null;
  medium: number | null;
  low: number | null;
}
export const DEFAULT_DUE_DAYS: DuePolicy = Object.freeze({ exploited: 2, critical: 7, high: 30, medium: 90, low: null });

/** Today's exploitation data for one advisory (GET /v1/reports/summary `exploitation`). */
export interface ExploitationNow {
  kev: boolean;
  kevSince?: string;
  epss?: number;
}
export type ExploitationMap = ReadonlyMap<string, ExploitationNow>;

export interface Urgency {
  score: number;
  exploited: boolean;
  epss: number | null;
  since: string;
  dueAt: string | null;
  overdueDays: number;
  daysLeft: number | null;
}

const TIER_RANK: Record<PriorityTier, number> = { critical: 0, high: 1, medium: 2, low: 3 };
type UrgencyInput = Pick<Finding, 'id' | 'advisoryId' | 'createdAt' | 'priority'>;

export function urgencyOf(f: UrgencyInput, nowMs: number, now?: ExploitationNow, policy: DuePolicy = DEFAULT_DUE_DAYS): Urgency {
  const exploited = now?.kev ?? f.priority.factors.kev === true;
  const epssRaw = now?.epss ?? f.priority.factors.epss;
  const epss = typeof epssRaw === 'number' && Number.isFinite(epssRaw) ? Math.min(1, Math.max(0, epssRaw)) : null;
  const firstSeen = Date.parse(f.createdAt);
  const kevSince = exploited && now?.kevSince ? Date.parse(now.kevSince) : NaN;
  const sinceMs = Number.isFinite(kevSince) && kevSince > firstSeen ? kevSince : firstSeen;
  const dueDays = exploited ? policy.exploited : policy[f.priority.tier];
  const dueMs = dueDays === null || !Number.isFinite(sinceMs) ? null : sinceMs + dueDays * DAY_MS;
  const overdueDays = dueMs !== null && nowMs > dueMs ? Math.ceil((nowMs - dueMs) / DAY_MS) : 0;
  const daysLeft = dueMs !== null && nowMs <= dueMs ? Math.ceil((dueMs - nowMs) / DAY_MS) : null;
  const ageMs = Math.max(0, nowMs - sinceMs);
  const ageTerm = dueDays ? Math.round(20 * Math.min(1, ageMs / (dueDays * DAY_MS))) : 0;
  const score = f.priority.score + (exploited ? 100 : 0) + Math.round((epss ?? 0) * 50) + ageTerm + Math.min(100, overdueDays * 3);
  return {
    score,
    exploited,
    epss,
    since: Number.isFinite(sinceMs) ? new Date(sinceMs).toISOString() : f.createdAt,
    dueAt: dueMs === null ? null : new Date(dueMs).toISOString(),
    overdueDays,
    daysLeft,
  };
}

export interface Ranked<F> {
  finding: F;
  urgency: Urgency;
}

/** Most urgent first; ties: more days overdue, higher tier, then id. */
export function rankByUrgency<F extends UrgencyInput>(findings: readonly F[], nowMs: number, exploitation: ExploitationMap = new Map(), policy: DuePolicy = DEFAULT_DUE_DAYS): Ranked<F>[] {
  return findings
    .map((finding) => ({ finding, urgency: urgencyOf(finding, nowMs, exploitation.get(finding.advisoryId), policy) }))
    .sort((a, b) => b.urgency.score - a.urgency.score || b.urgency.overdueDays - a.urgency.overdueDays || TIER_RANK[a.finding.priority.tier] - TIER_RANK[b.finding.priority.tier] || (a.finding.id < b.finding.id ? -1 : a.finding.id > b.finding.id ? 1 : 0));
}

/** "Overdue by 3 days" / "Due in 2 days" / "Due today" / null (no due date). Calm, never alarming in words. */
/** Which rule gave the due date, e.g. "90 days for medium priority" or "2 days for exploited problems"; null = none. */
export function dueRuleText(f: Pick<Finding, 'priority'>, u: Pick<Urgency, 'exploited'>, policy: DuePolicy = DEFAULT_DUE_DAYS): string | null {
  const days = u.exploited ? policy.exploited : policy[f.priority.tier];
  if (days === null) return null;
  const n = `${days} ${days === 1 ? 'day' : 'days'}`;
  return u.exploited ? `${n} for exploited problems` : `${n} for ${f.priority.tier} priority`;
}

export function dueText(u: Urgency): string | null {
  if (!u.dueAt) return null;
  if (u.overdueDays > 0) return `Overdue by ${u.overdueDays} ${u.overdueDays === 1 ? 'day' : 'days'}`;
  if (u.daysLeft === 0) return 'Due today';
  return `Due in ${u.daysLeft} ${u.daysLeft === 1 ? 'day' : 'days'}`;
}

// ---------------------------------------------------------------- new vs known vs fixed

export interface ScanTimes {
  lastScanAt: string | null;
  previousScanAt: string | null;
}
/** Scan times per repository, keyed by `targetRef` (the repo name every finding carries). */
export type ScanIndex = ReadonlyMap<string, ScanTimes>;

export type Novelty = { kind: 'new' } | { kind: 'known'; since: string };

/** "New since last scan" when first seen after the previous scan of its repo; otherwise "Known since <first seen>". */
export function noveltyOf(f: Pick<Finding, 'createdAt' | 'targetRef'>, scans: ScanIndex | undefined): Novelty {
  const s = scans?.get(f.targetRef);
  if (s?.previousScanAt && Date.parse(f.createdAt) > Date.parse(s.previousScanAt)) return { kind: 'new' };
  return { kind: 'known', since: f.createdAt };
}

function closedAt(f: Finding): number | null {
  if (f.state === 'FIXED') return Date.parse(f.fixedAt ?? f.updatedAt);
  if (f.state === 'NOT_AFFECTED') return Date.parse(f.updatedAt);
  return f.fixedAt ? Date.parse(f.fixedAt) : null;
}
export const fixedAtOf = (f: Finding): string | null => (f.state === 'FIXED' ? new Date(closedAt(f)!).toISOString() : null);

/** Scan index from GET /v1/reports/summary `repos`. */
export function scanIndex(repos: readonly ({ ref: string } & ScanTimes)[]): ScanIndex {
  return new Map(repos.map((r) => [r.ref, { lastScanAt: r.lastScanAt, previousScanAt: r.previousScanAt }]));
}

export function isFixedSinceLastScan(f: Finding, scans: ScanIndex | undefined): boolean {
  const s = scans?.get(f.targetRef);
  if (f.state !== 'FIXED' || !s?.previousScanAt) return false;
  const at = closedAt(f);
  return at !== null && at > Date.parse(s.previousScanAt);
}

// ---------------------------------------------------------------- trend

export function weekStart(ms: number): number {
  const d = new Date(ms);
  const day = (d.getUTCDay() + 6) % 7;
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) - day * DAY_MS;
}

export interface TrendWeek {
  weekStart: string;
  opened: number;
  fixed: number;
}

export function weeklyTrend(findings: readonly Finding[], nowMs: number, weeks: number): TrendWeek[] {
  const last = weekStart(nowMs);
  const first = last - (weeks - 1) * 7 * DAY_MS;
  const out = Array.from({ length: weeks }, (_, i) => ({ weekStart: new Date(first + i * 7 * DAY_MS).toISOString(), opened: 0, fixed: 0 }));
  const slot = (ms: number) => (Number.isFinite(ms) && ms >= first && ms <= nowMs ? Math.floor((ms - first) / (7 * DAY_MS)) : -1);
  for (const f of findings) {
    const o = slot(Date.parse(f.createdAt));
    if (o >= 0) out[o]!.opened++;
    if (f.state === 'FIXED') {
      const x = slot(closedAt(f) ?? NaN);
      if (x >= 0) out[x]!.fixed++;
    }
  }
  return out;
}

const CLOSED = new Set(['FIXED', 'NOT_AFFECTED']);

export function overdueStreak(findings: readonly Finding[], nowMs: number, weeks: number, exploitation: ExploitationMap = new Map(), policy: DuePolicy = DEFAULT_DUE_DAYS): number {
  if (!findings.length) return 0;
  const earliest = Math.min(...findings.map((f) => Date.parse(f.createdAt)).filter(Number.isFinite));
  const overdueWeeks = new Set<number>();
  for (const f of findings) {
    const u = urgencyOf(f, nowMs, exploitation.get(f.advisoryId), policy);
    if (!u.dueAt) continue;
    const due = Date.parse(u.dueAt);
    if (due > nowMs) continue;
    const closed = closedAt(f);
    if (CLOSED.has(f.state) && closed !== null && closed <= due) continue;
    overdueWeeks.add(weekStart(due));
  }
  let streak = 0;
  for (let w = weekStart(nowMs); streak < weeks && w + 7 * DAY_MS > earliest; w -= 7 * DAY_MS) {
    if (overdueWeeks.has(w)) break;
    streak++;
  }
  return streak;
}
