/**
 * WP-115 signed-in reporting (contracts "reports dashboard", "audit export", "finding timeline").
 *
 *   GET /v1/reports/summary?repo=<targetId>        tiles, priority split, coverage per ecosystem, advisory data
 *                                                  freshness, top upgrades, gaps, new / fixed since the last scan,
 *                                                  "fix first" (dynamic urgency) and the gamified goals
 *   GET /v1/reports/trend?repo=&weeks=12           opened vs fixed per week (Monday, UTC) and the streak of weeks
 *                                                  without a new overdue finding
 *   GET /v1/reports/export?repo=&format=json|csv   every finding (open, closed, suppressed) as flat rows for an audit
 *                                                  file; audited (counts only)
 *   GET /v1/reports/export?view=groups&format=csv&priority=&ref=&team=&fix=yes|no&suppressed=hide|include|only&assigned=me|none|team:<id>|user:<ref>
 *                                                  the Findings page's "Download": exactly the rows the page shows
 *                                                  for those filters, one line per advisory + package version + repo
 *                                                  (the files joined), with Added / Updated and status
 *
 * Tenant: ctx.tenant (the principal's workspace, never the deployment's). Permission: findings.read; a team-scoped
 * principal sees its teams' findings and no coverage (coverage is tenant-wide, as in /v1/coverage).
 *
 * Dynamic urgency is computed on every request from the stored priority, today's exploitation data (an optional
 * ExploitationSource: KEV now, EPSS today; the finding's stored factors otherwise) and the age of the finding against
 * a due date per priority. `urgencyOf` is pure; apps/web mirrors it (src/client/urgency.ts) with the same fixtures.
 *
 * Registration: `...reportRoutes({ coverage: deps.coverageStats, targets, exploitation, freshness })`.
 * Every port is optional: without coverage there is no scan history (nothing is marked new), without exploitation the
 * stored factors are used, without freshness the section is empty.
 */
import { applySuppressions } from '@cvecatcher/platform-core';
import { findingGroupKey, type Finding, type FindingWithSuppression, type PriorityTier, type Product, type Target, type TenantContext } from '@cvecatcher/contracts';
import type { FindingAssignee } from '../auth/principal.js';
import { assignedParam, assignmentsOf, collectFindings, matchesAssigned, type AssignedFilter } from '../findings-query.js';
import { HttpError, intParam } from '../http.js';
import type { RequestContext, Route } from '../router.js';
import type { CoverageReader } from './coverage.js';

// ---------------------------------------------------------------- ports

/** Today's exploitation data per advisory id (KEV catalogue, EPSS scores). Missing ids fall back to stored factors. */
export interface ExploitationSource {
  current(advisoryIds: readonly string[]): Promise<ReadonlyMap<string, ExploitationNow>>;
}
export interface ExploitationNow {
  kev: boolean;
  /** When the vulnerability was added to KEV (its due date starts then, never before the finding was first seen). */
  kevSince?: string;
  /** 0..1 */
  epss?: number;
}

/** When each advisory feed was last fetched (feeds sync state). */
export interface FeedFreshnessSource {
  freshness(): Promise<readonly { source: string; fetchedAt: string }[]>;
}

export interface ReportRouteOptions {
  /** detect's PgCoverageStatsStore (as for /v1/coverage): coverage and the scan history per repo. */
  coverage?: Pick<CoverageReader, 'current' | 'trend'>;
  /** Repo names and the repo filter (active targets). */
  targets?: { list(ctx: TenantContext): Promise<Target[]> };
  exploitation?: ExploitationSource;
  freshness?: FeedFreshnessSource;
  /**
   * Days to fix per priority; null = no due date. The workspace's own policy (ApiDeps.duePolicies, Settings) wins;
   * this is the deployment's fallback. Default DEFAULT_DUE_DAYS.
   */
  duePolicy?: DuePolicy;
  /** Feed data older than this is "stale". Default 48. */
  staleAfterHours?: number;
}

// ---------------------------------------------------------------- urgency (pure)

export interface DuePolicy {
  exploited: number;
  critical: number | null;
  high: number | null;
  medium: number | null;
  low: number | null;
}
/** Owner defaults: exploited 2 days, critical 7, high 30, medium 90, low none. Each workspace can set its own. */
export const DEFAULT_DUE_DAYS: DuePolicy = Object.freeze({ exploited: 2, critical: 7, high: 30, medium: 90, low: null });

/** The request workspace's due policy (Settings), else the server option, else DEFAULT_DUE_DAYS. */
export async function duePolicyFor(ctx: Pick<RequestContext, 'deps' | 'tenant'>, fallback?: DuePolicy): Promise<DuePolicy> {
  const stored = ctx.deps.duePolicies ? await ctx.deps.duePolicies.get(ctx.tenant) : null;
  return stored ?? fallback ?? DEFAULT_DUE_DAYS;
}

export const DAY_MS = 86_400_000;
const TIER_RANK: Record<PriorityTier, number> = { critical: 0, high: 1, medium: 2, low: 3 };
export const PRIORITY_TIER_LIST: readonly PriorityTier[] = ['critical', 'high', 'medium', 'low'];

export interface Urgency {
  /** Higher = fix sooner. */
  score: number;
  exploited: boolean;
  epss: number | null;
  /** When the clock started: first seen, or the KEV date when it is later. */
  since: string;
  dueAt: string | null;
  /** Whole days past the due date (0 = not overdue). */
  overdueDays: number;
  /** Whole days until the due date (null when there is none or it has passed). */
  daysLeft: number | null;
}

type UrgencyInput = Pick<Finding, 'id' | 'advisoryId' | 'createdAt' | 'priority'>;

/**
 * urgency = priority score (0..100)
 *         + 100 when exploited now (KEV)            + EPSS today x 50
 *         + up to 20 as the finding ages towards its due date
 *         + 3 per day overdue (at most 100).
 * Exploited findings are due 2 days after the later of first seen and their KEV date; others per priority.
 */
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

/** Most urgent first; ties: more days overdue, higher tier, then id (deterministic). */
export function rankByUrgency<F extends UrgencyInput>(findings: readonly F[], nowMs: number, exploitation: ReadonlyMap<string, ExploitationNow> = new Map(), policy: DuePolicy = DEFAULT_DUE_DAYS): { finding: F; urgency: Urgency }[] {
  return findings
    .map((finding) => ({ finding, urgency: urgencyOf(finding, nowMs, exploitation.get(finding.advisoryId), policy) }))
    .sort((a, b) => b.urgency.score - a.urgency.score || b.urgency.overdueDays - a.urgency.overdueDays || TIER_RANK[a.finding.priority.tier] - TIER_RANK[b.finding.priority.tier] || (a.finding.id < b.finding.id ? -1 : a.finding.id > b.finding.id ? 1 : 0));
}

// ---------------------------------------------------------------- report model (pure)

const CLOSED = new Set(['FIXED', 'NOT_AFFECTED']);
export const isOpenFinding = (f: Pick<Finding, 'state'>): boolean => !CLOSED.has(f.state);

/** Monday 00:00 UTC of the week holding `ms`. */
export function weekStart(ms: number): number {
  const d = new Date(ms);
  const day = (d.getUTCDay() + 6) % 7;
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) - day * DAY_MS;
}

/** When a closed finding left the open list (fixedAt for FIXED, else the last update). */
function closedAt(f: Finding): number | null {
  if (f.state === 'FIXED') return Date.parse(f.fixedAt ?? f.updatedAt);
  if (f.state === 'NOT_AFFECTED') return Date.parse(f.updatedAt);
  return f.fixedAt ? Date.parse(f.fixedAt) : null;
}

export interface ScanTimes {
  lastScanAt: string | null;
  previousScanAt: string | null;
}

/** "New since last scan": first seen after the previous scan of its repo. A repo with one scan marks nothing new. */
export function isNewSinceLastScan(f: Pick<Finding, 'createdAt'>, scans: ScanTimes | undefined): boolean {
  return !!scans?.previousScanAt && Date.parse(f.createdAt) > Date.parse(scans.previousScanAt);
}
export function isFixedSinceLastScan(f: Finding, scans: ScanTimes | undefined): boolean {
  if (f.state !== 'FIXED' || !scans?.previousScanAt) return false;
  const at = closedAt(f);
  return at !== null && at > Date.parse(scans.previousScanAt);
}

export interface TrendWeek {
  weekStart: string;
  opened: number;
  fixed: number;
}

/** Opened (first seen) and fixed per week for the last `weeks` weeks, oldest first, current week last. */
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

/** When a finding went (or will go) overdue while still open; null when it never did. */
export function becameOverdueAt(f: Finding, nowMs: number, exp: ExploitationNow | undefined, policy: DuePolicy): number | null {
  const u = urgencyOf(f, nowMs, exp, policy);
  if (!u.dueAt) return null;
  const due = Date.parse(u.dueAt);
  if (due > nowMs) return null;
  const closed = closedAt(f);
  if (!isOpenFinding(f) && closed !== null && closed <= due) return null;
  return due;
}

/**
 * Consecutive weeks, counting back from the current one, in which no finding went overdue. Capped at `weeks` and at
 * the weeks since the first finding was seen (an empty workspace has no streak to show).
 */
export function overdueStreak(findings: readonly Finding[], nowMs: number, weeks: number, exploitation: ReadonlyMap<string, ExploitationNow>, policy: DuePolicy): number {
  if (!findings.length) return 0;
  const earliest = Math.min(...findings.map((f) => Date.parse(f.createdAt)).filter(Number.isFinite));
  const overdueWeeks = new Set<number>();
  for (const f of findings) {
    const at = becameOverdueAt(f, nowMs, exploitation.get(f.advisoryId), policy);
    if (at !== null) overdueWeeks.add(weekStart(at));
  }
  let streak = 0;
  for (let w = weekStart(nowMs); streak < weeks && w + 7 * DAY_MS > earliest; w -= 7 * DAY_MS) {
    if (overdueWeeks.has(w)) break;
    streak++;
  }
  return streak;
}

export interface UpgradeView {
  packageName: string;
  ecosystem: string;
  from: string[];
  to: string;
  bump: 'patch' | 'minor' | 'major';
  withinConstraint: boolean;
  fixes: number;
  kev: boolean;
  findingIds: string[];
  repos: string[];
  prUrl?: string;
}

const BUMP_RANK = { patch: 0, minor: 1, major: 2 } as const;

/**
 * One finding per Findings row (groupFindings): the row's lead, first seen when the row was. A row counts as open
 * while any of its files is open, and as fixed once all are.
 */
export function rowsOf<F extends Finding>(findings: readonly F[]): F[] {
  return groupFindings(findings).map((g) => ({ ...g.lead, createdAt: g.createdAt }));
}

/** Open findings with a fix, grouped by the upgrade that removes them; easiest first (as the web report). */
export function upgradesOf(open: readonly Finding[], withPrs: boolean, exploitation: ReadonlyMap<string, ExploitationNow> = new Map()): UpgradeView[] {
  const groups = new Map<string, UpgradeView & { top: number; rows: Set<string> }>();
  for (const f of open) {
    if (!f.fix) continue;
    const eco = String(f.asset.ecosystem ?? '');
    const key = `${eco}\u0000${f.asset.name}\u0000${f.fix.targetVersion}`;
    let g = groups.get(key);
    if (!g) {
      g = { packageName: f.asset.name, ecosystem: eco, from: [], to: f.fix.targetVersion, bump: f.fix.bump, withinConstraint: true, fixes: 0, kev: false, findingIds: [], repos: [], top: 3, rows: new Set() };
      groups.set(key, g);
    }
    // `fixes` counts Findings rows (the same advisory in several files of one version is one), findingIds every file.
    g.rows.add(findingGroupKey(f));
    g.fixes = g.rows.size;
    g.findingIds.push(f.id);
    if (!g.from.includes(f.asset.version)) g.from.push(f.asset.version);
    if (!g.repos.includes(f.targetRef)) g.repos.push(f.targetRef);
    if (BUMP_RANK[f.fix.bump] > BUMP_RANK[g.bump]) g.bump = f.fix.bump;
    g.withinConstraint &&= f.fix.withinConstraint;
    g.kev ||= exploitation.get(f.advisoryId)?.kev ?? f.priority.factors.kev === true;
    g.top = Math.min(g.top, TIER_RANK[f.priority.tier]);
    const url = withPrs && f.remediation?.kind === 'pr' ? safeHttpUrl(f.remediation.url) : undefined;
    if (url && !g.prUrl) g.prUrl = url;
  }
  return [...groups.values()]
    .sort((a, b) => Number(b.withinConstraint) - Number(a.withinConstraint) || BUMP_RANK[a.bump] - BUMP_RANK[b.bump] || Number(b.kev) - Number(a.kev) || a.top - b.top || b.fixes - a.fixes || (a.packageName < b.packageName ? -1 : a.packageName > b.packageName ? 1 : 0))
    .map(({ top: _t, rows: _r, ...g }) => ({ ...g, from: g.from.sort(), repos: g.repos.sort(), findingIds: g.findingIds.sort() }));
}

function safeHttpUrl(u: string | undefined): string | undefined {
  if (!u) return undefined;
  try {
    const url = new URL(u);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : undefined;
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------- loading

const TARGET_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,199}$/;
export const DEFAULT_TREND_WEEKS = 12;
export const MAX_TREND_WEEKS = 52;
export const FIX_FIRST_LIMIT = 10;
export const TOP_UPGRADES_LIMIT = 8;
export const FIXED_LIST_LIMIT = 50;

interface Loaded {
  repo: { targetId: string; ref: string } | null;
  findings: FindingWithSuppression[];
  scans: Map<string, ScanTimes>;
  refs: Map<string, string>;
  exploitation: ReadonlyMap<string, ExploitationNow>;
  held: Set<Product>;
  tenantWide: boolean;
}

async function heldProducts(ctx: RequestContext): Promise<Set<Product>> {
  const held = new Set<Product>();
  for (const p of ['watch', 'fix'] as const) if (await ctx.deps.entitlements.has(ctx.tenant.tenantId, p, ctx.now())) held.add(p);
  return held;
}

async function load(ctx: RequestContext, opts: ReportRouteOptions): Promise<Loaded> {
  const repoParam = ctx.url.searchParams.get('repo');
  if (repoParam !== null && !TARGET_ID_RE.test(repoParam)) throw new HttpError(400, 'repo is invalid');
  const tenantWide = ctx.principal.findingScope.kind === 'tenant';
  const [all, targets, history] = await Promise.all([
    collectFindings(ctx.deps.findings, ctx.tenant, ctx.principal.findingScope),
    opts.targets ? opts.targets.list(ctx.tenant) : Promise.resolve([] as Target[]),
    // Scan history is tenant-wide data: team-scoped principals get none (nothing is marked new for them).
    opts.coverage && tenantWide ? opts.coverage.trend(ctx.tenant, { limit: 2, ...(repoParam ? { targetId: repoParam } : {}) }) : Promise.resolve([]),
  ]);
  const refs = new Map<string, string>();
  for (const t of targets) if (t.tenantId === ctx.tenant.tenantId && t.active !== false) refs.set(t.id, t.ref);
  for (const f of all) if (!refs.has(f.asset.location.targetId)) refs.set(f.asset.location.targetId, f.targetRef);
  let findings: Finding[] = all;
  let repo: Loaded['repo'] = null;
  if (repoParam !== null) {
    findings = all.filter((f) => f.asset.location.targetId === repoParam);
    const known = refs.get(repoParam);
    // No existence oracle: a repo the caller cannot see answers like one that does not exist.
    if (known === undefined) throw new HttpError(404, 'repo not found');
    repo = { targetId: repoParam, ref: known };
  }
  const scans = new Map<string, ScanTimes>();
  const byTarget = new Map<string, string[]>();
  for (const p of history) byTarget.set(p.targetId, [...(byTarget.get(p.targetId) ?? []), p.recordedAt]);
  for (const [t, times] of byTarget) {
    const sorted = times.sort();
    scans.set(t, { lastScanAt: sorted.at(-1) ?? null, previousScanAt: sorted.length > 1 ? sorted.at(-2)! : null });
  }
  const withTriage = ctx.deps.triage ? await applySuppressions(ctx.deps.triage, ctx.tenant, findings, ctx.now(), 'flag') : findings;
  const advisoryIds = [...new Set(withTriage.filter(isOpenFinding).map((f) => f.advisoryId))].sort();
  let exploitation: ReadonlyMap<string, ExploitationNow> = new Map();
  if (opts.exploitation && advisoryIds.length) {
    try {
      exploitation = await opts.exploitation.current(advisoryIds);
    } catch (e) {
      // Stored factors are a safe fallback: the report still renders, ranked by what we knew at match time.
      ctx.logger.warn('exploitation source unavailable; using stored factors', { error: e instanceof Error ? e.name : 'unknown' });
    }
  }
  return { repo, findings: withTriage, scans, refs, exploitation, held: await heldProducts(ctx), tenantWide };
}

// ---------------------------------------------------------------- views

const ratio = (checked: number, total: number) => (total > 0 ? Math.round((checked / total) * 10_000) / 10_000 : 1);

async function summary(ctx: RequestContext, opts: ReportRouteOptions) {
  const d = await load(ctx, opts);
  const nowMs = Date.parse(ctx.now());
  const policy = await duePolicyFor(ctx, opts.duePolicy);
  const staleAfterHours = opts.staleAfterHours ?? 48;
  // Every number counts Findings rows (advisory + package version + repo), not files.
  const rows = rowsOf(d.findings);
  const open = rows.filter((f) => isOpenFinding(f) && !f.suppression);
  const ranked = rankByUrgency(open, nowMs, d.exploitation, policy);
  const byPriority = Object.fromEntries(PRIORITY_TIER_LIST.map((t) => [t, open.filter((f) => f.priority.tier === t).length])) as Record<PriorityTier, number>;

  // Coverage and gaps (tenant-wide principals only).
  let coverage: { total: number; checked: number; ratio: number; byEcosystem: { key: string; total: number; checked: number; ratio: number }[] } | null = null;
  const gaps: { targetId: string; ref: string; kind: string; ecosystem: string | null; basename: string | null; entries: number; components: number }[] = [];
  if (opts.coverage && d.tenantWide) {
    const current = await opts.coverage.current(ctx.tenant, d.repo ? { targetId: d.repo.targetId } : {});
    const eco = new Map<string, { total: number; checked: number }>();
    let total = 0, checked = 0;
    for (const s of current) {
      total += s.total;
      checked += s.checked;
      for (const e of s.byEcosystem) {
        const x = eco.get(e.key) ?? { total: 0, checked: 0 };
        eco.set(e.key, { total: x.total + e.total, checked: x.checked + e.checked });
      }
      for (const g of s.gaps) gaps.push({ targetId: s.targetId, ref: d.refs.get(s.targetId) ?? s.targetId, ...g });
      if (!d.scans.has(s.targetId)) d.scans.set(s.targetId, { lastScanAt: s.recordedAt, previousScanAt: null });
    }
    coverage = current.length
      ? { total, checked, ratio: ratio(checked, total), byEcosystem: [...eco].sort(([a], [b]) => (a < b ? -1 : 1)).map(([key, v]) => ({ key, ...v, ratio: ratio(v.checked, v.total) })) }
      : null;
  }
  const notChecked = gaps.reduce((n, g) => n + g.components, 0);

  const freshness: { source: string; fetchedAt: string; ageHours: number; stale: boolean }[] = [];
  if (opts.freshness) {
    try {
      for (const s of await opts.freshness.freshness()) {
        const age = Math.max(0, Math.floor((nowMs - Date.parse(s.fetchedAt)) / 3_600_000));
        freshness.push({ source: s.source, fetchedAt: s.fetchedAt, ageHours: age, stale: age >= staleAfterHours });
      }
    } catch (e) {
      ctx.logger.warn('feed freshness unavailable', { error: e instanceof Error ? e.name : 'unknown' });
    }
    freshness.sort((a, b) => (a.source < b.source ? -1 : 1));
  }

  const scansOf = (f: Finding) => d.scans.get(f.asset.location.targetId);
  const newSinceLastScan = open.filter((f) => isNewSinceLastScan(f, scansOf(f))).length;
  const fixedSince = rows.filter((f) => isFixedSinceLastScan(f, scansOf(f)));
  const weekAgo = weekStart(nowMs);
  const fixedThisWeek = rows.filter((f) => f.state === 'FIXED' && (closedAt(f) ?? 0) >= weekAgo).length;
  const exploitedAll = rows.filter((f) => !f.suppression && (d.exploitation.get(f.advisoryId)?.kev ?? f.priority.factors.kev === true));
  const exploitedOpen = exploitedAll.filter(isOpenFinding).length;

  const repoIds = d.repo ? [d.repo.targetId] : [...new Set([...d.refs.keys(), ...d.scans.keys()])].sort();
  return {
    generatedAt: ctx.now(),
    scope: d.repo ? { kind: 'repo' as const, ...d.repo } : { kind: 'workspace' as const },
    tiles: { open: open.length, exploited: exploitedOpen, withFix: open.filter((f) => !!f.fix).length, coverage: coverage?.ratio ?? null, notChecked },
    byPriority,
    suppressed: rows.filter((f) => isOpenFinding(f) && !!f.suppression).length,
    coverage,
    gaps,
    freshness,
    staleAfterHours,
    topUpgrades: upgradesOf(d.findings.filter((f) => isOpenFinding(f) && !f.suppression), true, d.exploitation).slice(0, TOP_UPGRADES_LIMIT),
    locked: [] as Product[],
    repos: repoIds.map((targetId) => ({ targetId, ref: d.refs.get(targetId) ?? targetId, ...(d.scans.get(targetId) ?? { lastScanAt: null, previousScanAt: null }) })),
    changes: {
      newSinceLastScan,
      fixedSinceLastScan: fixedSince.length,
      fixed: fixedSince
        .sort((a, b) => (closedAt(b) ?? 0) - (closedAt(a) ?? 0) || (a.id < b.id ? -1 : 1))
        .slice(0, FIXED_LIST_LIMIT)
        .map((f) => ({ findingId: f.id, advisoryId: f.advisoryId, packageName: f.asset.name, version: f.asset.version, targetRef: f.targetRef, tier: f.priority.tier, fixedAt: new Date(closedAt(f)!).toISOString() })),
    },
    fixFirst: ranked.slice(0, FIX_FIRST_LIMIT).map(({ finding: f, urgency }) => ({
      findingId: f.id,
      advisoryId: f.advisoryId,
      packageName: f.asset.name,
      version: f.asset.version,
      targetRef: f.targetRef,
      tier: f.priority.tier,
      firstSeenAt: f.createdAt,
      isNew: isNewSinceLastScan(f, scansOf(f)),
      ...(f.fix ? { fixVersion: f.fix.targetVersion } : {}),
      urgency,
    })),
    exploitation: Object.fromEntries([...d.exploitation].filter(([id]) => open.some((f) => f.advisoryId === id))),
    goals: { exploitedOpen, exploitedTotal: exploitedAll.length, fixedThisWeek, overdue: ranked.filter((r) => r.urgency.overdueDays > 0).length },
    duePolicy: policy,
  };
}

async function trend(ctx: RequestContext, opts: ReportRouteOptions) {
  const weeks = intParam(ctx.url, 'weeks', DEFAULT_TREND_WEEKS, 1, MAX_TREND_WEEKS);
  const d = await load(ctx, opts);
  const nowMs = Date.parse(ctx.now());
  const policy = await duePolicyFor(ctx, opts.duePolicy);
  const findings = rowsOf(d.findings).filter((f) => !f.suppression);
  return {
    generatedAt: ctx.now(),
    scope: d.repo ? { kind: 'repo' as const, ...d.repo } : { kind: 'workspace' as const },
    weeks: weeklyTrend(findings, nowMs, weeks),
    streakWeeks: overdueStreak(findings, nowMs, weeks, d.exploitation, policy),
  };
}

// ---------------------------------------------------------------- audit export

export const EXPORT_COLUMNS = [
  'findingId', 'advisoryId', 'aliases', 'repository', 'package', 'version', 'ecosystem', 'manifestPath', 'priority', 'score', 'exploited', 'epss',
  'state', 'suppression', 'fixVersion', 'firstSeenAt', 'fixedAt', 'updatedAt', 'team', 'dueAt', 'overdueDays',
] as const;
export type ExportRow = Record<(typeof EXPORT_COLUMNS)[number], string | number | boolean | null>;

/** One row per finding. No people (the assignee is a personal ref and is left out), no source code. */
export function exportRow(f: FindingWithSuppression, nowMs: number, exp: ExploitationNow | undefined, policy: DuePolicy): ExportRow {
  const open = isOpenFinding(f);
  const u = urgencyOf(f, nowMs, exp, policy);
  return {
    findingId: f.id,
    advisoryId: f.advisoryId,
    aliases: [...f.aliases].sort().join(' '),
    repository: f.targetRef,
    package: f.asset.name,
    version: f.asset.version,
    ecosystem: f.asset.ecosystem ?? null,
    manifestPath: f.asset.location.manifestPath ?? null,
    priority: f.priority.tier,
    score: f.priority.score,
    exploited: u.exploited,
    epss: u.epss,
    state: f.state,
    suppression: f.suppression ? f.suppression.kind : null,
    fixVersion: f.fix ? f.fix.targetVersion : null,
    firstSeenAt: f.createdAt,
    fixedAt: f.state === 'FIXED' ? new Date(closedAt(f)!).toISOString() : null,
    updatedAt: f.updatedAt,
    team: f.owner.teamId,
    dueAt: open ? u.dueAt : null,
    overdueDays: open ? u.overdueDays : 0,
  };
}

/** RFC 4180 CSV; cells that a spreadsheet would run as a formula (= + - @, tab, CR) are prefixed with '. */
export function toCsv<C extends string>(rows: readonly Record<C, string | number | boolean | null>[], columns: readonly C[] = EXPORT_COLUMNS as unknown as readonly C[]): string {
  const cell = (v: string | number | boolean | null) => {
    let s = v === null ? '' : String(v);
    if (typeof v === 'string' && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return [columns.join(','), ...rows.map((r) => columns.map((c) => cell(r[c])).join(','))].join('\r\n') + '\r\n';
}

// ---------------------------------------------------------------- Findings page download (grouped rows)

/** The Findings page's filters (apps/web findingsTable applyFilters), applied per finding before grouping. */
export interface FindingsViewFilter {
  priority?: PriorityTier;
  /** Repository ref as the page shows it (owner/name), not the target id. */
  ref?: string;
  team?: string;
  fix?: 'yes' | 'no';
  /** Default 'hide' (as the page). */
  suppressed?: 'hide' | 'include' | 'only';
  /** "Assigned to" (me is resolved to the caller's personal ref by the route). */
  assigned?: AssignedFilter;
}

export function findingsViewFilter(url: URL): FindingsViewFilter {
  const out: FindingsViewFilter = {};
  const one = <T extends string>(key: string, allowed: readonly T[] | null, max = 200): T | undefined => {
    const v = url.searchParams.get(key);
    if (v === null || v === '') return undefined;
    if (v.length > max || (allowed && !allowed.includes(v as T))) throw new HttpError(400, `${key} is invalid`);
    return v as T;
  };
  const priority = one<PriorityTier>('priority', PRIORITY_TIER_LIST);
  const ref = one<string>('ref', null);
  const team = one<string>('team', null, 128);
  const fix = one<'yes' | 'no'>('fix', ['yes', 'no']);
  const suppressed = one<'hide' | 'include' | 'only'>('suppressed', ['hide', 'include', 'only']);
  if (priority) out.priority = priority;
  if (ref) out.ref = ref;
  if (team) out.team = team;
  if (fix) out.fix = fix;
  if (suppressed) out.suppressed = suppressed;
  return out;
}

export function matchesView(f: FindingWithSuppression, q: FindingsViewFilter, a?: FindingAssignee): boolean {
  const mode = q.suppressed ?? 'hide';
  return (
    (!q.priority || f.priority.tier === q.priority) &&
    (!q.ref || f.targetRef === q.ref) &&
    (!q.team || f.owner.teamId === q.team || a?.teamId === q.team) &&
    matchesAssigned(a, q.assigned) &&
    (!q.fix || (q.fix === 'yes' ? !!f.fix : !f.fix)) &&
    (mode === 'include' || (mode === 'only' ? !!f.suppression : !f.suppression))
  );
}

export interface FindingGroup<F extends Finding = FindingWithSuppression> {
  key: string;
  /** The finding the row shows: open before closed, then highest priority score, then id (apps/web model.ts groupLead). */
  lead: F;
  findings: F[];
  /** Manifest paths, sorted, without duplicates. */
  files: string[];
  /** First seen: the earliest createdAt of the group. */
  createdAt: string;
  /** Last changed: the latest updatedAt of the group. */
  updatedAt: string;
}

/** One Findings row per advisory + package version + repository (contracts findingGroupKey). */
export function groupFindings<F extends Finding>(findings: readonly F[]): FindingGroup<F>[] {
  const byKey = new Map<string, F[]>();
  for (const f of findings) {
    const k = findingGroupKey(f);
    const list = byKey.get(k);
    if (list) list.push(f);
    else byKey.set(k, [f]);
  }
  const lead = (a: F, b: F) => Number(isOpenFinding(b)) - Number(isOpenFinding(a)) || b.priority.score - a.priority.score || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  return [...byKey].map(([key, list]) => {
    const sorted = [...list].sort(lead);
    return {
      key,
      lead: sorted[0]!,
      findings: sorted,
      files: [...new Set(list.map((f) => f.asset.location.manifestPath ?? '').filter(Boolean))].sort(),
      createdAt: list.map((f) => f.createdAt).sort()[0]!,
      updatedAt: list.map((f) => f.updatedAt).sort().at(-1)!,
    };
  });
}

export const FINDINGS_VIEW_COLUMNS = [
  'advisoryId', 'aliases', 'repository', 'package', 'version', 'ecosystem', 'files', 'fileCount', 'status', 'suppression', 'priority', 'score',
  'exploited', 'epss', 'fixVersion', 'added', 'updated', 'teams', 'assignedTeam', 'assignedPerson', 'dueAt', 'overdueDays', 'findingIds',
] as const;
export type FindingsViewRow = Record<(typeof FINDINGS_VIEW_COLUMNS)[number], string | number | boolean | null>;

/** One line per group: the lead's facts, the files joined with "; ", Added = first seen, Updated = last changed. */
/** Who a row is assigned to, as the download shows it: the team id, the person's name (or pseudonymous id). */
export interface RowAssignee { team: string | null; person: string | null }

export function findingsViewRow(g: FindingGroup, nowMs: number, exp: ExploitationNow | undefined, policy: DuePolicy, assignee: RowAssignee = { team: null, person: null }): FindingsViewRow {
  const f = g.lead;
  const u = urgencyOf({ ...f, createdAt: g.createdAt }, nowMs, exp, policy);
  const open = isOpenFinding(f);
  return {
    advisoryId: f.advisoryId,
    aliases: [...f.aliases].sort().join(' '),
    repository: f.targetRef,
    package: f.asset.name,
    version: f.asset.version,
    ecosystem: f.asset.ecosystem ?? null,
    files: g.files.join('; '),
    fileCount: g.files.length,
    status: f.state,
    suppression: f.suppression ? f.suppression.kind : null,
    priority: f.priority.tier,
    score: f.priority.score,
    exploited: u.exploited,
    epss: u.epss,
    fixVersion: f.fix ? f.fix.targetVersion : null,
    added: g.createdAt,
    updated: g.updatedAt,
    teams: [...new Set(g.findings.map((x) => x.owner.teamId))].sort().join(' '),
    assignedTeam: assignee.team,
    assignedPerson: assignee.person,
    dueAt: open ? u.dueAt : null,
    overdueDays: open ? u.overdueDays : 0,
    findingIds: g.findings.map((x) => x.id).sort().join(' '),
  };
}

/** Same order as the page: known-exploited first, then priority score, then advisory and repository. */
function viewOrder(exploitation: ReadonlyMap<string, ExploitationNow>) {
  const kev = (f: Finding) => (exploitation.get(f.advisoryId)?.kev ?? f.priority.factors.kev === true) ? 1 : 0;
  return (a: FindingGroup, b: FindingGroup) =>
    kev(b.lead) - kev(a.lead) || b.lead.priority.score - a.lead.priority.score || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
}

async function exportFindingsView(ctx: RequestContext, opts: ReportRouteOptions) {
  const format = ctx.url.searchParams.get('format') ?? 'csv';
  if (format !== 'json' && format !== 'csv') throw new HttpError(400, 'format must be json or csv');
  const assigned = await assignedParam(ctx, ctx.url.searchParams.get('assigned'));
  const filter: FindingsViewFilter = { ...findingsViewFilter(ctx.url), ...(assigned ? { assigned } : {}) };
  const d = await load(ctx, opts);
  const nowMs = Date.parse(ctx.now());
  const policy = await duePolicyFor(ctx, opts.duePolicy);
  const asg = await assignmentsOf(ctx.principal.findingScope, d.findings);
  const names = [...asg.values()].some((a) => a.userId !== undefined) && ctx.deps.people ? await ctx.deps.people.names(ctx.tenant) : new Map<string, string>();
  const teamNames = new Map((await ctx.deps.teams.list(ctx.tenant)).map((t) => [t.id, t.name]));
  const assigneeOf = (g: FindingGroup): RowAssignee => {
    const a = asg.get(g.lead.id);
    return { team: a?.teamId !== undefined ? (teamNames.get(a.teamId) ?? a.teamId) : null, person: a?.userId !== undefined ? (names.get(a.userId) ?? a.userId) : null };
  };
  const groups = groupFindings(d.findings.filter((f) => matchesView(f, filter, asg.get(f.id)))).sort(viewOrder(d.exploitation));
  const rows = groups.map((g) => findingsViewRow(g, nowMs, d.exploitation.get(g.lead.advisoryId), policy, assigneeOf(g)));
  await ctx.audit('report.exported', { type: d.repo ? 'target' : 'workspace', id: d.repo?.targetId ?? ctx.tenant.tenantId }, { format, rows: rows.length, view: 'groups' });
  const name = `cvecatcher-findings-${ctx.now().slice(0, 10)}`;
  if (format === 'csv') {
    return { text: toCsv(rows, FINDINGS_VIEW_COLUMNS), contentType: 'text/csv; charset=utf-8', headers: { 'Content-Disposition': `attachment; filename="${name}.csv"` } };
  }
  return { json: { generatedAt: ctx.now(), columns: FINDINGS_VIEW_COLUMNS, filter, rows }, headers: { 'Content-Disposition': `attachment; filename="${name}.json"` } };
}

async function exportReport(ctx: RequestContext, opts: ReportRouteOptions) {
  // Pricing 2026-12-02: audit export is a Team feature (403 plan_upgrade_required on Free).
  const view = ctx.url.searchParams.get('view');
  if (view === 'groups') return exportFindingsView(ctx, opts);
  if (view !== null && view !== 'findings') throw new HttpError(400, 'view must be findings or groups');
  const format = ctx.url.searchParams.get('format') ?? 'json';
  if (format !== 'json' && format !== 'csv') throw new HttpError(400, 'format must be json or csv');
  const d = await load(ctx, opts);
  const nowMs = Date.parse(ctx.now());
  const policy = await duePolicyFor(ctx, opts.duePolicy);
  const rows = [...d.findings]
    .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    .map((f) => exportRow(f, nowMs, d.exploitation.get(f.advisoryId), policy));
  await ctx.audit('report.exported', { type: d.repo ? 'target' : 'workspace', id: d.repo?.targetId ?? ctx.tenant.tenantId }, { format, rows: rows.length });
  const scope = d.repo ? { kind: 'repo' as const, ...d.repo } : { kind: 'workspace' as const };
  const stamp = ctx.now().slice(0, 10);
  const name = `cvecatcher-audit-${d.repo ? d.repo.ref.replace(/[^A-Za-z0-9._-]+/g, '-') : 'workspace'}-${stamp}`;
  if (format === 'csv') {
    return { text: toCsv(rows), contentType: 'text/csv; charset=utf-8', headers: { 'Content-Disposition': `attachment; filename="${name}.csv"` } };
  }
  return {
    json: { generatedAt: ctx.now(), scope, columns: EXPORT_COLUMNS, duePolicy: policy, rows },
    headers: { 'Content-Disposition': `attachment; filename="${name}.json"` },
  };
}

export function reportRoutes(opts: ReportRouteOptions = {}): Route[] {
  return [
    { method: 'GET', path: '/v1/reports/summary', permission: 'findings.read', handler: async (ctx) => ({ json: await summary(ctx, opts) }) },
    { method: 'GET', path: '/v1/reports/trend', permission: 'findings.read', handler: async (ctx) => ({ json: await trend(ctx, opts) }) },
    { method: 'GET', path: '/v1/reports/export', permission: 'findings.read', handler: (ctx) => exportReport(ctx, opts) },
  ];
}
