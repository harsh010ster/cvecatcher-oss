/**
 * Cross-workspace insights for cvecatcher operators. Every number is an aggregate; a cell computed from fewer than
 * `minWorkspaces` (never below 3) distinct workspaces is suppressed (null), and no output ever carries a workspace id,
 * actor, repo, package or file name. Comments are reduced to theme counts; their text never leaves the database.
 */
import type { ProductEvent, ProductEventName, TenantId, UsageKind } from '@cvecatcher/contracts';
import type { TelemetryFeedbackEntry as FeedbackEntry } from './feedback.js';
import { lastDays, type DayRange, type PlatformUsage } from '@cvecatcher/platform-core';
import { FEEDBACK_REASONS, FUNNEL_STEPS, HUMAN_EVENTS, SCAN_FAILURE_REASONS } from './schema.js';
import type { TelemetryStore } from './store.js';
import { isoWeek, lastWeeks } from './weeks.js';

export const MIN_WORKSPACES_PER_CELL = 3;
export const DEFAULT_INSIGHTS_WEEKS = 12;
export const MAX_INSIGHTS_WEEKS = 26;

/** null = suppressed (fewer than minWorkspaces distinct workspaces behind it). */
export type Cell = number | null;

// ------------------------------------------------------------------------------------------------ inputs

/** The coverage-gap aggregate apps/api already serves at /v1/admin/coverage-gaps (detect's platformGaps). */
export interface PlatformGapLike {
  kind: string;
  ecosystem: string | null;
  basename: string | null;
  tenants: number;
  targets: number;
  entries: number;
  components: number;
}

/** Advisories people marked not-affected (finding_suppressions), aggregated by the owner of that table. */
export interface NotAffectedLike {
  advisoryId: string;
  ecosystem: string | null;
  workspaces: number;
  findings: number;
}

export interface CostConfig {
  /** Monthly price of the server(s) running the hosted product (owner's input, config). */
  serverMonthlyPrice: number;
  currency?: string;
  /** Optional unit prices for metered usage (third-party APIs, egress, AI, email, storage). Missing = 0. */
  unitPrices?: {
    perCpuSecond?: number;
    perHttpRequest?: number;
    perGbFetched?: number;
    perAiToken?: number;
    perTemporalAction?: number;
    perEmail?: number;
    perGbMonthStored?: number;
  };
}

export interface InsightsInputs {
  events: readonly ProductEvent[];
  feedback: readonly FeedbackEntry[];
  coverageGaps?: readonly PlatformGapLike[];
  notAffected?: readonly NotAffectedLike[];
  /** WP-78 Meter aggregates for the cost window (PgUsageRepository.platformUsage). */
  usage?: PlatformUsage;
  /** Active repo targets across workspaces (count only). */
  repos?: number;
  /** Bytes stored for tenants (SBOMs, findings, events), count only. */
  storageBytes?: number;
  /** Emails sent in the cost window. */
  emailsSent?: number;
}

export interface InsightsOptions {
  now: string;
  weeks?: number;
  /** Raised, never lowered, below MIN_WORKSPACES_PER_CELL. */
  minWorkspaces?: number;
  cost?: CostConfig;
}

// ------------------------------------------------------------------------------------------------ output

export interface InsightsReport {
  generatedAt: string;
  window: { from: string; to: string; weeks: number };
  minWorkspaces: number;
  /** How many cells were withheld for having fewer than minWorkspaces workspaces. */
  suppressedCells: number;
  funnel: {
    cohort: Cell;
    steps: { step: ProductEventName; workspaces: Cell; rate: Cell }[];
    timeToFirstReport: { workspaces: Cell; p50Hours: Cell; p90Hours: Cell };
  };
  activity: { weeks: { week: string; activeWorkspaces: Cell }[] };
  retention: { cohorts: { week: string; size: Cell; retained: Cell[] }[] };
  scanHealth: {
    scans: Cell;
    failed: Cell;
    failureRate: Cell;
    failureReasons: { reason: string; scans: Cell }[];
    byEcosystem: { ecosystem: string; scans: Cell; failureRate: Cell; p50Ms: Cell; p95Ms: Cell; components: Cell; gapRate: Cell }[];
    coverageGaps: { kind: string; ecosystem: string | null; basename: string | null; workspaces: number; components: number }[];
  };
  quality: {
    falsePositiveCandidates: { advisoryId: string; ecosystem: string | null; reports: number; workspaces: number; notAffected: number; reasons: Partial<Record<(typeof FEEDBACK_REASONS)[number], number>> }[];
    fixPrs: { ecosystem: string; opened: Cell; merged: Cell; failedCi: Cell; mergeRate: Cell; ciFailureRate: Cell }[];
  };
  feedback: {
    thumbsUp: Cell;
    thumbsDown: Cell;
    reasons: { reason: string; reports: Cell }[];
    comments: Cell;
    themes: { theme: string; mentions: number; workspaces: number }[];
  };
  /**
   * Feature requests and problem reports. Counts, themes and keywords from a fixed vocabulary only; the text
   * itself never leaves the database. Keywords and themes need >= minWorkspaces workspaces each.
   */
  suggestions: {
    total: Cell;
    features: Cell;
    problems: Cell;
    themes: { theme: string; mentions: number; workspaces: number }[];
    keywords: { keyword: string; topic: 'feature' | 'problem' | 'both'; mentions: number; workspaces: number }[];
  };
  cost: CostReport | null;
}

export interface CostReport {
  currency: string;
  range: DayRange;
  days: number;
  activeWorkspaces: Cell;
  scans: Cell;
  repos: Cell;
  totals: {
    computeSeconds: number; httpRequests: number; registryCalls: number; advisoryCalls: number; gbFetched: number;
    aiTokens: number; temporalActions: number; emailsSent: number | null; storageGb: number | null;
  };
  perScan: { computeSeconds: Cell; registryCalls: Cell; advisoryCalls: Cell };
  /** Monthly cost (server share + metered) per active workspace and per repo. */
  monthly: { total: number; server: number; metered: number; perActiveWorkspace: Cell; perRepo: Cell };
  /** Spread of metered monthly cost across workspaces. */
  perWorkspaceMetered: { p50: Cell; p95: Cell };
}

// ------------------------------------------------------------------------------------------------ helpers

const round = (v: number, d = 4) => Math.round(v * 10 ** d) / 10 ** d;
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export function quantile(sorted: readonly number[], q: number): number {
  if (!sorted.length) return 0;
  const i = Math.min(sorted.length - 1, Math.max(0, Math.ceil(q * sorted.length) - 1));
  return sorted[i]!;
}

/** Small-cell suppression shared by every section. */
export class Suppressor {
  suppressed = 0;
  constructor(readonly min: number) {}
  /** A count over `workspaces` distinct workspaces: 0 is safe to show, 1..min-1 is withheld. */
  cell(value: number, workspaces: number): Cell {
    if (workspaces === 0) return 0;
    if (workspaces < this.min) {
      this.suppressed++;
      return null;
    }
    return value;
  }
  ratio(num: number, den: number, workspaces: number, d = 4): Cell {
    if (den === 0) return null;
    return this.cell(round(num / den, d), workspaces);
  }
}

const THEMES: readonly (readonly [string, RegExp])[] = [
  ['false positives / noise', /false.?positive|noise|noisy|not relevant|irrelevant|wrong|not (?:used|affected)/i],
  ['speed', /slow|takes? (?:too )?long|waiting|timeout|fast(?:er)?/i],
  ['setup and sign-in', /set ?up|connect|install|onboard|sign.?(?:in|up)|log.?in|permission/i],
  ['fix PRs', /\bfix(?:es|ed)?\b|pull request|\bprs?\b|upgrade|bump/i],
  ['email and notifications', /e-?mail|digest|notif|spam|unsubscribe/i],
  ['coverage', /missing|unsupported|not (?:detected|found|scanned)|didn.?t (?:find|detect)|support for|lockfile|monorepo/i],
  ['pricing', /pric|cost|expensive|cheap|pay|plan/i],
  ['usability', /confus|unclear|hard to|can.?t find|where is|ui\b|ux\b|design/i],
  ['praise', /love|great|awesome|thanks?|helpful|useful|nice|good/i],
];

export function commentThemes(text: string): string[] {
  return THEMES.filter(([, re]) => re.test(text)).map(([t]) => t);
}

/**
 * The keyword vocabulary for suggestions. A keyword is reported only by its label here, so free text (names,
 * repo names, anything personal) can never come out of it, whatever people type.
 */
export const SUGGESTION_KEYWORDS: readonly (readonly [string, RegExp])[] = [
  ['gitlab', /git ?lab/i],
  ['bitbucket', /bit ?bucket/i],
  ['azure devops', /azure|\bado\b/i],
  ['gitea / forgejo', /gitea|forgejo/i],
  ['jira', /\bjira\b/i],
  ['slack', /\bslack\b/i],
  ['microsoft teams', /\bms ?teams\b|microsoft teams/i],
  ['sso / saml', /\bsso\b|\bsaml\b|single sign/i],
  ['api', /\bapi\b|webhook/i],
  ['cli', /\bcli\b|command.?line/i],
  ['ci integration', /github actions?|\bci\b|pipeline|pre-?commit/i],
  ['export', /export|\bcsv\b|\bpdf\b|download/i],
  ['sbom', /\bsbom|cyclone ?dx|spdx/i],
  ['vex', /\bvex\b/i],
  ['licenses', /licen[cs]e/i],
  ['secrets scanning', /secret|credential|leak/i],
  ['containers', /docker|container|image|kubernetes|\bk8s\b|helm/i],
  ['monorepo', /mono ?repo|(?:pnpm|yarn|npm|cargo|go) workspaces?|turbo ?repo|\bnx\b/i],
  ['private registry', /private (?:registry|package|feed)|artifactory|nexus|verdaccio/i],
  ['auto-fix', /auto.?(?:fix|merge)|fix prs?|pull request/i],
  ['notifications', /notif|e-?mail|digest|alert/i],
  ['reports and dashboard', /dashboard|chart|trend|\breports? (?:page|view)|weekly report/i],
  ['roles and teams', /\broles?\b|permission|rbac|(?<!ms |microsoft )\bteams?\b/i],
  ['dark mode', /dark (?:mode|theme)/i],
  ['npm', /\bnpm\b|\byarn\b|\bpnpm\b|node/i],
  ['python', /python|\bpypi\b|\bpip\b|poetry|\buv\b/i],
  ['java', /\bjava\b|maven|gradle|kotlin/i],
  ['go', /\bgolang\b|\bgo mod|\bgo\b(?= (?:modules?|projects?|support))/i],
  ['rust', /\brust\b|cargo|crates/i],
  ['ruby', /\bruby\b|rubygems|bundler|\bgems?\b/i],
  ['.net', /\.net\b|nuget|c#|dotnet/i],
  ['php', /\bphp\b|composer/i],
];

export function suggestionKeywords(text: string): string[] {
  return SUGGESTION_KEYWORDS.filter(([, re]) => re.test(text)).map(([k]) => k);
}

type Bucket = { n: number; ws: Set<TenantId> };
const bucket = (): Bucket => ({ n: 0, ws: new Set() });
function add(map: Map<string, Bucket>, key: string, tenant: TenantId, n = 1): void {
  let b = map.get(key);
  if (!b) map.set(key, (b = bucket()));
  b.n += n;
  b.ws.add(tenant);
}
const num = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) ? v : 0);

// ------------------------------------------------------------------------------------------------ compute

export function computeInsights(input: InsightsInputs, opts: InsightsOptions): InsightsReport {
  const min = Math.max(MIN_WORKSPACES_PER_CELL, Math.trunc(opts.minWorkspaces ?? MIN_WORKSPACES_PER_CELL));
  const nWeeks = Math.min(MAX_INSIGHTS_WEEKS, Math.max(1, Math.trunc(opts.weeks ?? DEFAULT_INSIGHTS_WEEKS)));
  const weeks = lastWeeks(opts.now, nWeeks);
  const from = weeks[0]!.start;
  const s = new Suppressor(min);
  const events = input.events.filter((e) => e.at >= from && e.at <= opts.now);
  const feedback = input.feedback.filter((f) => f.at >= from && f.at <= opts.now);

  // First time each workspace did each thing (in the window).
  const first = new Map<TenantId, Map<ProductEventName, string>>();
  for (const e of events) {
    let m = first.get(e.tenantId);
    if (!m) first.set(e.tenantId, (m = new Map()));
    const prev = m.get(e.name);
    if (!prev || e.at < prev) m.set(e.name, e.at);
  }

  // --- activation funnel: workspaces created in the window, and how far each got.
  const cohortWs = [...first.entries()].filter(([, m]) => m.has('workspace_created'));
  const cohortN = cohortWs.length;
  const steps = FUNNEL_STEPS.map((step) => {
    const n = cohortWs.filter(([, m]) => m.has(step)).length;
    return { step, workspaces: s.cell(n, n), rate: s.ratio(n, cohortN, n) };
  });
  const ttfr = cohortWs
    .map(([, m]) => {
      const c = m.get('workspace_created')!, r = m.get('report_viewed');
      return r && r >= c ? (Date.parse(r) - Date.parse(c)) / 3_600_000 : null;
    })
    .filter((h): h is number => h !== null)
    .sort((a, b) => a - b);
  const timeToFirstReport = {
    workspaces: s.cell(ttfr.length, ttfr.length),
    p50Hours: ttfr.length ? s.cell(round(quantile(ttfr, 0.5), 2), ttfr.length) : null,
    p90Hours: ttfr.length ? s.cell(round(quantile(ttfr, 0.9), 2), ttfr.length) : null,
  };

  // --- weekly active workspaces (human events only).
  const activeByWeek = new Map<string, Set<TenantId>>();
  for (const e of events) {
    if (!HUMAN_EVENTS.has(e.name)) continue;
    if (e.name === 'fix_pr_merged' && e.props?.auto === true) continue; // merged by the auto-merge policy, not a person
    const w = isoWeek(e.at);
    let set = activeByWeek.get(w);
    if (!set) activeByWeek.set(w, (set = new Set()));
    set.add(e.tenantId);
  }
  const activity = { weeks: weeks.map(({ week }) => { const n = activeByWeek.get(week)?.size ?? 0; return { week, activeWorkspaces: s.cell(n, n) }; }) };

  // --- retention: cohorts by the week a workspace was created; share active in each later week.
  const cohorts = new Map<string, TenantId[]>();
  for (const [t, m] of cohortWs) {
    const w = isoWeek(m.get('workspace_created')!);
    cohorts.set(w, [...(cohorts.get(w) ?? []), t]);
  }
  const retention = {
    cohorts: weeks
      .map((w, i) => ({ w, i, members: cohorts.get(w.week) ?? [] }))
      .filter((c) => c.members.length > 0)
      .map(({ w, i, members }) => {
        const size = members.length;
        const sizeCell = s.cell(size, size);
        const retained = weeks.slice(i).map(({ week }) => {
          if (sizeCell === null) return null;
          const act = members.filter((t) => activeByWeek.get(week)?.has(t)).length;
          return s.ratio(act, size, act);
        });
        return { week: w.week, size: sizeCell, retained };
      }),
  };

  // --- scan health.
  const scansOk = events.filter((e) => e.name === 'scan_completed');
  const scansFailed = events.filter((e) => e.name === 'scan_failed');
  const allScanWs = new Set([...scansOk, ...scansFailed].map((e) => e.tenantId));
  const failedWs = new Set(scansFailed.map((e) => e.tenantId));
  const reasons = new Map<string, Bucket>();
  for (const e of scansFailed) add(reasons, typeof e.props?.reason === 'string' ? e.props.reason : 'other', e.tenantId);
  type Eco = { scans: Bucket; failed: Bucket; durations: number[]; components: number; gaps: number };
  const ecos = new Map<string, Eco>();
  const eco = (k: string): Eco => {
    let x = ecos.get(k);
    if (!x) ecos.set(k, (x = { scans: bucket(), failed: bucket(), durations: [], components: 0, gaps: 0 }));
    return x;
  };
  for (const e of scansOk) {
    for (const [k, v] of Object.entries(e.props ?? {})) {
      const m = /^components\.(.+)$/.exec(k);
      if (!m || num(v) <= 0) continue;
      const x = eco(m[1]!);
      x.scans.n++;
      x.scans.ws.add(e.tenantId);
      x.components += num(v);
      x.gaps += num(e.props?.[`gaps.${m[1]}`]);
      if (typeof e.props?.durationMs === 'number') x.durations.push(e.props.durationMs);
    }
  }
  for (const e of scansFailed) {
    if (typeof e.props?.ecosystem !== 'string') continue;
    const x = eco(e.props.ecosystem);
    x.failed.n++;
    x.failed.ws.add(e.tenantId);
  }
  const scanHealth: InsightsReport['scanHealth'] = {
    scans: s.cell(scansOk.length + scansFailed.length, allScanWs.size),
    failed: s.cell(scansFailed.length, failedWs.size),
    failureRate: s.ratio(scansFailed.length, scansOk.length + scansFailed.length, allScanWs.size),
    failureReasons: [...SCAN_FAILURE_REASONS]
      .map((r) => ({ reason: r, scans: s.cell(reasons.get(r)?.n ?? 0, reasons.get(r)?.ws.size ?? 0) }))
      .filter((r) => r.scans !== 0),
    byEcosystem: [...ecos.entries()]
      .map(([k, x]) => {
        const ws = new Set([...x.scans.ws, ...x.failed.ws]).size;
        const d = [...x.durations].sort((a, b) => a - b);
        return {
          ecosystem: k,
          scans: s.cell(x.scans.n + x.failed.n, ws),
          failureRate: s.ratio(x.failed.n, x.scans.n + x.failed.n, ws),
          p50Ms: d.length ? s.cell(Math.round(quantile(d, 0.5)), x.scans.ws.size) : null,
          p95Ms: d.length ? s.cell(Math.round(quantile(d, 0.95)), x.scans.ws.size) : null,
          components: s.cell(x.components, x.scans.ws.size),
          gapRate: s.ratio(x.gaps, x.components, x.scans.ws.size),
        };
      })
      .sort((a, b) => (b.scans ?? -1) - (a.scans ?? -1) || cmp(a.ecosystem, b.ecosystem)),
    coverageGaps: (input.coverageGaps ?? [])
      .filter((g) => {
        if (g.tenants >= min) return true;
        s.suppressed++;
        return false;
      })
      .sort((a, b) => b.components - a.components || b.tenants - a.tenants || cmp(`${a.kind}${a.basename}`, `${b.kind}${b.basename}`))
      .slice(0, 10)
      .map((g) => ({ kind: g.kind, ecosystem: g.ecosystem, basename: g.basename, workspaces: g.tenants, components: g.components })),
  };

  // --- quality: false-positive candidates (finding-wrong feedback + not-affected triage), fix PR outcomes.
  const fp = new Map<string, { advisoryId: string; ecosystem: string | null; reports: number; ws: Set<TenantId>; notAffected: number; naWs: number; reasons: Partial<Record<(typeof FEEDBACK_REASONS)[number], number>> }>();
  const fpKey = (a: string, e: string | null | undefined) => `${a}\u0000${e ?? ''}`;
  for (const f of feedback) {
    if (f.kind !== 'finding-wrong' || !f.advisoryId) continue;
    const k = fpKey(f.advisoryId, f.ecosystem);
    let x = fp.get(k);
    if (!x) fp.set(k, (x = { advisoryId: f.advisoryId, ecosystem: f.ecosystem ?? null, reports: 0, ws: new Set(), notAffected: 0, naWs: 0, reasons: {} }));
    x.reports++;
    x.ws.add(f.tenantId);
    if (f.reason) x.reasons[f.reason] = (x.reasons[f.reason] ?? 0) + 1;
  }
  for (const n of input.notAffected ?? []) {
    const k = fpKey(n.advisoryId, n.ecosystem);
    let x = fp.get(k);
    if (!x) fp.set(k, (x = { advisoryId: n.advisoryId, ecosystem: n.ecosystem, reports: 0, ws: new Set(), notAffected: 0, naWs: 0, reasons: {} }));
    x.notAffected += n.findings;
    x.naWs = Math.max(x.naWs, n.workspaces);
  }
  const falsePositiveCandidates = [...fp.values()]
    .map((x) => ({ ...x, workspaces: Math.max(x.ws.size, x.naWs) }))
    .filter((x) => {
      if (x.workspaces >= min) return true;
      s.suppressed++;
      return false;
    })
    .sort((a, b) => b.workspaces - a.workspaces || b.reports + b.notAffected - (a.reports + a.notAffected) || cmp(a.advisoryId, b.advisoryId))
    .slice(0, 20)
    .map(({ advisoryId, ecosystem, reports, workspaces, notAffected, reasons: r }) => ({ advisoryId, ecosystem, reports, workspaces, notAffected, reasons: r }));

  const prs = new Map<string, { opened: Bucket; merged: Bucket; failed: Bucket }>();
  for (const e of events) {
    if (e.name !== 'fix_pr_opened' && e.name !== 'fix_pr_merged' && e.name !== 'fix_pr_failed_ci') continue;
    const k = typeof e.props?.ecosystem === 'string' ? e.props.ecosystem : 'other';
    let x = prs.get(k);
    if (!x) prs.set(k, (x = { opened: bucket(), merged: bucket(), failed: bucket() }));
    const b = e.name === 'fix_pr_opened' ? x.opened : e.name === 'fix_pr_merged' ? x.merged : x.failed;
    b.n++;
    b.ws.add(e.tenantId);
  }
  const fixPrs = [...prs.entries()]
    .map(([ecosystem, x]) => {
      const ws = x.opened.ws.size;
      return {
        ecosystem,
        opened: s.cell(x.opened.n, ws),
        merged: s.cell(x.merged.n, x.merged.ws.size),
        failedCi: s.cell(x.failed.n, x.failed.ws.size),
        mergeRate: s.ratio(x.merged.n, x.opened.n, Math.min(ws, x.merged.ws.size || ws)),
        ciFailureRate: s.ratio(x.failed.n, x.opened.n, Math.min(ws, x.failed.ws.size || ws)),
      };
    })
    .sort((a, b) => (b.opened ?? -1) - (a.opened ?? -1) || cmp(a.ecosystem, b.ecosystem));

  // --- feedback.
  const up = feedback.filter((f) => f.kind === 'thumbs' && f.rating === 1);
  const down = feedback.filter((f) => f.kind === 'thumbs' && f.rating === -1);
  const wrongReasons = new Map<string, Bucket>();
  for (const f of feedback) if (f.kind === 'finding-wrong' && f.reason) add(wrongReasons, f.reason, f.tenantId);
  // Suggestions are counted on their own (below), not as comments.
  const comments = feedback.filter((f) => f.text && f.kind !== 'suggestion');
  const themes = new Map<string, Bucket>();
  for (const f of comments) for (const t of commentThemes(f.text!)) add(themes, t, f.tenantId);
  const fb: InsightsReport['feedback'] = {
    thumbsUp: s.cell(up.length, new Set(up.map((f) => f.tenantId)).size),
    thumbsDown: s.cell(down.length, new Set(down.map((f) => f.tenantId)).size),
    reasons: FEEDBACK_REASONS.map((r) => ({ reason: r, reports: s.cell(wrongReasons.get(r)?.n ?? 0, wrongReasons.get(r)?.ws.size ?? 0) })).filter((r) => r.reports !== 0),
    comments: s.cell(comments.length, new Set(comments.map((f) => f.tenantId)).size),
    themes: [...themes.entries()]
      .filter(([, b]) => {
        if (b.ws.size >= min) return true;
        s.suppressed++;
        return false;
      })
      .map(([theme, b]) => ({ theme, mentions: b.n, workspaces: b.ws.size }))
      .sort((a, b) => b.workspaces - a.workspaces || b.mentions - a.mentions || cmp(a.theme, b.theme)),
  };

  // --- suggestions: counts, themes and vocabulary keywords; never the text.
  const sugg = feedback.filter((f) => f.kind === 'suggestion');
  const features = sugg.filter((f) => f.topic === 'feature');
  const problems = sugg.filter((f) => f.topic === 'problem');
  const sThemes = new Map<string, Bucket>();
  const sKeywords = new Map<string, Bucket & { topics: Set<string> }>();
  for (const f of sugg) {
    if (!f.text) continue; // text cleared by retention: still counted above
    for (const t of commentThemes(f.text)) add(sThemes, t, f.tenantId);
    for (const k of suggestionKeywords(f.text)) {
      let b = sKeywords.get(k);
      if (!b) sKeywords.set(k, (b = { ...bucket(), topics: new Set() }));
      b.n++;
      b.ws.add(f.tenantId);
      if (f.topic) b.topics.add(f.topic);
    }
  }
  const visible = <B extends Bucket>([, b]: [string, B]) => {
    if (b.ws.size >= min) return true;
    s.suppressed++;
    return false;
  };
  const tenantsOf = (list: readonly FeedbackEntry[]) => new Set(list.map((f) => f.tenantId)).size;
  const suggestions: InsightsReport['suggestions'] = {
    total: s.cell(sugg.length, tenantsOf(sugg)),
    features: s.cell(features.length, tenantsOf(features)),
    problems: s.cell(problems.length, tenantsOf(problems)),
    themes: [...sThemes.entries()]
      .filter(visible)
      .map(([theme, b]) => ({ theme, mentions: b.n, workspaces: b.ws.size }))
      .sort((a, b) => b.workspaces - a.workspaces || b.mentions - a.mentions || cmp(a.theme, b.theme)),
    keywords: [...sKeywords.entries()]
      .filter(visible)
      .map(([keyword, b]) => ({
        keyword,
        topic: (b.topics.size === 1 ? [...b.topics][0] : 'both') as 'feature' | 'problem' | 'both',
        mentions: b.n,
        workspaces: b.ws.size,
      }))
      .sort((a, b) => b.workspaces - a.workspaces || b.mentions - a.mentions || cmp(a.keyword, b.keyword))
      .slice(0, 20),
  };

  const cost = opts.cost ? computeCost(input, opts.cost, opts.now, s, input.events.filter((e) => e.at <= opts.now)) : null;

  return {
    generatedAt: opts.now,
    window: { from, to: opts.now, weeks: nWeeks },
    minWorkspaces: min,
    suppressedCells: s.suppressed,
    funnel: { cohort: s.cell(cohortN, cohortN), steps, timeToFirstReport },
    activity,
    retention,
    scanHealth,
    quality: { falsePositiveCandidates, fixPrs },
    feedback: fb,
    suggestions,
    cost,
  };
}

const REGISTRY_LABEL = /^(registry\.|depsdev\.)/;
const ADVISORY_LABEL = /^(osv\.|nvd\.|cisa\.|epss\.)/;

function computeCost(input: InsightsInputs, cfg: CostConfig, now: string, s: Suppressor, events: readonly ProductEvent[]): CostReport {
  const range = input.usage?.range ?? lastDays(now, 30);
  const days = Math.max(1, Math.round((Date.parse(`${range.to}T00:00:00Z`) - Date.parse(`${range.from}T00:00:00Z`)) / 86_400_000) + 1);
  const toMonth = 30 / days;
  const p = cfg.unitPrices ?? {};
  const byKind: Record<UsageKind, number> = { temporal_action: 0, http_request: 0, ai_tokens: 0, cpu_ms: 0, bytes_fetched: 0 };
  const perTenant = new Map<string, Record<UsageKind, number>>();
  for (const r of input.usage?.tenants ?? []) {
    byKind[r.kind] += r.amount;
    if (r.tenantId === 'platform') continue;
    const t = perTenant.get(r.tenantId) ?? { temporal_action: 0, http_request: 0, ai_tokens: 0, cpu_ms: 0, bytes_fetched: 0 };
    t[r.kind] += r.amount;
    perTenant.set(r.tenantId, t);
  }
  let registryCalls = 0, advisoryCalls = 0;
  for (const l of input.usage?.topLabels ?? []) {
    if (l.kind !== 'http_request') continue;
    if (REGISTRY_LABEL.test(l.label)) registryCalls += l.amount;
    else if (ADVISORY_LABEL.test(l.label)) advisoryCalls += l.amount;
  }
  const metered = (u: Record<UsageKind, number>) =>
    (u.cpu_ms / 1000) * (p.perCpuSecond ?? 0) + u.http_request * (p.perHttpRequest ?? 0) + (u.bytes_fetched / 1e9) * (p.perGbFetched ?? 0) +
    u.ai_tokens * (p.perAiToken ?? 0) + u.temporal_action * (p.perTemporalAction ?? 0);
  const storageGb = input.storageBytes !== undefined ? input.storageBytes / 1e9 : null;
  const emails = input.emailsSent ?? null;
  const meteredMonth = metered(byKind) * toMonth + (emails ?? 0) * (p.perEmail ?? 0) * toMonth + (storageGb ?? 0) * (p.perGbMonthStored ?? 0);
  const total = cfg.serverMonthlyPrice + meteredMonth;

  // Active workspaces in the cost window: metered workspaces, else workspaces with any event in the window.
  const fromIso = `${range.from}T00:00:00.000Z`;
  const inWindow = events.filter((e) => e.at >= fromIso);
  const active = perTenant.size || new Set(inWindow.map((e) => e.tenantId)).size;
  const scanEv = inWindow.filter((e) => e.name === 'scan_completed' || e.name === 'scan_failed');
  const scanWs = new Set(scanEv.map((e) => e.tenantId)).size;
  const scans = scanEv.length;
  const perWs = [...perTenant.values()].map((u) => metered(u) * toMonth).sort((a, b) => a - b);
  const r2 = (v: number) => round(v, 2);
  return {
    currency: cfg.currency ?? 'EUR',
    range,
    days,
    activeWorkspaces: s.cell(active, active),
    scans: s.cell(scans, scanWs),
    repos: input.repos === undefined ? null : s.cell(input.repos, active),
    totals: {
      computeSeconds: round(byKind.cpu_ms / 1000, 1), httpRequests: byKind.http_request, registryCalls, advisoryCalls,
      gbFetched: round(byKind.bytes_fetched / 1e9, 3), aiTokens: byKind.ai_tokens, temporalActions: byKind.temporal_action,
      emailsSent: emails, storageGb: storageGb === null ? null : round(storageGb, 3),
    },
    perScan: {
      computeSeconds: scans ? s.cell(round(byKind.cpu_ms / 1000 / scans, 2), scanWs) : null,
      registryCalls: scans ? s.cell(round(registryCalls / scans, 1), scanWs) : null,
      advisoryCalls: scans ? s.cell(round(advisoryCalls / scans, 1), scanWs) : null,
    },
    monthly: {
      total: r2(total),
      server: r2(cfg.serverMonthlyPrice),
      metered: r2(meteredMonth),
      perActiveWorkspace: active ? s.cell(r2(total / active), active) : null,
      perRepo: input.repos ? s.cell(r2(total / input.repos), active) : null,
    },
    perWorkspaceMetered: {
      p50: perWs.length ? s.cell(round(quantile(perWs, 0.5), 4), perWs.length) : null,
      p95: perWs.length ? s.cell(round(quantile(perWs, 0.95), 4), perWs.length) : null,
    },
  };
}

// ------------------------------------------------------------------------------------------------ service

export interface InsightsServiceOptions {
  store: Pick<TelemetryStore, 'eventsSince' | 'feedbackSince'>;
  /** detect's PgCoverageStatsStore (the source of /v1/admin/coverage-gaps). */
  coverage?: { platformGaps(opts?: { minTenants?: number }): Promise<PlatformGapLike[]> };
  /** platform-core's PgUsageRepository (WP-78 Meter aggregates). */
  usage?: { platformUsage(range: DayRange, opts?: { topLabelsPerKind?: number }): Promise<PlatformUsage> };
  /** Advisories marked not-affected across workspaces (owner of finding_suppressions provides it). */
  notAffected?: (since: string) => Promise<NotAffectedLike[]>;
  repos?: () => Promise<number>;
  storageBytes?: () => Promise<number>;
  emailsSent?: (range: DayRange) => Promise<number>;
  cost?: CostConfig;
  minWorkspaces?: number;
}

/** Loads the inputs (admin reads) and computes the report. Optional sources that fail are left out, not fatal. */
export class InsightsService {
  constructor(private readonly opts: InsightsServiceOptions) {}

  async report(q: { now: string; weeks?: number }): Promise<InsightsReport> {
    const weeks = Math.min(MAX_INSIGHTS_WEEKS, Math.max(1, Math.trunc(q.weeks ?? DEFAULT_INSIGHTS_WEEKS)));
    const from = lastWeeks(q.now, weeks)[0]!.start;
    // The cost window (30 days) can start before a short insights window: load events from the earlier of the two.
    const costFrom = `${lastDays(q.now, 30).from}T00:00:00.000Z`;
    const loadFrom = costFrom < from ? costFrom : from;
    const min = Math.max(MIN_WORKSPACES_PER_CELL, this.opts.minWorkspaces ?? MIN_WORKSPACES_PER_CELL);
    const soft = async <T>(f: (() => Promise<T>) | undefined): Promise<T | undefined> => {
      if (!f) return undefined;
      try { return await f(); } catch { return undefined; }
    };
    const range = lastDays(q.now, 30);
    const [events, feedback, coverageGaps, usage, notAffected, repos, storageBytes, emailsSent] = await Promise.all([
      this.opts.store.eventsSince(loadFrom),
      this.opts.store.feedbackSince(from),
      soft(this.opts.coverage ? () => this.opts.coverage!.platformGaps({ minTenants: min }) : undefined),
      soft(this.opts.usage && this.opts.cost ? () => this.opts.usage!.platformUsage(range, { topLabelsPerKind: 100 }) : undefined),
      soft(this.opts.notAffected ? () => this.opts.notAffected!(from) : undefined),
      soft(this.opts.repos),
      soft(this.opts.storageBytes),
      soft(this.opts.emailsSent ? () => this.opts.emailsSent!(range) : undefined),
    ]);
    const report = computeInsights(
      {
        events, feedback,
        ...(coverageGaps ? { coverageGaps } : {}), ...(usage ? { usage } : {}), ...(notAffected ? { notAffected } : {}),
        ...(repos !== undefined ? { repos } : {}), ...(storageBytes !== undefined ? { storageBytes } : {}), ...(emailsSent !== undefined ? { emailsSent } : {}),
      },
      { now: q.now, weeks, minWorkspaces: min, ...(this.opts.cost ? { cost: this.opts.cost } : {}) },
    );
    return report;
  }
}
