/**
 * Detect + triage activities (task queue vc-detect). Activities receive only serializable ids; the
 * TenantContext is built per call through the injected ActivityContextFactory.
 */
import {
  AiReachabilityAnalyzer, AI_REACHABILITY_KEY, tenantRepositoryBudget,
} from '@cvecatcher/ai';
import { OpenVexBuilder } from '@cvecatcher/comply';
import {
  canonicalJson, FindingNotFoundError, findingId, sha256Hex,
  type Advisory, type AiCallLog, type AiProvider, type AiProviderKey, type Asset, type AdvisoryStore,
  type ActivityContextFactory, type AuditLog, type Clock, type DependencyTrackClient, type Ecosystem, type FactoryRegistry, type Finding,
  type FindingRepository, type GitHostRegistry, type GitHubClient, type Matcher, type OwnershipResolver, type ReachabilityAnalyzer,
  type MatchCandidate, type ReachabilityRequest, type Redactor, type Sbom, type SbomRepository, type Scorer, type Target, type TargetRepository,
  type TenantContext, type TenantId, type TenantRepository, type VerdictCache, type VexBuilder, type Meter,
} from '@cvecatcher/contracts';
import type { DetectActivities, TriageActivities } from '@cvecatcher/contracts/temporal';
import { assessCoverage, candidateAdvisoryQueries, collectCandidateAdvisories, createSchemeRegistry, DefaultMatcher, DefaultScorer, priorityFactors } from '@cvecatcher/matching';
import {
  DEFAULT_MATCH_PAGE_SIZE, matchKey, MAX_MATCH_PAGE_SIZE, type DetectPagingActivities, type MatchPage,
} from '../workflows/paging.js';
import { runReachabilityChain } from '@cvecatcher/reachability';
import { recordCoverageStats, type CoverageStatsStore } from '../coverage-stats/record.js';
import type { IncrementalDetectActivities } from '../workflows/signals.js';
import { createAffectedActivities, type IncrementalDetectDeps } from './affected.js';
import { matchThroughCache, type MatchCacheStore } from '../match-cache/index.js';
import { createCheckActivities, type CheckHistoryStore, type DailyCheckEmail, type ScanDoneSink, type ScanReportSink } from './checks.js';
import type { CheckedFinding, CheckHistoryActivities } from '../workflows/checks.js';

/** Everything the detect activities need; all contract interfaces, wired once in apps/worker. */
export interface DetectActivityDeps extends IncrementalDetectDeps {
  /** When no analyzer supports an asset: 'affected' (default, presence-based) or 'needs_human'. VC_TRIAGE_UNANALYZED. */
  unanalyzedPolicy?: 'affected' | 'needs_human';
  /** Builds the TenantContext (region, scoped logger) for a tenant id. */
  contextFor: ActivityContextFactory;
  clock: Clock;
  tenants: TenantRepository;
  /** Advisory plane (public data). */
  advisories: AdvisoryStore;
  targets: TargetRepository;
  sboms: SbomRepository;
  findings: FindingRepository;
  ownership: OwnershipResolver;
  /**
   * Deterministic reachability analyzers in chain order (e.g. govulncheck, osv-callanalysis). An "ai-reachability"
   * entry here is ignored: the AI analyzer is built per call from the tenant's provider (see aiProviders).
   */
  reachability: readonly ReachabilityAnalyzer[];
  /** AI providers by key; the tenant's `aiProvider` picks one. Missing key or 'disabled' = no AI. */
  aiProviders: FactoryRegistry<AiProviderKey, AiProvider>;
  redactor: Redactor;
  verdictCache: VerdictCache;
  aiCallLog: AiCallLog;
  /** Source checkout at sbom.sourceRevision for reachability. */
  github: GitHubClient;
  /**
   * The target's own Git host (GitLab, Bitbucket, Azure DevOps, Gitea, generic). Absent = `github` for every
   * target. apps/worker routes GitHub targets back to `github`, so their behaviour is unchanged.
   */
  git?: Pick<GitHostRegistry, 'forTarget'>;
  dependencyTrack: DependencyTrackClient;
  /**
   * Coverage gaps (components detect cannot check) are appended here as `detect.coverage_gaps` when a target is
   * matched against all advisories. Optional: without it they are only logged. apps/worker passes its AuditLog.
   */
  audit?: AuditLog;
  /** Content-free coverage stats per full match (also without gaps). Optional; apps/worker: PgCoverageStatsStore. */
  coverageStats?: CoverageStatsStore;
  /**
   * Ecosystems whose components can be matched by name. Default: those with a version scheme in the matching
   * package's registry (npm, PyPI, Maven, Go today; new schemes are picked up automatically).
   */
  supportedEcosystems?: readonly Ecosystem[];
  /** Matches kept in memory for paging (per worker process). Default 16. */
  matchCacheSize?: number;
  /**
   * Cross-tenant match cache for full matches (`advisoryIds === 'all'`). Off unless set; apps/worker would pass
   * PgMatchCacheStore. `matcherId` names the matcher configuration (part of every key; default: the matcher's class
   * name). Byte-identical candidates with and without it (test/match-cache-*.test.ts). Measured gain: README.md.
   */
  matchCache?: { store: MatchCacheStore; matcherId?: string };
  /**
   * WP-78 metering of full matches: one `cpu_ms` record per advisory-store candidate query (`detect.candidate_query`)
   * and per matcher call (`detect.matcher`); the record count (events) is the number of calls. Counters only.
   */
  meter?: Meter;
  /**
   * One CheckRecord per check of a target (PgCheckHistoryRepository). Optional: without it recordCheck records
   * nothing and the timeline stays a reconstruction.
   */
  checkHistory?: CheckHistoryStore;
  /** The scan tracker's progress; recordCheck marks a target's scan done (see checks.ts ScanDoneSink). */
  scanProgress?: ScanDoneSink;
  /** A saved report per completed scan (apps/worker wires platform-core's PgScanReportRepository). */
  scanReports?: ScanReportSink;
  /** Daily-check e-mails (notify's checkEmail + the finding alert). Optional: without it no e-mail is sent. */
  checkEmail?: DailyCheckEmail;
  /**
   * Whether triage may check out the repository's source for reachability analysis. Default: allowed (self-hosted).
   * Hosted passes the workspace's `source-analysis` flag (off by default: dependency files only).
   */
  sourceCheckout?: (tenantId: TenantId) => Promise<boolean>;
  /** Defaults: DefaultMatcher / DefaultScorer (matching) and OpenVexBuilder (comply). */
  matcher?: Matcher;
  scorer?: Scorer;
  vex?: VexBuilder;
}

/** Author written into every OpenVEX document pushed by detect. */
export const VEX_AUTHOR = 'cvecatcher';

export function createDetectActivities(deps: DetectActivityDeps): DetectActivities & TriageActivities & DetectPagingActivities & IncrementalDetectActivities & CheckHistoryActivities {
  const matcher = deps.matcher ?? new DefaultMatcher();
  const schemes = createSchemeRegistry();
  const supported = deps.supportedEcosystems ? new Set(deps.supportedEcosystems) : null;
  const canMatchByName = (e: Ecosystem) => (supported ? supported.has(e) : schemes.has(e));
  const matches = new MatchCache(deps.matchCacheSize ?? 16);
  const scorer = deps.scorer ?? new DefaultScorer();
  const vex = deps.vex ?? new OpenVexBuilder();
  const deterministic = deps.reachability.filter((a) => a.key !== AI_REACHABILITY_KEY);

  const ctxFor = async (tenantId: TenantId, activity: string): Promise<TenantContext> => {
    const ctx = await deps.contextFor(tenantId);
    return { ...ctx, logger: ctx.logger.child({ component: 'detect-activities', activity }) };
  };
  const advisoryById = async (id: string): Promise<Advisory | null> => (await deps.advisories.get(id)) ?? (await deps.advisories.findByAlias(id));
  const requireTarget = async (ctx: TenantContext, targetId: string): Promise<Target> => {
    const t = await deps.targets.get(ctx, targetId);
    if (!t) throw new Error(`Target not found: ${targetId}`);
    return t;
  };
  const requireFinding = async (ctx: TenantContext, findingId: string): Promise<Finding> => {
    const f = await deps.findings.get(ctx, findingId);
    if (!f) throw new FindingNotFoundError(findingId);
    return f;
  };
  const requireAdvisory = async (id: string): Promise<Advisory> => {
    const a = await advisoryById(id);
    if (!a) throw new Error(`Advisory not found: ${id}`);
    return a;
  };

  const matcherId = deps.matchCache?.matcherId ?? matcher.constructor.name;
  const meter = (tenantId: TenantId, label: string, ms: number) =>
    deps.meter?.record({ tenantId, product: 'detect', kind: 'cpu_ms', label, amount: Math.max(0, Math.round(ms)) });
  /** The advisory store's candidate query, metered per call. */
  const candidateStore = (tenantId: TenantId): Pick<AdvisoryStore, 'query'> => ({
    async query(q) {
      const t0 = performance.now();
      try { return await deps.advisories.query(q); } finally { meter(tenantId, 'detect.candidate_query', performance.now() - t0); }
    },
  });
  /** Matcher.match, metered per call. */
  const meteredMatcher = (tenantId: TenantId): Matcher => ({
    match(sbom, advisories) {
      const t0 = performance.now();
      try { return matcher.match(sbom, advisories); } finally { meter(tenantId, 'detect.matcher', performance.now() - t0); }
    },
  });

  /** Candidate advisories for every distinct package / CPE in the SBOM (AdvisoryStore.query per asset). */
  /** Wave 6 B: the same lookup as the CLI (packages/matching/src/candidates.ts): ecosystem, OS source package, CPE. */
  async function candidateAdvisories(tenantId: TenantId, sbom: Sbom): Promise<Advisory[]> {
    return collectCandidateAdvisories(candidateStore(tenantId), sbom.components);
  }

  /** Every candidate of a target (deterministic, sorted by the matcher); also records coverage gaps for 'all'. */
  async function computeMatch(
    ctx: TenantContext, tenantId: TenantId, targetId: string, advisoryIds: string[] | 'all', recordGaps = advisoryIds === 'all',
  ): Promise<{ sbom: Sbom | null; candidates: MatchCandidate[] }> {
    const sbom = await deps.sboms.latest(ctx, targetId);
    if (!sbom) {
      ctx.logger.info('no SBOM for target yet; nothing to match', { target_id: targetId });
      return { sbom: null, candidates: [] };
    }
    if (recordGaps) await recordCoverage(ctx, tenantId, targetId, sbom);
    let advisories: Advisory[];
    if (advisoryIds === 'all' && deps.matchCache) {
      // Only public inputs reach the shared cache; candidates are rebuilt from this tenant's own assets.
      const head = async () => (await deps.advisories.headCursor()) ?? '';
      const { candidates, stats } = await matchThroughCache({
        sbom: { ...sbom, tenantId }, advisories: candidateStore(tenantId), matcher: meteredMatcher(tenantId), cache: deps.matchCache.store,
        matcherId, advisoryRevision: await head(), revisionAfter: head,
      });
      ctx.logger.info('target matched', {
        target_id: targetId, sbom_id: sbom.id, candidates: candidates.length, match_cache_hits: stats.hits, match_cache_misses: stats.misses,
        candidate_queries: stats.candidateQueries,
      });
      return { sbom, candidates };
    }
    if (advisoryIds === 'all') {
      advisories = await candidateAdvisories(tenantId, sbom);
    } else {
      const byId = new Map<string, Advisory>();
      for (const id of [...new Set(advisoryIds)].sort()) {
        const a = await advisoryById(id);
        if (a) byId.set(a.id, a);
      }
      advisories = [...byId.values()].sort((a, b) => cmp(a.id, b.id));
    }
    // Candidates carry the caller's tenant id (RLS already scoped the SBOM read to it).
    const candidates = meteredMatcher(tenantId).match({ ...sbom, tenantId }, advisories);
    ctx.logger.info('target matched', { target_id: targetId, sbom_id: sbom.id, advisories: advisories.length, candidates: candidates.length });
    return { sbom, candidates };
  }

  /**
   * Components detect cannot check (no advisory matching for their ecosystem, no CPE) are recorded per SBOM, so a
   * target without findings is never mistaken for "not affected" (dogfood: NuGet/Hex/Packagist repos looked clean).
   * Mirrors the CLI's coverage gaps. The audit event carries counts only, no finding or component data.
   */
  async function recordCoverage(ctx: TenantContext, tenantId: TenantId, targetId: string, sbom: Sbom): Promise<void> {
    const unchecked = uncheckedComponents(sbom, canMatchByName);
    // Wave 6 D: the same assessment as the CLI (packages/matching/src/coverage.ts); detect queries CPE advisories.
    const assessed = assessCoverage(sbom.components, canMatchByName, { cpeMatching: true });
    const gaps = [...(sbom.coverageGaps ?? []), ...assessed.lines];
    await recordCoverageStats(deps.coverageStats, ctx, { targetId, sbom, summary: assessed.summary, gaps: [...(sbom.gaps ?? []), ...assessed.gaps], now: deps.clock.now() });
    if (!gaps.length) return;
    ctx.logger.info('coverage gaps: some components cannot be checked', { target_id: targetId, sbom_id: sbom.id, gaps: gaps.length, unchecked, checked: assessed.summary.checked });
    await deps.audit?.append({
      tenantId, actor: { type: 'system', ref: 'detect' }, action: 'detect.coverage_gaps', subject: { type: 'target', id: targetId },
      data: { sbomId: sbom.id, sourceRevision: sbom.sourceRevision, components: sbom.components.length, unchecked, gaps, coverage: assessed.summary, typedGaps: [...(sbom.gaps ?? []), ...assessed.gaps] },
    });
  }

  const base = {
    async matchTarget(tenantId, targetId, advisoryIds) {
      const ctx = await ctxFor(tenantId, 'matchTarget');
      return (await computeMatch(ctx, tenantId, targetId, advisoryIds)).candidates;
    },

    async matchTargetPage(tenantId, targetId, advisoryIds, page): Promise<MatchPage> {
      const ctx = await ctxFor(tenantId, 'matchTargetPage');
      const size = Math.min(MAX_MATCH_PAGE_SIZE, Math.max(1, Math.trunc(page.size) || DEFAULT_MATCH_PAGE_SIZE));
      const key = canonicalJson([tenantId, targetId, advisoryIds === 'all' ? 'all' : [...new Set(advisoryIds)].sort()]);
      // A later page reuses the first page's match when this process still has it (same SBOM); otherwise it is
      // recomputed, which is deterministic. The keyset cursor never skips or repeats a candidate either way.
      let sorted = page.after !== null ? matches.get(key) : undefined;
      if (sorted) {
        const latest = await deps.sboms.latest(ctx, targetId);
        if (latest?.id !== sorted.sbomId) sorted = undefined;
      }
      if (!sorted) {
        // Gaps are recorded once per full match (first page), not again when a later page has to recompute.
        const { sbom, candidates } = await computeMatch(ctx, tenantId, targetId, advisoryIds, advisoryIds === 'all' && page.after === null);
        sorted = { sbomId: sbom?.id ?? null, candidates: uniqueByKey(candidates) };
        matches.set(key, sorted);
      }
      const all = sorted.candidates;
      const start = page.after === null ? 0 : lowerBoundAfter(all, page.after);
      const slice = all.slice(start, start + size);
      const next = start + size < all.length ? matchKey(slice.at(-1)!) : null;
      if (next === null) matches.delete(key);
      return { candidates: slice, next, total: all.length };
    },

    async resolveOwner(tenantId, asset, targetId) {
      const ctx = await ctxFor(tenantId, 'resolveOwner');
      const owner = await deps.ownership.resolve(ctx, asset, await requireTarget(ctx, targetId));
      ctx.logger.info('owner resolved', { target_id: targetId, asset_id: asset.id, team_id: owner.teamId, resolved_by: owner.resolvedBy });
      return owner;
    },

    async scoreCandidate(tenantId, candidate) {
      const ctx = await ctxFor(tenantId, 'scoreCandidate');
      const adv = await requireAdvisory(candidate.advisoryId);
      const target = await requireTarget(ctx, candidate.asset.location.targetId);
      return scorer.score(priorityFactors(adv, candidate.asset, target));
    },

    async analyzeReachability(tenantId, findingId) {
      const ctx = await ctxFor(tenantId, 'analyzeReachability');
      const finding = await requireFinding(ctx, findingId);
      const adv = await requireAdvisory(finding.advisoryId);
      const target = await requireTarget(ctx, finding.asset.location.targetId);
      const sbom = await deps.sboms.latest(ctx, target.id);
      const sourceRevision = sbom?.sourceRevision;

      const analyzers: ReachabilityAnalyzer[] = [...deterministic];
      const ai = await aiAnalyzerFor(tenantId, ctx);
      if (ai) analyzers.push(ai);

      // Checkout only for repos at the exact revision the SBOM was generated from (images carry a digest, not a commit).
      let checkout: { path: string; cleanup(): Promise<void> } | null = null;
      if (target.kind === 'repo' && sourceRevision && (deps.sourceCheckout ? await deps.sourceCheckout(tenantId) : true)) {
        try {
          checkout = await (deps.git ? deps.git.forTarget(target) : deps.github).checkout(ctx, target.ref, sourceRevision);
        } catch (err) {
          ctx.logger.warn('checkout failed; analyzers that need source will be skipped', { target_id: target.id, error: (err as Error)?.name ?? 'Error' });
        }
      }
      try {
        const req: ReachabilityRequest = {
          ctx, finding, advisory: adv,
          ...(checkout ? { checkoutPath: checkout.path } : {}),
          ...(sourceRevision ? { sourceRevision } : {}),
        };
        const verdict = await runReachabilityChain(analyzers, req, { unanalyzed: deps.unanalyzedPolicy ?? 'affected' });
        ctx.logger.info('reachability analyzed', { finding_id: findingId, verdict: verdict.verdict, analyzer: verdict.analyzer, source: verdict.source });
        return verdict;
      } finally {
        if (checkout) await checkout.cleanup().catch(() => undefined);
      }
    },

    async pushVex(tenantId, findingId) {
      const ctx = await ctxFor(tenantId, 'pushVex');
      const finding = await requireFinding(ctx, findingId);
      const target = await requireTarget(ctx, finding.asset.location.targetId);
      const sbom = await deps.sboms.latest(ctx, target.id);
      // Timestamp + id derive from the finding, so a retried push sends byte-identical JSON.
      const doc = vex.build([finding], {
        author: VEX_AUTHOR,
        timestamp: finding.updatedAt,
        docId: `urn:cvecatcher:vex:${sha256Hex(canonicalJson([finding.id, finding.state, finding.updatedAt])).slice(0, 32)}`,
      });
      await deps.dependencyTrack.pushVex(ctx, target, canonicalJson(doc), sbom ? { sourceRevision: sbom.sourceRevision } : {});
      ctx.logger.info('vex pushed', { finding_id: findingId, target_id: target.id, statements: doc.statements.length });
    },
  } satisfies DetectActivities & TriageActivities & DetectPagingActivities;
  /** Every finding the target matches now, as the detect workflow would derive it (owner, priority, id). */
  async function fullMatch(ctx: TenantContext, tenantId: TenantId, targetId: string): Promise<CheckedFinding[]> {
    const { candidates } = await computeMatch(ctx, tenantId, targetId, 'all', false);
    if (!candidates.length) return [];
    const target = await requireTarget(ctx, targetId);
    const out: CheckedFinding[] = [];
    for (const c of uniqueByKey(candidates)) {
      const adv = await advisoryById(c.advisoryId);
      if (!adv) continue;
      const owner = await deps.ownership.resolve(ctx, c.asset, target);
      const priority = scorer.score(priorityFactors(adv, c.asset, target));
      out.push({
        findingId: findingId(tenantId, c.advisoryId, c.asset.id, owner.teamId),
        exploited: priority.factors.kev || priority.factors.malicious,
        ...(typeof priority.factors.epss === 'number' ? { epss: priority.factors.epss } : {}),
      });
    }
    return out;
  }

  // TargetsAffectedBy (package -> targets index) and matchDeltaPage (delta-only matching).
  // RecordCheck (check history, daily-check e-mails).
  return {
    ...base,
    ...createAffectedActivities({ ...deps, matcher, matchTargetPage: base.matchTargetPage, recordCoverage }),
    ...createCheckActivities({
      contextFor: deps.contextFor, findings: deps.findings, sboms: deps.sboms, fullMatch,
      ...(deps.checkHistory ? { checkHistory: deps.checkHistory } : {}),
      ...(deps.checkEmail ? { checkEmail: deps.checkEmail } : {}),
      ...(deps.inventoryDeltas ? { inventoryDeltas: deps.inventoryDeltas } : {}),
      ...(deps.scanProgress ? { scanProgress: deps.scanProgress } : {}),
      ...(deps.scanReports ? { scanReports: deps.scanReports } : {}),
    }),
  };

  /** ai-reachability for this tenant, or null when its provider is disabled / unknown or the monthly budget is spent. */
  async function aiAnalyzerFor(tenantId: TenantId, ctx: TenantContext): Promise<ReachabilityAnalyzer | null> {
    const tenant = await deps.tenants.get(tenantId);
    if (!tenant || tenant.aiProvider === 'disabled' || tenant.aiTokenBudget <= 0 || !deps.aiProviders.has(tenant.aiProvider)) return null;
    const used = await deps.aiCallLog.tokensUsedThisMonth(tenantId, deps.clock.now().toISOString());
    if (used >= tenant.aiTokenBudget) {
      ctx.logger.info('AI budget exhausted for this month; deterministic analyzers only', { used, budget: tenant.aiTokenBudget });
      return null;
    }
    return new AiReachabilityAnalyzer({
      provider: deps.aiProviders.get(tenant.aiProvider),
      redactor: deps.redactor,
      cache: deps.verdictCache,
      callLog: deps.aiCallLog,
      budget: tenantRepositoryBudget(deps.tenants),
      clock: deps.clock,
    });
  }
}

/** AdvisoryStore queries that can find advisories for one asset. */
/** Store queries for an asset; shared with the CLI (packages/matching/src/candidates.ts). */
export const advisoryQueries = candidateAdvisoryQueries;

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

// ------------------------------------------------------------------------------------------ paging helpers

/**
 * matchTargetPage on top of any matchTarget (fakes, testkit, other DetectActivities implementations): the full match
 * is recomputed per page and sliced by keyset. createDetectActivities has its own, cached implementation.
 */
export function pagedMatchTarget(matchTarget: DetectActivities['matchTarget']): DetectPagingActivities['matchTargetPage'] {
  return async (tenantId, targetId, advisoryIds, page) => {
    const all = uniqueByKey(await matchTarget(tenantId, targetId, advisoryIds));
    const size = Math.min(MAX_MATCH_PAGE_SIZE, Math.max(1, Math.trunc(page.size) || DEFAULT_MATCH_PAGE_SIZE));
    const start = page.after === null ? 0 : lowerBoundAfter(all, page.after);
    const slice = all.slice(start, start + size);
    return { candidates: slice, next: start + size < all.length ? matchKey(slice.at(-1)!) : null, total: all.length };
  };
}

/** One candidate per (advisory, asset) (the lowest affectedIndex), ordered by matchKey: the page order. */
export function uniqueByKey(candidates: readonly MatchCandidate[]): MatchCandidate[] {
  const byKey = new Map<string, MatchCandidate>();
  for (const c of candidates) {
    const k = matchKey(c);
    const prev = byKey.get(k);
    if (!prev || c.affectedIndex < prev.affectedIndex) byKey.set(k, c);
  }
  return [...byKey.entries()].sort(([a], [b]) => cmp(a, b)).map(([, c]) => c);
}

/** Index of the first candidate whose key is > after (binary search over matchKey order). */
function lowerBoundAfter(sorted: readonly MatchCandidate[], after: string): number {
  let lo = 0, hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (cmp(matchKey(sorted[mid]!), after) <= 0) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** Small LRU of full matches, so paging does not re-run the matcher per page on the same worker. */
class MatchCache {
  private readonly entries = new Map<string, { sbomId: string | null; candidates: MatchCandidate[] }>();
  constructor(private readonly max: number) {}
  get(key: string) {
    const v = this.entries.get(key);
    if (v) {
      this.entries.delete(key);
      this.entries.set(key, v);
    }
    return v;
  }
  set(key: string, v: { sbomId: string | null; candidates: MatchCandidate[] }) {
    this.entries.delete(key);
    this.entries.set(key, v);
    while (this.entries.size > Math.max(0, this.max)) this.entries.delete(this.entries.keys().next().value!);
  }
  delete(key: string) {
    this.entries.delete(key);
  }
}

// ------------------------------------------------------------------------------------------ coverage gaps

/**
 * Components no advisory can be matched against, counted by ecosystem ('unknown' = no ecosystem): neither a CPE /
 * vendor+product nor an ecosystem the matcher supports. Keys sorted.
 */
export function uncheckedComponents(sbom: Sbom, canMatchByName: (e: Ecosystem) => boolean): Record<string, number> {
  const out: Record<string, number> = {};
  for (const a of sbom.components) {
    const byCpe = !!a.cpe || !!(a.vendor && a.product);
    if (byCpe || (a.ecosystem && canMatchByName(a.ecosystem))) continue;
    const k = a.ecosystem ?? 'unknown';
    out[k] = (out[k] ?? 0) + 1;
  }
  return Object.fromEntries(Object.entries(out).sort(([a], [b]) => cmp(a, b)));
}

/** One line per ecosystem, worded like the CLI's coverage gaps (apps/cli unsupportedCoverage). */
export function coverageGapMessages(unchecked: Record<string, number>): string[] {
  return Object.entries(unchecked)
    .sort(([a], [b]) => cmp(a, b))
    .map(([eco, n]) => eco === 'unknown'
      ? `${n} components of an unrecognised type (e.g. GitHub Actions, git dependencies) were not checked`
      : `${n} ${eco} components were not checked: ${eco} advisories are not supported yet`);
}
