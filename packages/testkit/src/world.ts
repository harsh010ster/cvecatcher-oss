/**
 * buildFakeWorld(): every contracts fake wired together and seeded with the testkit fixtures, plus fake
 * implementations of every Temporal activity interface on top of it. Intended for Wave 2 workflow tests:
 *
 *   const world = await buildFakeWorld();
 *   await env.runWorker({ workflowsPath, activities: world.activities }, ...);
 *   expect(world.notify.slack.posts).toHaveLength(2);
 */
import type {
  Advisory, AdvisoryFeed, AdvisorySourceKey, AiProvider, AiProviderKey, Asset, AutoMergePolicy, AutoMergePolicyConfig,
  Ecosystem, EcosystemAdapter, Evidence, GitHubClient, Notifier, NotifierKey, OwnershipSource, OwnershipSourceKey,
  PriorityTier, Product, ReachabilityAnalyzer, ReachabilityKey, ReachabilityRequest, ReleaseRiskClassifier, RemediatorKey,
  Remediator, Sbom, SnippetBundle, StructuredAiRequest, Target, Team, TeamRepository, Tenant, TenantContext, TenantId,
  Verdict, VerdictValue, VexJustification,
} from '@cvecatcher/contracts';
import type {
  AdvisoryActivities, DetectActivities, FixActivities, InventoryActivities, NotifyActivities, PlatformActivities,
  TriageActivities, WatchActivities,
} from '@cvecatcher/contracts/temporal';
import { canonicalJson, FactoryRegistry, sha256Hex, verdictCacheKey } from '@cvecatcher/contracts';
import {
  BasicLogScrubber, FakeAiProvider, FakeDependencyTrackClient, FakeEcosystemAdapter, FakeGitHubClient, FakeKms,
  FakeMatcher, FakeRedactor, FakeScorer, fixedClock, InMemoryAdvisoryStore, InMemoryAiCallLog, InMemoryAuditLog,
  InMemoryEntitlementService, InMemoryFindingRepository, InMemoryNotificationRefRepository, InMemoryPersonalRefStore,
  InMemorySbomRepository, InMemorySecretStore, InMemoryTargetRepository, InMemoryTeamRepository, InMemoryTenantRepository,
  InMemoryVerdictCache, OrderedOwnershipResolver, RecordingLogger, RecordingNotifier, RecordingRemediator,
  ReferenceVexBuilder, referenceAutoMergePolicy, StaticAdvisoryFeed, StaticOwnershipSource, StubReleaseRiskClassifier,
} from '@cvecatcher/contracts/fakes';
import { fixtureAdvisories, fixtureAdvisoriesFor, fixtureEnrichments } from './feeds.js';
import { FIXTURE_ECOSYSTEMS, fixtureRegistryVersions, fixtureReleaseNotes } from './registry.js';
import {
  codeownersFor, FIXTURE_NOW, FIXTURE_TENANT, fixtureSbom, listRepoFiles, readRepoFile, REPO_FIXTURE_KEYS, repoFixture,
  repoFixtureByTargetId, teamIdFromOwner, type RepoFixture, type RepoFixtureKey,
} from './repos.js';
import { LenientVersionScheme } from './versions.js';

// ---------------------------------------------------------------- options & shape
export interface FakeWorldOptions {
  tenantId?: TenantId;
  /** ISO time of the fixed clock (default FIXTURE_NOW). */
  now?: string;
  /** Products granted to the tenant (default: detect, watch, fix, comply). */
  products?: Product[];
  /** Which fixture repos become targets (default: all five). */
  repos?: RepoFixtureKey[];
  /** Seed the advisory store, targets, SBOMs, teams and tenant (default true). */
  seed?: boolean;
  /** AI provider key on the tenant; 'disabled' removes ai-reachability (default 'anthropic-api'). */
  aiProvider?: AiProviderKey;
  /** Output of the fake model for every request (default: "affected", confidence 0.8). */
  aiRespond?: (req: StructuredAiRequest) => unknown;
  /** Auto-merge policy config used by evaluateAutoMerge (default DEFAULT_AUTO_MERGE_POLICY). */
  autoMergePolicy?: AutoMergePolicyConfig;
}

export const DEFAULT_AUTO_MERGE_POLICY: AutoMergePolicyConfig = {
  allowedBumps: ['patch', 'minor'],
  minRiskConfidence: 0.8,
  requireRiskAssessment: true,
  allowAiAuthored: false,
};

/** Default team for unowned assets (matches InMemoryTeamRepository's default). */
export const DEFAULT_TEAM_ID = 'security-triage';
export const AI_PROMPT_VERSION = 'reachability-testkit-v1';

export type FakeActivities = AdvisoryActivities & PlatformActivities & InventoryActivities & DetectActivities &
  TriageActivities & WatchActivities & FixActivities & NotifyActivities;

export interface ActivityCall {
  name: keyof FakeActivities;
  args: unknown[];
}

export interface FakeWorld {
  tenantId: TenantId;
  tenant: Tenant;
  ctx: TenantContext;
  logger: RecordingLogger;
  clock: ReturnType<typeof fixedClock>;
  repos: RepoFixture[];
  platform: {
    tenants: InMemoryTenantRepository;
    entitlements: InMemoryEntitlementService;
    kms: FakeKms;
    secrets: InMemorySecretStore;
    scrubber: BasicLogScrubber;
    audit: InMemoryAuditLog;
    personalRefs: InMemoryPersonalRefStore;
    findings: InMemoryFindingRepository;
    notificationRefs: InMemoryNotificationRefRepository;
  };
  advisories: {
    feeds: FactoryRegistry<AdvisorySourceKey, AdvisoryFeed>;
    store: InMemoryAdvisoryStore;
  };
  inventory: {
    targets: InMemoryTargetRepository;
    sboms: InMemorySbomRepository;
    /** Every SBOM stored through the activities or the seed, by id. */
    sbomById: Map<string, Sbom>;
    dependencyTrack: FakeDependencyTrackClient;
  };
  matching: { scheme: LenientVersionScheme; matcher: FakeMatcher; scorer: FakeScorer };
  ecosystems: FactoryRegistry<Ecosystem, EcosystemAdapter>;
  reachability: FactoryRegistry<ReachabilityKey, ReachabilityAnalyzer>;
  ai: {
    provider: FakeAiProvider;
    providers: FactoryRegistry<AiProviderKey, AiProvider>;
    redactor: FakeRedactor;
    cache: InMemoryVerdictCache;
    callLog: InMemoryAiCallLog;
    releaseRisk: StubReleaseRiskClassifier;
  };
  ownership: {
    teams: InMemoryTeamRepository;
    sources: FactoryRegistry<OwnershipSourceKey, OwnershipSource>;
    resolver: OrderedOwnershipResolver;
  };
  notify: { notifiers: FactoryRegistry<NotifierKey, Notifier>; slack: RecordingNotifier };
  remediation: {
    remediators: FactoryRegistry<RemediatorKey, Remediator>;
    renovate: RecordingRemediator;
    autoMergePolicy: AutoMergePolicy;
    policyConfig: AutoMergePolicyConfig;
    github: FakeGitHubClient;
  };
  comply: { vex: ReferenceVexBuilder };
  /** Fake implementations of every activity interface in contracts/temporal.ts. Pass to Worker.create({ activities }). */
  activities: FakeActivities;
  /** Every activity invocation, in call order (args deep-cloned). */
  activityCalls: ActivityCall[];
  /** TenantContext for another tenant, sharing the world's logger. */
  ctxFor(tenantId: TenantId): TenantContext;
  repoForTarget(targetId: string): RepoFixture | undefined;
}

// ---------------------------------------------------------------- teams
const TIER_RANK: Record<PriorityTier, number> = { low: 0, medium: 1, high: 2, critical: 3 };

export function fixtureTeams(tenantId: TenantId = FIXTURE_TENANT): Team[] {
  const ids = ['billing', 'checkout', 'data', 'growth', 'payments', 'platform', 'search', DEFAULT_TEAM_ID];
  return ids.map((id) => ({
    id, tenantId, name: id, channels: { slack: `#${id}-sec` }, notifyThreshold: 'medium' as const,
    department: id === DEFAULT_TEAM_ID ? ('security' as const) : ('engineering' as const),
    ...(id === 'payments' ? { onCallSlackGroup: 'payments-oncall' } : id === DEFAULT_TEAM_ID ? { onCallSlackGroup: 'security-oncall' } : {}),
  }));
}

// ---------------------------------------------------------------- deterministic reachability on fixture sources
const SOURCE_EXT = /\.(go|js|mjs|cjs|ts|py|java|kt)$/;

function sourceFilesFor(repo: RepoFixture, manifestPath: string | undefined): { path: string; content: string }[] {
  const dir = manifestPath?.includes('/') ? manifestPath.slice(0, manifestPath.lastIndexOf('/') + 1) : '';
  return listRepoFiles(repo.key).filter((p) => p.startsWith(dir) && SOURCE_EXT.test(p)).map((path) => ({ path, content: readRepoFile(repo.key, path) }));
}

function inputHash(analyzer: string, req: ReachabilityRequest): string {
  return sha256Hex(canonicalJson({ analyzer, advisoryId: req.advisory.id, assetId: req.finding.asset.id }));
}

/**
 * Fixture-grade call analysis: greps the target's source (in the manifest's directory) for calls to the advisory's
 * vulnerableSymbols. Deterministic, confidence 1. Returns null when the advisory names no symbols.
 */
export class FixtureCallAnalyzer implements ReachabilityAnalyzer {
  readonly calls: string[] = [];
  constructor(readonly key: Extract<ReachabilityKey, 'govulncheck' | 'osv-callanalysis'>, private readonly ecosystems: Ecosystem[]) {}
  supports(req: ReachabilityRequest): boolean {
    return !!req.finding.asset.ecosystem && this.ecosystems.includes(req.finding.asset.ecosystem) && !!repoFixtureByTargetId(req.finding.asset.location.targetId);
  }
  async analyze(req: ReachabilityRequest): Promise<Verdict | null> {
    this.calls.push(req.finding.id);
    const asset = req.finding.asset;
    const symbols = req.advisory.affected.filter((r) => r.packageName === asset.name).flatMap((r) => r.vulnerableSymbols ?? []);
    if (!symbols.length) return null;
    const repo = repoFixtureByTargetId(asset.location.targetId)!;
    const files = sourceFilesFor(repo, asset.location.manifestPath);
    const evidence: Evidence[] = [];
    for (const sym of [...new Set(symbols)].sort()) {
      const short = sym.split('.').at(-1)!;
      for (const f of files) {
        const idx = f.content.split('\n').findIndex((l) => l.includes(`${short}(`));
        if (idx >= 0) evidence.push({ kind: 'call_path', file: f.path, line: idx + 1, detail: `calls ${sym}` });
      }
    }
    const base = { confidence: 1, source: 'deterministic' as const, analyzer: this.key, inputHash: inputHash(this.key, req) };
    if (evidence.length) return { verdict: 'affected', evidence, ...base };
    return {
      verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path',
      evidence: [{ kind: 'symbol_absent', detail: `no calls to ${[...new Set(symbols)].sort().join(', ')} in ${files.length} source file(s)` }],
      ...base,
    };
  }
}

/** ai-reachability on the fakes: redact -> cache lookup -> provider -> call log -> cache. Never sees unredacted code. */
export class FakeAiReachabilityAnalyzer implements ReachabilityAnalyzer {
  readonly key = 'ai-reachability' as const;
  constructor(private readonly w: Pick<FakeWorld, 'ai' | 'clock'>, private readonly enabled: () => boolean) {}
  supports(): boolean {
    return this.enabled();
  }
  async analyze(req: ReachabilityRequest): Promise<Verdict | null> {
    const repo = repoFixtureByTargetId(req.finding.asset.location.targetId);
    const bundle: SnippetBundle = {
      files: repo ? sourceFilesFor(repo, req.finding.asset.location.manifestPath).map((f) => ({ ...f, startLine: 1 })) : [],
      notes: [`advisory ${req.advisory.id}: ${req.advisory.summary}`],
    };
    const red = await this.w.ai.redactor.redact(bundle, { maxFiles: 20, maxBytes: 200_000 });
    if (!red.ok) return null;
    const { provider, cache, callLog } = this.w.ai;
    const purlOrCpe = req.finding.asset.purl ?? req.finding.asset.cpe ?? req.finding.asset.name;
    const codeHash = sha256Hex(canonicalJson(red.bundle.files));
    const key = verdictCacheKey({ advisoryId: req.advisory.id, purlOrCpe, codeHash, promptVersion: AI_PROMPT_VERSION, modelId: provider.modelId });
    const inHash = sha256Hex(canonicalJson({ advisoryId: req.advisory.id, purlOrCpe, codeHash }));
    const at = this.w.clock.now().toISOString();
    const cached = await cache.get<Verdict>(req.ctx.tenantId, key);
    if (cached) {
      await callLog.record({ tenantId: req.ctx.tenantId, purpose: 'reachability', findingId: req.finding.id, provider: provider.key, modelId: provider.modelId, promptVersion: AI_PROMPT_VERSION, promptHash: cached.promptHash ?? '', inputHash: inHash, inputTokens: 0, outputTokens: 0, cacheHit: true, at });
      return cached;
    }
    const res = await provider.complete<{ verdict: VerdictValue; confidence: number; justification?: VexJustification; evidence?: Evidence[] }>({
      tenantId: req.ctx.tenantId, purpose: 'reachability', promptVersion: AI_PROMPT_VERSION,
      system: 'Decide whether the vulnerable code of the advisory is reachable from this code. Answer with the tool.',
      input: red.bundle,
      outputSchema: { type: 'object', required: ['verdict', 'confidence'], properties: { verdict: { enum: ['affected', 'not_affected', 'needs_human'] }, confidence: { type: 'number' } } },
      maxOutputTokens: 512,
    });
    const verdict: Verdict = {
      verdict: res.output.verdict, confidence: res.output.confidence, evidence: res.output.evidence ?? [],
      ...(res.output.justification ? { justification: res.output.justification } : {}),
      source: 'ai', analyzer: this.key, modelId: res.modelId, promptHash: res.promptHash, inputHash: inHash,
    };
    await callLog.record({ tenantId: req.ctx.tenantId, purpose: 'reachability', findingId: req.finding.id, provider: provider.key, modelId: res.modelId, promptVersion: AI_PROMPT_VERSION, promptHash: res.promptHash, inputHash: inHash, inputTokens: res.inputTokens, outputTokens: res.outputTokens, cacheHit: false, at });
    await cache.put(req.ctx.tenantId, key, verdict);
    return verdict;
  }
}

const defaultAiRespond = () => ({ verdict: 'affected', confidence: 0.8, evidence: [{ kind: 'note', detail: 'fake model: vulnerable API reachable from a request handler' }] });

// ---------------------------------------------------------------- the world
export async function buildFakeWorld(opts: FakeWorldOptions = {}): Promise<FakeWorld> {
  const tenantId = opts.tenantId ?? FIXTURE_TENANT;
  const clock = fixedClock(opts.now ?? FIXTURE_NOW);
  const logger = new RecordingLogger();
  const ctxFor = (t: TenantId): TenantContext => ({ tenantId: t, region: 'eu', logger: logger.child({ tenant_id: t }) });
  const ctx = ctxFor(tenantId);
  const repoKeys = opts.repos ?? [...REPO_FIXTURE_KEYS];
  const repos = repoKeys.map((k) => {
    const r = repoFixture(k);
    r.target.tenantId = tenantId;
    return r;
  });
  const repoForTarget = (targetId: string) => repos.find((r) => r.target.id === targetId);
  const aiProviderKey = opts.aiProvider ?? 'anthropic-api';
  const tenant: Tenant = {
    id: tenantId, name: 'Acme', region: 'eu', entitlements: (opts.products ?? ['detect', 'watch', 'fix', 'comply']).map((product) => ({ product })),
    aiProvider: aiProviderKey, aiTokenBudget: aiProviderKey === 'disabled' ? 0 : 1_000_000,
    retention: { findingsDays: 730, sbomVersionsKept: 10, appLogsDays: 30, auditLogDays: 365 }, createdAt: opts.now ?? FIXTURE_NOW,
  };

  // advisory plane
  const feeds = new FactoryRegistry<AdvisorySourceKey, AdvisoryFeed>('AdvisoryFeedFactory')
    .register(new StaticAdvisoryFeed('osv', [{ advisories: fixtureAdvisoriesFor('osv') }]))
    .register(new StaticAdvisoryFeed('ghsa', [{ advisories: fixtureAdvisoriesFor('ghsa') }]))
    .register(new StaticAdvisoryFeed('nvd', [{ advisories: fixtureAdvisoriesFor('nvd') }]))
    .register(new StaticAdvisoryFeed('kev', [{ advisories: [], enrichments: fixtureEnrichments('kev') }]))
    .register(new StaticAdvisoryFeed('epss', [{ advisories: [], enrichments: fixtureEnrichments('epss') }]));
  const store = new InMemoryAdvisoryStore();

  // matching & ecosystems
  const scheme = new LenientVersionScheme();
  const ecosystems = new FactoryRegistry<Ecosystem, EcosystemAdapter>('EcosystemFactory');
  for (const e of FIXTURE_ECOSYSTEMS) ecosystems.register(new FakeEcosystemAdapter(e, fixtureRegistryVersions(e), new LenientVersionScheme(e), fixtureReleaseNotes()));

  // ai
  const provider = new FakeAiProvider(aiProviderKey === 'disabled' ? 'disabled' : aiProviderKey, opts.aiRespond ?? defaultAiRespond, 'fake-model-1');
  const ai = {
    provider, providers: new FactoryRegistry<AiProviderKey, AiProvider>('AiProviderFactory').register(provider),
    redactor: new FakeRedactor(), cache: new InMemoryVerdictCache(), callLog: new InMemoryAiCallLog(), releaseRisk: new StubReleaseRiskClassifier(),
  };

  // ownership
  const teams = new InMemoryTeamRepository(DEFAULT_TEAM_ID);
  const codeowners = new StaticOwnershipSource('codeowners', (asset: Asset, target: Target) => {
    const repo = repoForTarget(target.id);
    if (!repo) return null;
    const rule = codeownersFor(readRepoFile(repo.key, repo.codeownersPath), asset.location.manifestPath ?? '');
    const owner = rule?.owners[0];
    return owner ? { teamId: teamIdFromOwner(owner), resolvedBy: 'codeowners', matchedRule: `CODEOWNERS:${rule.pattern} ${owner}` } : null;
  });
  const ownershipSources = new FactoryRegistry<OwnershipSourceKey, OwnershipSource>('OwnershipFactory').register(codeowners);

  // notify / remediation
  const slack = new RecordingNotifier('slack');
  const renovate = new RecordingRemediator('renovate');
  const githubFiles: Record<string, string> = {};
  const githubTeams: Record<string, { slug: string; permission: 'admin' | 'maintain' | 'push' | 'pull' }[]> = {};
  for (const r of repos) {
    for (const p of listRepoFiles(r.key)) githubFiles[`${r.target.ref}:${p}`] = readRepoFile(r.key, p);
    githubTeams[r.target.ref] = [...new Set(r.expectedFindings.map((f) => f.teamId))].sort().map((slug) => ({ slug, permission: 'push' as const }));
  }
  const policyConfig = opts.autoMergePolicy ?? DEFAULT_AUTO_MERGE_POLICY;

  const world = {
    tenantId, tenant, ctx, logger, clock, repos,
    platform: {
      tenants: new InMemoryTenantRepository(), entitlements: new InMemoryEntitlementService(), kms: new FakeKms(), secrets: new InMemorySecretStore(),
      scrubber: new BasicLogScrubber(), audit: new InMemoryAuditLog(clock), personalRefs: new InMemoryPersonalRefStore(clock),
      findings: new InMemoryFindingRepository(clock), notificationRefs: new InMemoryNotificationRefRepository(),
    },
    advisories: { feeds, store },
    inventory: { targets: new InMemoryTargetRepository(), sboms: new InMemorySbomRepository(), sbomById: new Map<string, Sbom>(), dependencyTrack: new FakeDependencyTrackClient() },
    matching: { scheme, matcher: new FakeMatcher(scheme), scorer: new FakeScorer() },
    ecosystems,
    reachability: new FactoryRegistry<ReachabilityKey, ReachabilityAnalyzer>('ReachabilityFactory'),
    ai,
    ownership: { teams, sources: ownershipSources, resolver: new OrderedOwnershipResolver(ownershipSources.list(), teams) },
    notify: { notifiers: new FactoryRegistry<NotifierKey, Notifier>('NotifierFactory').register(slack), slack },
    remediation: {
      remediators: new FactoryRegistry<RemediatorKey, Remediator>('RemediatorFactory').register(renovate), renovate,
      autoMergePolicy: referenceAutoMergePolicy, policyConfig, github: new FakeGitHubClient(githubFiles, githubTeams),
    },
    comply: { vex: new ReferenceVexBuilder() },
    activityCalls: [] as ActivityCall[],
    ctxFor, repoForTarget,
  } satisfies Omit<FakeWorld, 'activities'>;

  world.reachability
    .register(new FixtureCallAnalyzer('govulncheck', ['go']))
    .register(new FixtureCallAnalyzer('osv-callanalysis', ['npm']))
    .register(new FakeAiReachabilityAnalyzer(world, () => tenant.aiProvider !== 'disabled'));

  const full: FakeWorld = { ...world, activities: undefined as unknown as FakeActivities };
  full.activities = createFakeActivities(full);

  if (opts.seed ?? true) await seedWorld(full);
  return full;
}

/** Loads fixtures into the stores (idempotent). Called by buildFakeWorld unless `seed: false`. */
export async function seedWorld(w: FakeWorld): Promise<void> {
  await w.platform.tenants.upsert(w.tenant);
  for (const e of w.tenant.entitlements) await w.platform.entitlements.grant(w.tenantId, e);
  await w.advisories.store.upsert(fixtureAdvisories());
  for (const t of fixtureTeams(w.tenantId)) await w.ownership.teams.upsert(w.ctx, t);
  for (const r of w.repos) {
    await w.inventory.targets.upsert(w.ctx, r.target);
    if (!w.inventory.sbomById.has(fixtureSbom(r.key, { tenantId: w.tenantId }).id)) {
      const sbom = fixtureSbom(r.key, { tenantId: w.tenantId });
      await w.inventory.sboms.put(w.ctx, sbom);
      w.inventory.sbomById.set(sbom.id, sbom);
    }
  }
}

// ---------------------------------------------------------------- activities
function need<T>(v: T | null | undefined, what: string): T {
  if (v === null || v === undefined) throw new Error(`testkit activities: ${what} not found`);
  return v;
}

export function createFakeActivities(w: FakeWorld): FakeActivities {
  const ctx = (t: TenantId) => w.ctxFor(t);
  const advisoryFor = async (id: string): Promise<Advisory> => need((await w.advisories.store.get(id)) ?? (await w.advisories.store.findByAlias(id)), `advisory ${id}`);
  const findingFor = async (t: TenantId, id: string) => need(await w.platform.findings.get(ctx(t), id), `finding ${id}`);
  const targetFor = async (t: TenantId, id: string) => need(await w.inventory.targets.get(ctx(t), id), `target ${id}`);

  const impl: FakeActivities = {
    // advisory plane
    async fetchAdvisoryPage(source, cursor) {
      const page = await w.advisories.feeds.get(source).fetchSince(cursor);
      const up = await w.advisories.store.upsert(page.advisories);
      const enriched = await w.advisories.store.applyEnrichments(page.enrichments);
      return { upserted: up.inserted + up.updated, enriched, nextCursor: page.nextCursor, hasMore: page.hasMore };
    },
    async getAdvisory(id) {
      return (await w.advisories.store.get(id)) ?? (await w.advisories.store.findByAlias(id));
    },
    async listAdvisoriesModifiedSince(since, limit) {
      const advisories = await w.advisories.store.listModifiedSince(since, limit);
      return { advisories, nextCursor: advisories.at(-1)?.modified ?? null };
    },
    async advisoryHeadCursor() {
      return w.advisories.store.headCursor();
    },

    // platform
    async hasEntitlement(t, product, at) {
      return w.platform.entitlements.has(t, product, at);
    },
    async getFinding(t, id) {
      return w.platform.findings.get(ctx(t), id);
    },
    async upsertFinding(t, finding) {
      await w.platform.findings.upsert(ctx(t), finding);
    },
    async transitionFinding(t, id, to, patch) {
      return w.platform.findings.transition(ctx(t), id, to, patch);
    },
    async audit(t, action, subject, data, actor) {
      await w.platform.audit.append({ tenantId: t, actor: actor ?? { type: 'system', ref: 'testkit' }, action, subject, data });
    },

    // inventory
    async listTargets(t, ids) {
      const all = await w.inventory.targets.list(ctx(t));
      return all.filter((x) => !ids.length || ids.includes(x.id)).sort((a, b) => a.id.localeCompare(b.id));
    },
    async generateAndStoreSbom(t, targetId) {
      const repo = need(w.repoForTarget(targetId), `fixture repo for target ${targetId}`);
      const sbom = fixtureSbom(repo.key, { tenantId: t });
      const latest = await w.inventory.sboms.latest(ctx(t), targetId);
      const fingerprint = (s: Sbom) => canonicalJson([s.sourceRevision, s.components.map((c) => c.id).sort()]);
      if (latest && fingerprint(latest) === fingerprint(sbom)) return { sbomId: latest.id, changed: false };
      await w.inventory.sboms.put(ctx(t), sbom);
      w.inventory.sbomById.set(sbom.id, sbom);
      return { sbomId: sbom.id, changed: true };
    },
    async uploadSbomToDependencyTrack(t, sbomId) {
      const sbom = need(w.inventory.sbomById.get(sbomId), `sbom ${sbomId}`);
      await w.inventory.dependencyTrack.uploadSbom(ctx(t), await targetFor(t, sbom.targetId), sbom);
    },
    async latestSbom(t, targetId) {
      return w.inventory.sboms.latest(ctx(t), targetId);
    },
    async assetPresent(t, targetId, assetId) {
      const sbom = need(await w.inventory.sboms.latest(ctx(t), targetId), `sbom for ${targetId}`);
      return { sbomId: sbom.id, present: sbom.components.some((c) => c.id === assetId) };
    },

    // detect
    async matchTarget(t, targetId, advisoryIds) {
      const sbom = await w.inventory.sboms.latest(ctx(t), targetId);
      if (!sbom) return [];
      const advisories = advisoryIds === 'all'
        ? await w.advisories.store.listModifiedSince('', Number.MAX_SAFE_INTEGER)
        : (await Promise.all(advisoryIds.map((id) => impl.getAdvisory(id)))).filter((a): a is Advisory => !!a);
      return w.matching.matcher.match(sbom, advisories);
    },
    async resolveOwner(t, asset, targetId) {
      return w.ownership.resolver.resolve(ctx(t), asset, await targetFor(t, targetId));
    },
    async scoreCandidate(t, candidate) {
      const advisory = await advisoryFor(candidate.advisoryId);
      const target = await targetFor(t, candidate.asset.location.targetId);
      const scored = advisory.cvss.map((c) => c.score).filter((x): x is number => typeof x === 'number');
      const cvss = scored.length ? Math.max(...scored) : undefined;
      return w.matching.scorer.score({
        ...(cvss !== undefined ? { cvss } : {}), ...(advisory.epss ? { epss: advisory.epss.score } : {}),
        kev: !!advisory.kev, internetFacing: target.internetFacing, environment: target.environment,
        direct: candidate.asset.location.direct, malicious: !!advisory.malicious,
      });
    },

    // triage
    async analyzeReachability(t, findingId) {
      const finding = await findingFor(t, findingId);
      const advisory = await advisoryFor(finding.advisoryId);
      const repo = w.repoForTarget(finding.asset.location.targetId);
      const req: ReachabilityRequest = { ctx: ctx(t), finding, advisory, ...(repo ? { checkoutPath: `/checkouts/${repo.key}` } : {}) };
      for (const a of w.reachability.list()) {
        if (!a.supports(req)) continue;
        const v = await a.analyze(req);
        if (v) return v;
      }
      return { verdict: 'needs_human', confidence: 0, evidence: [], source: 'deterministic', analyzer: 'none', inputHash: inputHash('none', req) };
    },
    async pushVex(t, findingId) {
      const finding = await findingFor(t, findingId);
      const doc = w.comply.vex.build([finding], { author: 'cvecatcher', timestamp: w.clock.now().toISOString(), docId: `vex:${sha256Hex(finding.id).slice(0, 16)}` });
      await w.inventory.dependencyTrack.pushVex(ctx(t), await targetFor(t, finding.asset.location.targetId), ReferenceVexBuilder.serialize(doc));
    },

    // watch
    async checkFixAvailability(t, findingId, at) {
      const finding = await findingFor(t, findingId);
      const eco = finding.asset.ecosystem;
      if (!eco || !w.ecosystems.has(eco)) return null;
      const advisory = await advisoryFor(finding.advisoryId);
      const others = (await w.advisories.store.query({ ecosystem: eco, packageName: finding.asset.name })).filter((a) => a.id !== advisory.id);
      const component = w.repoForTarget(finding.asset.location.targetId)?.components.find((c) => c.purl === finding.asset.purl && c.manifestPath === finding.asset.location.manifestPath);
      return w.ecosystems.get(eco).minimalSafeUpgrade({
        packageName: finding.asset.name, currentVersion: finding.asset.version, advisory, otherAdvisories: others, now: at,
        ...(component?.constraint ? { constraint: component.constraint } : {}),
      });
    },
    async classifyReleaseRisk(t, findingId, fix) {
      const finding = await findingFor(t, findingId);
      const eco = need(finding.asset.ecosystem, 'asset ecosystem');
      const notes = await w.ecosystems.get(eco).releaseNotes(finding.asset.name, fix.currentVersion, fix.targetVersion);
      return (w.ai.releaseRisk as ReleaseRiskClassifier).classify(ctx(t), { packageName: finding.asset.name, from: fix.currentVersion, to: fix.targetVersion, notes });
    },

    // fix
    async proposeRemediation(t, findingId, fix) {
      const finding = await findingFor(t, findingId);
      const target = await targetFor(t, finding.asset.location.targetId);
      const req = { ctx: ctx(t), finding, target, fix, context: `Fixes ${finding.advisoryId} in ${finding.asset.name} ${fix.currentVersion} -> ${fix.targetVersion}` };
      const r = need(w.remediation.remediators.list().find((x) => x.supports(req)), 'remediator');
      return r.propose(req);
    },
    async attemptAiPatch() {
      return null;
    },
    async evaluateAutoMerge(_t, fix, remediation, ci) {
      return w.remediation.autoMergePolicy({ fix, remediation, ci, policy: w.remediation.policyConfig });
    },
    async mergeRemediation(t, remediation) {
      const m = need(/^https?:\/\/[^/]+\/(.+)\/pull\/(\d+)$/.exec(remediation.url), `PR url ${remediation.url}`);
      await (w.remediation.github as GitHubClient).mergePullRequest(ctx(t), m[1]!, Number(m[2]), 'squash');
    },

    // notify
    async notifyOwner(t, event) {
      const c = ctx(t);
      const teams: TeamRepository = w.ownership.teams;
      const team = (await teams.get(c, event.finding.owner.teamId)) ?? need(await teams.get(c, await teams.defaultTeamId(c)), 'default team');
      const notifier = w.notify.slack;
      const existing = await w.platform.notificationRefs.get(c, event.finding.id, notifier.key);
      if (existing) {
        await notifier.update(c, existing, event);
        return { sent: true };
      }
      if (TIER_RANK[event.finding.priority.tier] < TIER_RANK[team.notifyThreshold] && !event.mentionOnCall) return { sent: false };
      const ref = await notifier.notify(c, team, event);
      await w.platform.notificationRefs.put(c, event.finding.id, ref);
      return { sent: true };
    },
  };

  // Record every call; activities are invoked by name by the Temporal worker.
  const recorded = {} as Record<string, unknown>;
  for (const [name, fn] of Object.entries(impl) as [string, (...a: unknown[]) => Promise<unknown>][]) {
    recorded[name] = async (...args: unknown[]) => {
      w.activityCalls.push({ name: name as keyof FakeActivities, args: structuredClone(args) });
      return fn(...args);
    };
  }
  return recorded as unknown as FakeActivities;
}
