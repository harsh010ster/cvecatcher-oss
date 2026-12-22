/**
 * The single import seam to the product packages (detect, watch, fix). Every other file in apps/worker reaches the products
 * only through `PRODUCT_MODULES` below. `ProductDeps` is the superset of dependencies the worker builds.
 */
import { fileURLToPath } from 'node:url';
import type {
  InventoryDeltaRepository,
  ActivityContextFactory,
  AdvisoryStore,
  AiCallLog,
  AiProvider,
  AiProviderKey,
  AuditLog,
  AutoMergePolicy,
  Clock,
  DependencyTrackClient,
  Ecosystem,
  EcosystemAdapter,
  EntitlementService,
  FactoryRegistry,
  FindingRepository,
  GitHostRegistry,
  GitHubClient,
  HttpClient,
  LimitGuard,
  Logger,
  Matcher,
  OwnershipResolver,
  ReachabilityAnalyzer,
  ReachabilityKey,
  Redactor,
  ReleaseRiskClassifier,
  Remediator,
  RemediatorKey,
  SbomRepository,
  Scorer,
  SecretStore,
  TargetRepository,
  TeamRepository,
  TenantId,
  TenantRepository,
  VerdictCache,
  VersionScheme,
  VexBuilder,
} from '@cvecatcher/contracts';
import type {
  DetectActivities,
  FixActivities,
  NotifyActivities,
  PlatformActivities,
  TriageActivities,
  WatchActivities,
} from '@cvecatcher/contracts/temporal';

/** Everything the worker wires once; each product picks what it needs. Contract interfaces only. */
export interface ProductDeps {
  context: ActivityContextFactory;
  logger: Logger;
  clock: Clock;
  tenants: TenantRepository;
  entitlements: EntitlementService;
  findings: FindingRepository;
  audit: AuditLog;
  secrets: SecretStore;
  platform: PlatformActivities;
  notify: NotifyActivities;
  advisories: AdvisoryStore;
  targets: TargetRepository;
  sboms: SbomRepository;
  dependencyTrack: DependencyTrackClient;
  github: GitHubClient;
  /** WP-99 (hosted): the target's own Git host client (GitHub targets -> `github`). Absent = `github` everywhere. */
  git?: GitHostRegistry;
  /** WP-99 (hosted): the tenant's plan (auto-fix gate). */
  plan?: LimitGuard;
  matcher: Matcher;
  scorer: Scorer;
  schemes: FactoryRegistry<Ecosystem, VersionScheme>;
  /** Registry HTTP (parent-bump metadata for Watch). */
  http: HttpClient;
  ownership: OwnershipResolver;
  teams: TeamRepository;
  /** Ordered: deterministic analyzers first, then ai-reachability when AI is enabled. */
  reachability: FactoryRegistry<ReachabilityKey, ReachabilityAnalyzer>;
  vex: VexBuilder;
  ecosystems: FactoryRegistry<Ecosystem, EcosystemAdapter>;
  releaseRisk: ReleaseRiskClassifier;
  remediators: FactoryRegistry<RemediatorKey, Remediator>;
  autoMergePolicy: AutoMergePolicy;
  aiProviders: FactoryRegistry<AiProviderKey, AiProvider>;
  /** Resolves the tenant's AI provider; null when AI is disabled (air-gap, provider "disabled", budget 0). */
  aiProviderFor(tenantId: TenantId): Promise<AiProvider | null>;
  triageUnanalyzed: 'affected' | 'needs_human';
  redactor: Redactor;
  verdictCache: VerdictCache;
  aiCallLog: AiCallLog;
  /** Per-scan coverage statistics (detect writes them next to the detect.coverage_gaps audit event). */
  coverageStats?: CoverageStatsStore;
  /** Stored check history and the daily-check e-mail rule (passed through to detect). */
  checkHistory?: DetectActivityDeps['checkHistory'];
  checkEmail?: DetectActivityDeps['checkEmail'];
  /** A saved report per completed scan (passed through to detect). */
  scanReports?: DetectActivityDeps['scanReports'];
  /** Scan tracker progress; detect's recordCheck marks a scan done. */
  scanProgress?: DetectActivityDeps['scanProgress'];
  sourceCheckout?: DetectActivityDeps['sourceCheckout'];
  /** Wave 8: stored inventory deltas, so detect matches only what a push changed. */
  inventoryDeltas?: InventoryDeltaRepository;
  /** The Temporal client, bound after the worker connects (activities are built before that). */
  temporalClient?: () => Promise<TemporalClientLike>;
}

// ------------------------------------------------------------------ real product modules (wired at Wave 2 integration)
export { detectWorkflowsPath, createDetectActivities, type DetectActivityDeps } from '@cvecatcher/detect';
export { watchWorkflowsPath, createWatchActivities, type WatchActivityDeps } from '@cvecatcher/watch';
export { fixWorkflowsPath, createFixActivities, type FixActivityDeps } from '@cvecatcher/fix';
import { createDetectActivities, detectWorkflowsPath, type CoverageStatsStore, type DetectActivityDeps } from '@cvecatcher/detect';
import { createNpmParentMetadata, createPackageWatchHandoverActivities, createWatchActivities, temporalFixWatchDirectory, watchWorkflowsPath, type HandoverTemporalClientLike as TemporalClientLike, type WatchActivityDeps } from '@cvecatcher/watch';
import { Context as ActivityContext } from '@temporalio/activity';
import { createMavenParentMetadata } from '@cvecatcher/ecosystems';
import { createFixActivities, fixWorkflowsPath, type FixActivityDeps } from '@cvecatcher/fix';

// Adapters from the worker's superset to each product's deps (field names differ slightly).
const toDetectDeps = (d: ProductDeps): DetectActivityDeps => ({ ...d, contextFor: d.context, reachability: d.reachability.list(), unanalyzedPolicy: d.triageUnanalyzed });
/**
 * Watch gets manifest access (declared constraints) and WP-40 remediation planning (parent bumps for transitive
 * findings, version families, relocations). Until 2026-11-28 neither was passed, so the worker ran the plain minimal
 * safe upgrade only and transitive findings had no parent bump in production.
 */
export const toWatchDeps = (d: ProductDeps): WatchActivityDeps => ({
  ...d,
  manifests: { targets: d.targets, github: d.github, sboms: d.sboms, ...(d.git ? { git: d.git } : {}) },
  remediation: {
    schemes: d.schemes,
    // One metadata cache per call (WatchRemediationDeps contract): npm (lockfile graph) and Maven (WP-65 resolveSubtree).
    metadata: (e) => (e === 'npm'
      ? createNpmParentMetadata(d.http)
      : e === 'maven' && d.ecosystems.has('maven')
        ? createMavenParentMetadata({ http: d.http, compare: (a, b) => d.schemes.get('maven').compare(a, b), logger: d.logger, versions: (n) => d.ecosystems.get('maven').listVersions(n) })
        : undefined),
  },
});
const toFixDeps = (d: ProductDeps): FixActivityDeps => ({ ...d, contextFor: d.context, policy: d.autoMergePolicy });

export interface ProductModule<A extends object> {
  readonly workflowsPath: string;
  createActivities(deps: ProductDeps): A;
}

export interface ProductModules {
  detect: ProductModule<DetectActivities & TriageActivities>;
  watch: ProductModule<WatchActivities>;
  fix: ProductModule<FixActivities>;
}

export const PRODUCT_MODULES: ProductModules = {
  detect: { workflowsPath: detectWorkflowsPath, createActivities: (d) => createDetectActivities(toDetectDeps(d)) },
  watch: {
    workflowsPath: watchWorkflowsPath,
    createActivities: (d) => ({
      ...createWatchActivities(toWatchDeps(d)),
      // One-shot hand-over of running per-finding fix-watches to the package-watch daemon.
      ...(d.temporalClient
        ? createPackageWatchHandoverActivities({
            findings: d.findings, context: d.context,
            temporal: temporalFixWatchDirectory(async () => d.temporalClient!()),
            heartbeat: (x) => { try { ActivityContext.current().heartbeat(x); } catch { /* outside an activity (tests) */ } },
          })
        : {}),
    }),
  },
  fix: { workflowsPath: fixWorkflowsPath, createActivities: (d) => createFixActivities(toFixDeps(d)) },
};
