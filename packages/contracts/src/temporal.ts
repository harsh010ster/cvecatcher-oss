/**
 * Temporal contracts: task queues, workflow names + inputs, signals, queries and activity signatures.
 * Workflow code imports ONLY from this file + domain/state/ids (all deterministic).
 * Activity inputs/outputs must be JSON-serializable (no class instances, no TenantContext).
 */
import { defineQuery, defineSignal } from '@temporalio/workflow';
import type {
  Advisory,
  AdvisorySourceKey,
  CiResult,
  Ecosystem,
  Finding,
  FindingState,
  FixCandidate,
  MatchCandidate,
  NotificationEvent,
  Product,
  RemediationOutcome,
  RemediationRef,
  Sbom,
  Target,
  TenantId,
  Verdict,
  AutoMergeDecision,
  ReleaseRisk,
  OwnerMatch,
  Priority,
  Asset,
} from './domain.js';

// ---------- task queues ----------
export const TASK_QUEUES = {
  advisory: 'vc-advisory', // advisory plane, public data only
  detect: 'vc-detect',
  watch: 'vc-watch',
  fix: 'vc-fix',
  comply: 'vc-comply',
  ai: 'vc-ai', // rate-limited, per-tenant budgets
} as const;

// ---------- workflow names (string names so products can start each other's children without importing code) ----------
export const WORKFLOWS = {
  advisorySync: 'advisorySyncWorkflow',
  inventory: 'inventoryWorkflow',
  detect: 'detectWorkflow',
  /**
   * contracts v0.3. What the hourly detect Schedule runs: signals the tenant's single detect daemon
   * (workflowIds.detect) or starts it. Schedules suffix their workflow ids, so scheduling detectWorkflow
   * itself started a second daemon (dogfood).
   */
  detectKeepalive: 'detectKeepaliveWorkflow',
  lifecycle: 'findingLifecycleWorkflow',
  triage: 'triageWorkflow',
  fixWatch: 'fixWatchWorkflow',
  remediation: 'remediationWorkflow',
  /**
   * contracts v0.7 (watch packages, not findings): one daemon per tenant. Checks each DISTINCT watched package once
   * (registry release event or periodic sweep), then fans out to the open findings on that package. Replaces one
   * fixWatchWorkflow per finding; Temporal keeps only active work (triage waiting on a human, remediation on PR/CI).
   */
  packageWatch: 'packageWatchWorkflow',
  /** contracts v0.7: what the hourly package-watch Schedule runs (signals the daemon or starts it). */
  packageWatchKeepalive: 'packageWatchKeepaliveWorkflow',
  /** contracts v0.7: one-shot hand-over of running per-finding fix-watches to the daemon. */
  packageWatchHandover: 'packageWatchHandoverWorkflow',
} as const;

// ---------- workflow inputs / outputs ----------
export interface AdvisorySyncInput {
  source: AdvisorySourceKey;
  cursor: string | null;
}

export interface InventoryInput {
  tenantId: TenantId;
  /** Limit to these targets (push webhook); empty = all. */
  targetIds: string[];
}
export interface InventoryResult {
  sbomIds: string[];
  changedTargetIds: string[];
}

export interface DetectInput {
  tenantId: TenantId;
  /** Only re-match these targets (after inventory); empty = all targets against advisories modified since cursor. */
  targetIds: string[];
  advisoryCursor: string | null;
}

export interface LifecycleInput {
  tenantId: TenantId;
  findingId: string;
  candidate: MatchCandidate;
  owner: OwnerMatch;
  priority: Priority;
  /**
   * contracts v0.7: set when the package-watch daemon (re)starts the lifecycle because a fix was found for a passive
   * AFFECTED finding: the lifecycle goes straight to remediation (no triage, no fix-watch).
   */
  fix?: FixCandidate;
}

/** contracts v0.7: a package as the package-watch daemon sees it. */
export interface WatchedPackage {
  ecosystem: Ecosystem;
  packageName: string;
}
export interface PackageWatchInput {
  tenantId: TenantId;
  /** Packages to check first (from a registry event or a carried-over backlog), sorted. */
  pending?: WatchedPackage[];
  /** Workflow time of the last full sweep (ISO), carried over continueAsNew. */
  lastSweepAt?: string;
}
export interface PackagesReleasedSignal {
  packages: (WatchedPackage & { version?: string })[];
}

export interface TriageInput {
  tenantId: TenantId;
  findingId: string;
}
export interface TriageResult {
  state: Extract<FindingState, 'AFFECTED' | 'NOT_AFFECTED'>;
  verdict: Verdict;
}

export interface FixWatchInput {
  tenantId: TenantId;
  findingId: string;
  /** Hours between registry checks. Default 6. */
  intervalHours: number;
}
export interface FixWatchResult {
  fix: FixCandidate;
}

export interface RemediationInput {
  tenantId: TenantId;
  findingId: string;
  fix: FixCandidate;
}
export interface RemediationResult {
  state: Extract<FindingState, 'AUTO_MERGED' | 'AWAITING_REVIEW' | 'FIXED' | 'FIX_AVAILABLE'>;
  remediation?: RemediationRef;
  decision?: AutoMergeDecision;
}

// ---------- signals (sent by webhook-bridge, api, or parent workflows) ----------
export interface HumanVerdictSignal {
  verdict: 'affected' | 'not_affected';
  justification?: Verdict['justification'];
  actorRef: string; // personal_refs id
  note?: string;
}
export interface AssignSignal {
  actorRef: string;
}
export interface RegistryReleasedSignal {
  packageName: string;
  version: string;
}
export interface CiResultSignal extends CiResult {
  prId: string;
}
export interface MergedSignal {
  prId: string;
  actorRef?: string;
}
export interface EntitlementChangedSignal {
  product: Product;
  granted: boolean;
}
export interface InventoryConfirmedSignal {
  sbomId: string;
  /** false = the vulnerable version is gone from the target. */
  assetStillPresent: boolean;
}

export const signals = {
  humanVerdict: defineSignal<[HumanVerdictSignal]>('humanVerdict'),
  assign: defineSignal<[AssignSignal]>('assign'),
  registryReleased: defineSignal<[RegistryReleasedSignal]>('registryReleased'),
  ciResult: defineSignal<[CiResultSignal]>('ciResult'),
  merged: defineSignal<[MergedSignal]>('merged'),
  entitlementChanged: defineSignal<[EntitlementChangedSignal]>('entitlementChanged'),
  inventoryConfirmed: defineSignal<[InventoryConfirmedSignal]>('inventoryConfirmed'),
  /** contracts v0.7: webhook-bridge / sweep -> packageWatch daemon: these packages have new releases. */
  packagesReleased: defineSignal<[PackagesReleasedSignal]>('packagesReleased'),
  /** detect -> lifecycle: candidate re-observed (refresh priority / re-open). */
  reobserved: defineSignal<[{ priority: Priority }]>('reobserved'),
} as const;

export const queries = {
  state: defineQuery<FindingState>('state'),
  finding: defineQuery<Finding | null>('finding'),
} as const;

// ---------- activity signatures (implemented by the owning packages, wired in apps/worker) ----------
/** advisory-plane */
export interface AdvisoryActivities {
  fetchAdvisoryPage(source: AdvisorySourceKey, cursor: string | null): Promise<{ upserted: number; enriched: number; nextCursor: string | null; hasMore: boolean }>;
  getAdvisory(id: string): Promise<Advisory | null>;
  listAdvisoriesModifiedSince(since: string, limit: number): Promise<{ advisories: Advisory[]; nextCursor: string | null }>;
  /** contracts v0.3: AdvisoryStore.headCursor(). */
  advisoryHeadCursor(): Promise<string | null>;
}

/** platform-core */
export interface PlatformActivities {
  hasEntitlement(tenantId: TenantId, product: Product, at: string): Promise<boolean>;
  getFinding(tenantId: TenantId, findingId: string): Promise<Finding | null>;
  upsertFinding(tenantId: TenantId, finding: Finding): Promise<void>;
  transitionFinding(tenantId: TenantId, findingId: string, to: FindingState, patch?: Partial<Finding>): Promise<Finding>;
  audit(tenantId: TenantId, action: string, subject: { type: string; id: string }, data: Record<string, unknown>, actor?: { type: 'system' | 'ai' | 'human'; ref: string }): Promise<void>;
}

/** inventory */
export interface InventoryActivities {
  listTargets(tenantId: TenantId, targetIds: string[]): Promise<Target[]>;
  /** contracts v0.6: `deltaId` names the stored InventoryDelta when the SBOM changed (absent: compare not available). */
  generateAndStoreSbom(tenantId: TenantId, targetId: string): Promise<{ sbomId: string; changed: boolean; deltaId?: string }>;
  uploadSbomToDependencyTrack(tenantId: TenantId, sbomId: string): Promise<void>;
  latestSbom(tenantId: TenantId, targetId: string): Promise<Sbom | null>;
  assetPresent(tenantId: TenantId, targetId: string, assetId: string): Promise<{ sbomId: string; present: boolean }>;
  /**
   * contracts v0.11: records a target's final scan failure (plain reason, never a raw error) for the scan
   * tracker, after the SBOM activity's retries or a limit. Optional: an older worker does not register it.
   */
  recordScanFailure?(tenantId: TenantId, targetId: string, reason: string): Promise<void>;
}

/** matching + ownership + scoring (detect) */
export interface DetectActivities {
  matchTarget(tenantId: TenantId, targetId: string, advisoryIds: string[] | 'all'): Promise<MatchCandidate[]>;
  /**
   * contracts v0.6: targets whose latest SBOM uses a package named by any of these advisories (SbomRepository
   * targetsUsing over the advisories' package keys, CPE products included), sorted. Optional while detect migrates.
   */
  targetsAffectedBy?(tenantId: TenantId, advisoryIds: string[]): Promise<string[]>;
  resolveOwner(tenantId: TenantId, asset: Asset, targetId: string): Promise<OwnerMatch>;
  scoreCandidate(tenantId: TenantId, candidate: MatchCandidate): Promise<Priority>;
}

/** reachability + ai (triage) */
export interface TriageActivities {
  /** Runs deterministic analyzers in order, then ai-reachability if enabled & in budget. Never throws for "inconclusive". */
  analyzeReachability(tenantId: TenantId, findingId: string): Promise<Verdict>;
  pushVex(tenantId: TenantId, findingId: string): Promise<void>;
}

/** ecosystems + ai (watch) */
export interface WatchActivities {
  checkFixAvailability(tenantId: TenantId, findingId: string, at: string): Promise<FixCandidate | null>;
  classifyReleaseRisk(tenantId: TenantId, findingId: string, fix: FixCandidate): Promise<ReleaseRisk>;
  /** contracts v0.7: distinct packages of the tenant's open findings waiting for a fix (AFFECTED), sorted. */
  watchedPackages?(tenantId: TenantId): Promise<WatchedPackage[]>;
  /**
   * contracts v0.7: ONE registry lookup for the package (shared persistent cache), then the fix for every AFFECTED
   * finding on it; returns only findings that now have a fix, sorted by findingId.
   */
  checkPackageFixes?(tenantId: TenantId, pkg: WatchedPackage, at: string): Promise<{ findingId: string; fix: FixCandidate }[]>;
}

/** products/fix */
export interface FixActivities {
  proposeRemediation(tenantId: TenantId, findingId: string, fix: FixCandidate): Promise<RemediationOutcome>;
  attemptAiPatch(tenantId: TenantId, findingId: string, remediation: RemediationRef, ci: CiResult): Promise<RemediationRef | null>;
  evaluateAutoMerge(tenantId: TenantId, fix: FixCandidate, remediation: RemediationRef, ci: CiResult): Promise<AutoMergeDecision>;
  mergeRemediation(tenantId: TenantId, remediation: RemediationRef): Promise<void>;
}

/** notify */
export interface NotifyActivities {
  /** Posts or updates in place (looks up the stored MessageRef). Applies team threshold; may no-op. */
  notifyOwner(tenantId: TenantId, event: NotificationEvent): Promise<{ sent: boolean }>;
}
