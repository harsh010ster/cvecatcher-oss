/**
 * Package-watch types, constants and the status query. No side effects: safe to import outside the sandbox.
 */
import { defineQuery } from '@temporalio/workflow';
import type { PackageWatchInput, WatchedPackage } from '@cvecatcher/contracts/temporal';

/** Full sweep over every watched package of the tenant, in hours. */
export const DEFAULT_SWEEP_INTERVAL_HOURS = 24;
/** Packages checked in parallel (one checkPackageFixes activity each). */
export const DEFAULT_PACKAGE_CONCURRENCY = 4;
/** Package checks per run before continueAsNew (one check ~ 3 events + ~12 per fix found). */
export const DEFAULT_PACKAGE_CHECKS_PER_RUN = 200;
/** Must match the activities' DEFAULT_MAX_FIXES_PER_CALL: a full result means "more may be waiting", re-check soon. */
export const DEFAULT_FIX_BATCH_LIMIT = 500;
/**
 * WP-124 (fix advice is free on every plan), patched() id. With it the daemon checks packages
 * for every workspace; only workspaces holding Watch get what Watch sells: the alert when a fix ships (notifyOwner) and
 * the release-risk classification (AI). Histories recorded before it replay the Watch-only behaviour.
 */
export const FREE_FIX_ADVICE_PATCH = 'wp124-free-fix-advice';
/** Entitlement answers are reused for this long (workflow time) before asking again. */
export const ENTITLEMENT_TTL_MS = 3600 * 1000;

/** PackageWatchInput (contracts) plus Watch-internal knobs, carried across continueAsNew. */
export interface PackageWatchWorkflowInput extends PackageWatchInput {
  sweepIntervalHours?: number;
  concurrency?: number;
  continueAsNewAfter?: number;
  /** checkPackageFixes result size that means "truncated": the package is queued again. */
  fixBatchLimit?: number;
  /** Totals of earlier runs (set by continueAsNew; for the status query). */
  totalsBefore?: PackageWatchTotals;
}

export interface PackageWatchTotals {
  /** checkPackageFixes calls = registry lookups (one per package and check). */
  checks: number;
  sweeps: number;
  /** Findings moved AFFECTED -> FIX_AVAILABLE. */
  fixesFound: number;
  /** Lifecycles started (or nudged) with LifecycleInput.fix for remediation. */
  lifecyclesStarted: number;
  /** packagesReleased signals received. */
  releaseSignals: number;
  /** Package checks that failed after retries (re-checked by the next sweep). */
  failedChecks: number;
}

export type PackageWatchPhase = 'starting' | 'checking' | 'idle' | 'not_entitled';

export interface PackageWatchStatus {
  phase: PackageWatchPhase;
  /** Event-driven packages waiting to be checked (checked before the sweep). */
  backlog: number;
  /** Packages of the running sweep not checked yet. */
  sweepRemaining: number;
  /** Workflow time of the start of the last full sweep. */
  lastSweepAt: string | null;
  lastCheckedAt: string | null;
  checksThisRun: number;
  totals: PackageWatchTotals;
}

export const emptyTotals = (): PackageWatchTotals => ({ checks: 0, sweeps: 0, fixesFound: 0, lifecyclesStarted: 0, releaseSignals: 0, failedChecks: 0 });

/** Watch-local query: progress of the tenant's package-watch daemon. */
export const packageWatchStatusQuery = defineQuery<PackageWatchStatus>('packageWatchStatus');

export const packageKey = (p: WatchedPackage): string => `${p.ecosystem}\u0000${p.packageName}`;

/** Deduplicated, sorted by ecosystem then package name (code-point order, locale-independent). */
export function sortPackages(ps: readonly WatchedPackage[]): WatchedPackage[] {
  const byKey = new Map<string, WatchedPackage>();
  for (const p of ps) byKey.set(packageKey(p), { ecosystem: p.ecosystem, packageName: p.packageName });
  return [...byKey.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, p]) => p);
}

/** Result of the one-shot fix-watch hand-over. */
export interface HandoverResult {
  /** The tenant's package-watch daemon was running (nothing is cancelled otherwise). */
  daemonRunning: boolean;
  /** fixWatch workflows cancelled (their package is watched by the daemon). */
  cancelled: number;
  /** fixWatch workflows left running (finding not AFFECTED, no ecosystem, or not found). */
  kept: number;
  /** fixWatch workflows that closed between listing and cancelling. */
  gone: number;
  /** Distinct packages signalled to the daemon before their fix-watches were cancelled. */
  packagesSignalled: number;
}

/** Watch-local activities for the hand-over (Temporal visibility + cancel); wired in apps/worker. */
export interface PackageWatchHandoverActivities {
  handOverFixWatches(tenantId: string, at: string): Promise<HandoverResult>;
}
