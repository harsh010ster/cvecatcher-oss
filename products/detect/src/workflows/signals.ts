import { defineQuery, defineSignal } from '@temporalio/workflow';
import type { TenantId } from '@cvecatcher/contracts';
import type { MatchPage, MatchPageRequest } from './paging.js';

/**
 * Detect-local signals and queries that contracts/temporal.ts does not (yet) define.
 * TODO(contract-change): move `targetsChanged` into contracts `signals` so other senders (api, webhook-bridge) can use it.
 */
export interface TargetsChangedSignal {
  /** Targets whose SBOM changed; detect re-matches them against all advisories. */
  targetIds: string[];
  /**
   * contracts v0.6 (incremental inventory): targetId -> stored InventoryDelta id. When present, detect matches only
   * that delta's added/changed assets against all advisories (removed assets close through the lifecycle's
   * assetPresent check). Targets without an entry are re-matched in full, as before.
   */
  deltas?: Record<string, string>;
}

/** inventory -> detect: these targets have a new SBOM. */
export const targetsChanged = defineSignal<[TargetsChangedSignal]>('targetsChanged');

export interface DetectStatus {
  advisoryCursor: string | null;
  pendingTargetIds: string[];
  rounds: number;
  candidates: number;
}

/** detect: cursor and backlog, for operators. */
export const detectStatus = defineQuery<DetectStatus>('detectStatus');

// ------------------------------------------------------------------------------------------ WP-75 incremental matching

/**
 * WP-75 activities (registered by createDetectActivities; implementation in src/activities/affected.ts). Types live
 * here because workflow code may import only siblings. `targetsAffectedBy` is the contracts v0.6
 * DetectActivities member; `matchDeltaPage` is local until the contract carries it (see the PR's contract-change
 * requests).
 */
export interface IncrementalDetectActivities {
  /** Targets whose latest SBOM uses a package named by any of these advisories (package -> targets index), sorted. */
  targetsAffectedBy(tenantId: TenantId, advisoryIds: string[]): Promise<string[]>;
  /**
   * matchTargetPage restricted to the assets the given InventoryDeltas added or changed (`added` + `changed[].after`),
   * against all advisories; same page order and keyset cursor. Falls back to the full target (`scope: 'full'`) when a
   * delta cannot be read.
   */
  matchDeltaPage(tenantId: TenantId, targetId: string, deltaIds: string[], page: MatchPageRequest): Promise<DeltaMatchPage>;
}

export interface DeltaMatchPage extends MatchPage {
  /** 'delta': only the deltas' assets were matched; 'full': a delta was missing, the whole target was matched. */
  scope: 'delta' | 'full';
}

/** patched() id: step 1 matches only a delta's assets when targetsChanged names one. */
export const DELTA_MATCH_PATCH = 'wp75-delta-match';
/** patched() id: step 2 matches only targetsAffectedBy(advisories) instead of every target. */
export const AFFECTED_TARGETS_PATCH = 'wp75-affected-targets';
/** A target with more pending deltas than this is re-matched in full (one match instead of many small ones). */
export const MAX_PENDING_DELTAS_PER_TARGET = 16;
