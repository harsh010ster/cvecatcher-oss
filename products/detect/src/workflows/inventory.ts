import { ApplicationFailure, ParentClosePolicy, getExternalWorkflowHandle, log, patched, startChild } from '@temporalio/workflow';
import { WORKFLOWS, type DetectInput, type InventoryInput, type InventoryResult } from '@cvecatcher/contracts/temporal';
import { workflowIds } from '@cvecatcher/contracts';
import { targetsChanged, type TargetsChangedSignal } from './signals.js';
import { inventory, mapBounded, sortedUnique, isAlreadyStarted } from './shared.js';
import { SCAN_BUDGET_PATCH, inventoryScan, scanFailureReason, scanFailureSummary, scanProgress } from './scan-failure.js';

/** Optional knobs on top of the contract input. */
export interface InventoryOptions {
  /** Max SBOM generations in flight. Default 4. */
  concurrency?: number;
}

const DEFAULT_CONCURRENCY = 4;

/**
 * patched() id: every scanned target goes to detect, the unchanged ones too (no delta, so a full
 * re-match). Before, only targets whose SBOM changed were sent, so a rescan of an unchanged repository recorded no
 * 'scan' check and saved no scan report.
 */
export const SCAN_ALL_TARGETS_PATCH = 'scan-report-unchanged-targets';

/**
 * Generates and stores an SBOM per target (bounded parallelism), uploads the changed ones to Dependency-Track,
 * then tells the tenant's detect workflow which targets changed (signal, or start it when it is not running).
 */
export async function inventoryWorkflow(input: InventoryInput & InventoryOptions): Promise<InventoryResult> {
  const targets = await inventory.listTargets(input.tenantId, input.targetIds);
  const ids = sortedUnique(targets.map((t) => t.id));
  // WP-128 (patch wp128-scan-budgets): heartbeats, bounded retries, and a failed target no longer stops the others; the
  // workflow fails afterwards with each target's plain reason (recorded for the scan tracker too).
  const budgets = patched(SCAN_BUDGET_PATCH);
  const failures: { targetId: string; reason: string }[] = [];
  const outcomes = await mapBounded(ids, input.concurrency ?? DEFAULT_CONCURRENCY, async (targetId) => {
    if (!budgets) return { targetId, ...(await inventory.generateAndStoreSbom(input.tenantId, targetId)) };
    try {
      return { targetId, ...(await inventoryScan.generateAndStoreSbom(input.tenantId, targetId)) };
    } catch (err) {
      const reason = scanFailureReason(err);
      failures.push({ targetId, reason });
      log.warn('scan failed', { target_id: targetId });
      try {
        await scanProgress.recordScanFailure(input.tenantId, targetId, reason);
      } catch {
        // older worker without the activity, or the store is down: the workflow failure still carries the reason
      }
      return null;
    }
  });
  const results = outcomes.filter((r): r is NonNullable<typeof r> => r !== null);
  const changed = results.filter((r) => r.changed);
  await mapBounded(changed, input.concurrency ?? DEFAULT_CONCURRENCY, (r) => inventory.uploadSbomToDependencyTrack(input.tenantId, r.sbomId));
  const changedTargetIds = changed.map((r) => r.targetId);
  // contracts v0.6: targetId -> stored InventoryDelta id, so detect can match only what changed.
  const deltas: Record<string, string> = {};
  for (const r of changed) if (r.deltaId) deltas[r.targetId] = r.deltaId;
  const notifyIds = patched(SCAN_ALL_TARGETS_PATCH) ? sortedUnique(results.map((r) => r.targetId)) : changedTargetIds;
  if (notifyIds.length) await notifyDetect(input.tenantId, notifyIds, deltas);
  if (failures.length) {
    failures.sort((a, b) => (a.targetId < b.targetId ? -1 : a.targetId > b.targetId ? 1 : 0));
    throw ApplicationFailure.nonRetryable(scanFailureSummary(failures), 'ScanFailed', { failures });
  }
  return { sbomIds: results.map((r) => r.sbomId), changedTargetIds };
}

/**
 * Workflow code cannot signalWithStart, so: signal the running detect workflow; if there is none, start it
 * on this task queue (vc-detect; abandoned, so it outlives this run) with the changed targets as its first batch; if a concurrent start won, signal again.
 */
export async function notifyDetect(tenantId: string, targetIds: string[], deltas: Record<string, string> = {}): Promise<void> {
  const workflowId = workflowIds.detect(tenantId);
  const signal: TargetsChangedSignal = Object.keys(deltas).length ? { targetIds, deltas } : { targetIds };
  try {
    await getExternalWorkflowHandle(workflowId).signal(targetsChanged, signal);
    return;
  } catch {
    // not running (or closed): start it below
  }
  // TODO(contract-change): DetectInput has no `deltas` yet (contracts v0.6 only adds it to the signal); carried as an extra field.
  const args: DetectInput & Pick<TargetsChangedSignal, 'deltas'> = { tenantId, targetIds, advisoryCursor: null, ...(signal.deltas ? { deltas: signal.deltas } : {}) };
  try {
    await startChild(WORKFLOWS.detect, {
      workflowId,
      args: [args],
      parentClosePolicy: ParentClosePolicy.ABANDON,
    });
  } catch (err) {
    if (!isAlreadyStarted(err)) throw err;
    await getExternalWorkflowHandle(workflowId).signal(targetsChanged, signal);
  }
}

/**
 * contracts v0.3 detectKeepaliveWorkflow: what the hourly detect Schedule runs. Signals the tenant's single detect
 * daemon (workflowIds.detect) with no targets, or starts it if it is not running (e.g. after a terminate).
 * Never runs detection itself, so a Schedule can never create a second daemon.
 */
export async function detectKeepaliveWorkflow(input: { tenantId: string }): Promise<void> {
  await notifyDetect(input.tenantId, []);
}
