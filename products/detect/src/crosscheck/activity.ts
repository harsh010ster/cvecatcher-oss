/**
 * One cross-check of one repo (an activity body; the worker wires it, see the PR's "Integrator wiring").
 * Opt-in per workspace: when the workspace has not opted in, nothing is read from GitHub and nothing is stored.
 */
import type { Clock, Finding, FindingRepository, FindingState, TenantContext } from '@cvecatcher/contracts';
import {
  compareWithDependabot, countCrosscheck, crosscheckFindingOf,
  type CrosscheckComponent, type CrosscheckCounts, type CrosscheckFinding, type DependabotAlertLike,
} from './compare.js';
import type { CrosscheckRunStatus, CrosscheckStore } from './store.js';

/** platform-core's DependabotAlertsResult, structurally (detect does not import it until the barrel exports it). */
export type DependabotAlertsResultLike =
  | { status: 'ok'; alerts: DependabotAlertLike[]; truncated: boolean }
  | { status: 'not-permitted' }
  | { status: 'disabled' }
  | { status: 'not-found' };

export interface DependabotAlertsSource {
  listOpenAlerts(ctx: TenantContext, repo: string): Promise<DependabotAlertsResultLike>;
}

export interface CrosscheckDeps {
  store: CrosscheckStore;
  alerts: DependabotAlertsSource;
  /** Our current findings of the target (see openFindingsOfTarget). */
  findings(ctx: TenantContext, targetId: string): Promise<CrosscheckFinding[]>;
  /** Our current inventory of the target, to give a version to only-Dependabot rows. Optional. */
  inventory?(ctx: TenantContext, targetId: string): Promise<CrosscheckComponent[]>;
  aliasesOf?: (id: string) => readonly string[];
  clock: Clock;
}

export interface CrosscheckInput {
  targetId: string;
  /** "owner/name" on GitHub. Used for the one API call; never stored or logged. */
  repo: string;
  /** Stable per run (the workflow passes e.g. the SBOM id or the schedule tick), so a retried activity replaces its rows. */
  runId: string;
}

export type CrosscheckOutcome =
  | { status: 'skipped'; reason: 'not-opted-in' }
  | { status: CrosscheckRunStatus; counts: CrosscheckCounts; unconfirmed: number };

export async function runCrosscheck(ctx: TenantContext, deps: CrosscheckDeps, input: CrosscheckInput): Promise<CrosscheckOutcome> {
  if (!(await deps.store.isEnabled(ctx))) return { status: 'skipped', reason: 'not-opted-in' };
  const at = deps.clock.now().toISOString();
  const res = await deps.alerts.listOpenAlerts(ctx, input.repo);
  const empty: CrosscheckCounts = { both: 0, onlyDependabot: 0, onlyCvecatcher: 0 };
  if (res.status !== 'ok') {
    await deps.store.recordRun(ctx, { targetId: input.targetId, runId: input.runId, recordedAt: at, status: res.status, rows: [] });
    ctx.logger.info('dependabot cross-check unavailable', { status: res.status });
    return { status: res.status, counts: empty, unconfirmed: 0 };
  }
  const [findings, inventory] = await Promise.all([
    deps.findings(ctx, input.targetId),
    deps.inventory ? deps.inventory(ctx, input.targetId) : Promise.resolve([]),
  ]);
  const rows = compareWithDependabot({ alerts: res.alerts, findings, inventory, ...(deps.aliasesOf ? { aliasesOf: deps.aliasesOf } : {}) });
  const status: CrosscheckRunStatus = res.truncated ? 'truncated' : 'ok';
  await deps.store.recordRun(ctx, { targetId: input.targetId, runId: input.runId, recordedAt: at, status, rows });
  const { total } = countCrosscheck(rows);
  ctx.logger.info('dependabot cross-check recorded', { status, both: total.both, only_dependabot: total.onlyDependabot, only_cvecatcher: total.onlyCvecatcher });
  return { status, counts: total, unconfirmed: total.onlyDependabot };
}

/** Every state but FIXED: a finding we triaged as NOT_AFFECTED still means we saw the vulnerable package. */
export const CROSSCHECK_FINDING_STATES: readonly FindingState[] = [
  'NEW', 'NOT_AFFECTED', 'AFFECTED', 'NEEDS_HUMAN', 'FIX_AVAILABLE', 'PR_OPEN', 'AUTO_MERGED', 'AWAITING_REVIEW',
];

/** Adapter from the FindingRepository contract: pages listByState and keeps the target's findings. */
export function openFindingsOfTarget(repo: FindingRepository, pageSize = 500): CrosscheckDeps['findings'] {
  return async (ctx, targetId) => {
    const out: Finding[] = [];
    let cursor: string | undefined;
    for (;;) {
      const page = await repo.listByState(ctx, [...CROSSCHECK_FINDING_STATES], { limit: pageSize, ...(cursor ? { cursor } : {}) });
      out.push(...page.items.filter((f) => f.asset.location.targetId === targetId));
      if (!page.cursor) break;
      cursor = page.cursor;
    }
    return out.map(crosscheckFindingOf);
  };
}
