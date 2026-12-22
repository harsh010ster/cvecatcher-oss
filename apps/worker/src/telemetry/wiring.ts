/**
 * Worker telemetry wiring. Detect and Fix are product packages the worker composes but does not own, so the
 * events are emitted by decorating their activities in compose.ts (the activity is where the outcome is known):
 *
 * - inventory.generateAndStoreSbom (one target scanned): scan_completed with component/gap counts per ecosystem and the
 *   duration; first_scan_completed for the workspace's first one; scan_failed with the error class on the final attempt
 *   only (Temporal retries the rest, so a retried failure is not a failed scan).
 * - fix.proposeRemediation returning a PR: fix_pr_opened.
 * - fix.attemptAiPatch (only ever called after a red CI run) and fix.evaluateAutoMerge with a red CI result that did not
 *   go through ai-patch (non-breaking fixes): fix_pr_failed_ci, so each PR's first red CI counts once.
 * - platform.audit of `pr.merged` (a person merged) or `pr.auto_merged`: fix_pr_merged.
 *
 * Events carry the workspace id and enumerations/counts only: never a repo, target, finding, package, PR or user id.
 * Every emission happens after the wrapped activity settles, in the background: it never delays, fails or changes an
 * activity's result.
 */
import { Context as ActivityContext } from '@temporalio/activity';
import type {
  ActivityContextFactory, Clock, CiResult, Ecosystem, EventSink, FindingRepository, FixCandidate, Logger, RemediationRef, Sbom, TenantId,
} from '@cvecatcher/contracts';
import { NON_RETRYABLE } from '@cvecatcher/contracts';
import type { FixActivities, InventoryActivities, PlatformActivities } from '@cvecatcher/contracts/temporal';
import type { Db } from '@cvecatcher/platform-core';
import { createWorkerTelemetry, scanFailureReason, type WorkerTelemetry } from './index.js';

/**
 * Attempts of the inventory activities (detect's LONG_ACTIVITY_OPTIONS: maximumAttempts 10). A failure on an earlier
 * attempt is retried by Temporal and is not a failed scan yet.
 */
export const SCAN_MAX_ATTEMPTS = 10;

/** Is this the workspace's first completed scan? Claimed at most once per workspace and process. */
export interface FirstScanLedger {
  claimFirst(tenantId: TenantId): Promise<boolean>;
}

/**
 * Reads product_events (RLS, the workspace's own rows): no scan_completed / first_scan_completed yet means first.
 * The in-process claim covers events still in the sink's buffer and concurrent targets of one inventory run. Two
 * worker processes can both claim it in the same minute; insights use each workspace's earliest event, so a rare
 * duplicate does not change any number.
 */
export class PgFirstScanLedger implements FirstScanLedger {
  private readonly claimed = new Set<TenantId>();
  constructor(private readonly db: Db) {}
  async claimFirst(tenantId: TenantId): Promise<boolean> {
    if (this.claimed.has(tenantId)) return false;
    this.claimed.add(tenantId);
    const { rows } = await this.db.withTenant(tenantId, (sql) =>
      sql.query<{ n: number }>(
        `SELECT 1 AS n FROM product_events WHERE tenant_id = $1 AND name IN ('scan_completed', 'first_scan_completed') LIMIT 1`,
        [tenantId],
      ),
    );
    return rows.length === 0;
  }
}

/** In memory (tests, and deployments without product telemetry). */
export class InMemoryFirstScanLedger implements FirstScanLedger {
  private readonly claimed = new Set<TenantId>();
  constructor(seen: Iterable<TenantId> = []) { for (const t of seen) this.claimed.add(t); }
  async claimFirst(tenantId: TenantId): Promise<boolean> {
    if (this.claimed.has(tenantId)) return false;
    this.claimed.add(tenantId);
    return true;
  }
}

/** The current activity attempt (1-based), or undefined outside a Temporal activity. */
export type AttemptOf = () => number | undefined;

/** True when Temporal will not retry this failure: a non-retryable error, or the last attempt. */
export function isFinalFailure(err: unknown, attempt: number | undefined, maxAttempts = SCAN_MAX_ATTEMPTS): boolean {
  if (attempt === undefined) return true; // not under Temporal: nothing retries it
  if (err && typeof err === 'object') {
    if ((err as { nonRetryable?: unknown }).nonRetryable === true) return true;
    const name = String((err as { name?: unknown }).name ?? '');
    const type = String((err as { type?: unknown }).type ?? '');
    if ((NON_RETRYABLE as readonly string[]).includes(name) || (NON_RETRYABLE as readonly string[]).includes(type)) return true;
  }
  return attempt >= maxAttempts;
}

export interface TelemetryWiringOptions {
  sink: EventSink;
  clock: Clock;
  logger: Logger;
  findings: FindingRepository;
  context: ActivityContextFactory;
  firstScan: FirstScanLedger;
  /** Default: Temporal's Context.current().info.attempt (undefined outside an activity). */
  attempt?: AttemptOf;
}

export interface TelemetryWiring {
  readonly telemetry: WorkerTelemetry;
  inventory(a: InventoryActivities): InventoryActivities;
  fix(a: FixActivities): FixActivities;
  platform(a: PlatformActivities): PlatformActivities;
  /** Resolves when every background emission started so far has been handed to the sink (tests, shutdown). */
  idle(): Promise<void>;
}

/** Remediation id -> ecosystem, filled when this process opens or patches a PR (bounded). */
class RemediationEcosystems {
  private readonly map = new Map<string, Ecosystem | undefined>();
  set(key: string, e: Ecosystem | undefined): void {
    this.map.delete(key);
    this.map.set(key, e);
    if (this.map.size > 10_000) this.map.delete(this.map.keys().next().value as string);
  }
  get(key: string): { hit: boolean; value: Ecosystem | undefined } {
    return this.map.has(key) ? { hit: true, value: this.map.get(key) } : { hit: false, value: undefined };
  }
}

const MERGED_ACTIONS = new Set(['pr.merged', 'pr.auto_merged']);
const MAX_LOOKUP_PAGES = 20;

export function createTelemetryWiring(o: TelemetryWiringOptions): TelemetryWiring {
  const telemetry = createWorkerTelemetry({ sink: o.sink, clock: o.clock, logger: o.logger });
  const attemptOf: AttemptOf = o.attempt ?? defaultAttempt;
  const pending = new Set<Promise<void>>();
  const remediations = new RemediationEcosystems();
  const prKey = (tenantId: TenantId, r: Pick<RemediationRef, 'provider' | 'id'>) => `${tenantId}\u0000${r.provider}\u0000${r.id}`;

  /** Runs `f` in the background; failures are logged by class only (messages may hold ids or paths). */
  const later = (event: string, f: () => Promise<void>): void => {
    const p = f().catch((e: unknown) => o.logger.warn('product event dropped', { event, error: e instanceof Error ? e.name : 'unknown' }));
    pending.add(p);
    void p.finally(() => pending.delete(p));
  };

  const findingEcosystem = async (tenantId: TenantId, findingId: string): Promise<Ecosystem | undefined> => {
    const f = await o.findings.get(await o.context(tenantId), findingId);
    return f?.tenantId === tenantId ? f.asset.ecosystem : undefined;
  };

  /** The open PR's finding (PR_OPEN), when this process did not open the PR itself. */
  const remediationEcosystem = async (tenantId: TenantId, r: RemediationRef): Promise<Ecosystem | undefined> => {
    const cached = remediations.get(prKey(tenantId, r));
    if (cached.hit) return cached.value;
    const ctx = await o.context(tenantId);
    let cursor: string | null = null;
    for (let page = 0; page < MAX_LOOKUP_PAGES; page++) {
      const res: { items: { tenantId: TenantId; remediation?: RemediationRef; asset: { ecosystem?: Ecosystem } }[]; cursor: string | null } =
        await o.findings.listByState(ctx, ['PR_OPEN'], { limit: 500, ...(cursor ? { cursor } : {}) });
      const hit = res.items.find((f) => f.tenantId === tenantId && f.remediation?.id === r.id && f.remediation.provider === r.provider);
      if (hit) return hit.asset.ecosystem;
      cursor = res.cursor;
      if (!cursor) break;
    }
    return undefined;
  };

  const failedCi = (tenantId: TenantId, eco: () => Promise<Ecosystem | undefined>) =>
    later('fix_pr_failed_ci', async () => {
      const ecosystem = await eco();
      telemetry.fixPrFailedCi({ tenantId, ...(ecosystem ? { ecosystem } : {}) });
    });

  return {
    telemetry,

    inventory(a) {
      return {
        ...a,
        async generateAndStoreSbom(tenantId, targetId) {
          const started = o.clock.now().getTime();
          let result: Awaited<ReturnType<InventoryActivities['generateAndStoreSbom']>>;
          try {
            result = await a.generateAndStoreSbom(tenantId, targetId);
          } catch (err) {
            if (isFinalFailure(err, attemptOf())) {
              const durationMs = o.clock.now().getTime() - started;
              telemetry.scanFailed({ tenantId, reason: scanFailureReason(err), durationMs });
            }
            throw err;
          }
          const durationMs = o.clock.now().getTime() - started;
          later('scan_completed', async () => {
            // Counts are read from the stored SBOM; nothing of it but ecosystems and counts leaves this function.
            const sbom: Sbom | null = await a.latestSbom(tenantId, targetId);
            const first = await o.firstScan.claimFirst(tenantId);
            telemetry.scanCompleted({
              tenantId, durationMs, first,
              components: sbom?.components ?? [],
              ...(sbom?.gaps ? { coverageGaps: sbom.gaps } : {}),
            });
          });
          return result;
        },
      };
    },

    fix(a) {
      return {
        ...a,
        async proposeRemediation(tenantId, findingId, fix: FixCandidate) {
          const out = await a.proposeRemediation(tenantId, findingId, fix);
          if (out.kind === 'pr') {
            const pr = out;
            later('fix_pr_opened', async () => {
              const ecosystem = await findingEcosystem(tenantId, findingId);
              remediations.set(prKey(tenantId, pr), ecosystem);
              telemetry.fixPrOpened({ tenantId, ...(ecosystem ? { ecosystem } : {}) });
            });
          }
          return out;
        },
        async attemptAiPatch(tenantId, findingId, remediation: RemediationRef, ci: CiResult) {
          // remediationWorkflow calls this only after a red CI run on a breaking fix: that red run counts here, once,
          // when the activity settles for good (success, or a failure Temporal will not retry).
          let out: RemediationRef | null;
          try {
            out = await a.attemptAiPatch(tenantId, findingId, remediation, ci);
          } catch (err) {
            if (ci.status === 'failure' && isFinalFailure(err, attemptOf())) failedCi(tenantId, () => findingEcosystem(tenantId, findingId));
            throw err;
          }
          if (ci.status === 'failure') failedCi(tenantId, () => findingEcosystem(tenantId, findingId));
          return out;
        },
        async evaluateAutoMerge(tenantId, fix: FixCandidate, remediation: RemediationRef, ci: CiResult) {
          const decision = await a.evaluateAutoMerge(tenantId, fix, remediation, ci);
          // Breaking fixes with a red CI already went through attemptAiPatch (counted there); count the rest here.
          if (ci.status === 'failure' && fix.risk?.breaking !== true && remediation.kind === 'pr') {
            failedCi(tenantId, () => remediationEcosystem(tenantId, remediation));
          }
          return decision;
        },
      };
    },

    platform(a) {
      return {
        ...a,
        async audit(tenantId, action, subject, data, actor) {
          await a.audit(tenantId, action, subject, data, actor);
          if (MERGED_ACTIONS.has(action) && subject.type === 'finding') {
            later('fix_pr_merged', async () => {
              const ecosystem = await findingEcosystem(tenantId, subject.id);
              telemetry.fixPrMerged({ tenantId, ...(ecosystem ? { ecosystem } : {}), ...(action === 'pr.auto_merged' ? { auto: true } : {}) });
            });
          }
        },
      };
    },

    async idle() {
      while (pending.size) await Promise.allSettled([...pending]);
    },
  };
}

/** Temporal's activity attempt (1-based); undefined outside an activity (tests, admin). */
function defaultAttempt(): number | undefined {
  try {
    return ActivityContext.current().info.attempt;
  } catch {
    return undefined;
  }
}
