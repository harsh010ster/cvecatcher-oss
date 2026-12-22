/**
 * WP-124 check history (contracts v0.12 CheckRecord), activity side.
 *
 * recordCheck writes one CheckRecord per check of a target, quiet ones included: new, fixed and escalated finding ids
 * computed against the previous check of the same target. The previous check's `state` (finding ids still matched,
 * exploited ones, EPSS) is the comparison base, so the diff is exact:
 *   - new       = matched now, not matched by the previous check (a finding that was fixed and is matched again is new
 *                 again: the report shows it as "back again");
 *   - fixed     = matched by the previous check, not any more (upgrade landed, or the advisory was withdrawn);
 *   - escalated = matched by both, and became exploited (KEV, malicious) or its EPSS rose by more than 0.1.
 * The first check of a target has nothing to compare with: no new, fixed or escalated ids.
 *
 * When the fix-available e-mail is wired (`checkEmail.fixAvailable`), every check (daily re-match or
 * scan) also stores which open findings have an advisory-linked fixed version (`state.fixable`) and mails, once per
 * repository and check, the findings that were open at the previous check without a fix and have one now. A previous
 * state without `fixable` (older rows, the first check after deploy) only sets the baseline: nothing is sent.
 *
 * After a daily re-match, the design's e-mail rules apply (notify's checkEmail, WP-123): an alert to the owning team for
 * `alert` (now exploited, or critical with a fix), nothing now otherwise (the weekly summary carries the rest).
 */
import type { CheckHistoryRepository, CheckRecord, Finding, FindingRepository, InventoryDeltaRepository, SbomRepository, TenantContext, TenantId } from '@cvecatcher/contracts';
import type { CheckedFinding, CheckHistoryActivities, RecordCheckInput, RecordCheckResult } from '../workflows/checks.js';

/** EPSS rise that counts as "got more urgent". */
export const EPSS_ESCALATION = 0.1;

/** What one check saw (platform-core's CheckState). */
export interface CheckStateLike {
  open: string[];
  exploited: string[];
  epss: Record<string, number>;
  /** Of `open`: finding ids with an advisory-linked fixed version (platform-core CheckState.fixable). Absent = unknown. */
  fixable?: string[];
}

/**
 * The check history store detect writes: the contract plus the stored comparison base (PgCheckHistoryRepository in
 * platform-core). Without `latestState`, every check is recorded without a diff (as a first check).
 */
export interface CheckHistoryStore extends CheckHistoryRepository {
  record(ctx: TenantContext, check: CheckRecord & { state?: CheckStateLike }): Promise<void>;
  latestState?(ctx: TenantContext, targetId: string, opts?: { excludeCheckId?: string }): Promise<{ check: CheckRecord; state: CheckStateLike | null } | null>;
}

/** notify's CheckChanges / CheckEmail, structurally (detect does not depend on notify). */
export interface CheckEmailChanges {
  newFindings: readonly Finding[];
  nowExploited: readonly Finding[];
  fixed: number;
}
export type CheckEmailDecision = { send: 'none' } | { send: 'alert'; findings: Finding[] } | { send: 'digest' };

/** Daily-check e-mails. apps/worker wires `decide: checkEmail` from @cvecatcher/notify and the finding-alert sender. */
export interface DailyCheckEmail {
  decide(changes: CheckEmailChanges): CheckEmailDecision;
  /** Sends the existing finding alert to each finding's owning team (idempotent per finding and recipient). */
  alert(ctx: TenantContext, findings: readonly Finding[]): Promise<void>;
  /**
   * A new finding's lifecycle writes it just after the match: wait this long for it before deciding. Default 5 tries,
   * 2 s apart. A finding still missing is left to its own lifecycle notification and the weekly summary.
   */
  findingWait?: { tries: number; delayMs: number };
  /** Test seam. */
  sleep?: (ms: number) => Promise<void>;
  /**
   * One "fixes now available" e-mail per repository and check, listing `findings` (open at the
   * previous check without a fixed version, with one now; suppressed and not-affected ones left out). Only called with
   * a non-empty list; must be idempotent per check (a retried activity calls it again with the same checkId). When
   * absent, no `fixable` state is stored.
   */
  fixAvailable?(ctx: TenantContext, input: FixAvailableInput): Promise<void>;
}

/** What recordCheck hands to the fix-available sender. */
export interface FixAvailableInput {
  targetId: string;
  checkId: string;
  checkedAt: string;
  kind: CheckRecord['kind'];
  findings: readonly Finding[];
}

export interface CheckActivityDeps {
  contextFor: (tenantId: TenantId) => Promise<TenantContext>;
  checkHistory?: CheckHistoryStore;
  checkEmail?: DailyCheckEmail;
  findings: Pick<FindingRepository, 'get'>;
  sboms: Pick<SbomRepository, 'latest'>;
  inventoryDeltas?: InventoryDeltaRepository;
  /** Everything the target matches now (used when a delta check cannot be carried over from the previous state). */
  fullMatch(ctx: TenantContext, tenantId: TenantId, targetId: string): Promise<CheckedFinding[]>;
  /**
   * The scan tracker's progress (@cvecatcher/inventory ScanProgressStore, structurally). A 'scan' check is the
   * end of a scan: its target is marked done with its package count. Errors never fail the check.
   */
  scanProgress?: ScanDoneSink;
  /**
   * Every completed scan saves a report (platform-core's scan reports, wired in apps/worker). Called
   * after a 'scan' check is recorded, with the findings it matched as stored then. Errors never fail the check.
   */
  scanReports?: ScanReportSink;
}

/** What a completed scan hands to the scan reports (structural: detect does not depend on the report store). */
export interface ScanSnapshotInput {
  targetId: string;
  checkId: string;
  checkedAt: string;
  revision: string | null;
  /** The findings the scan matched, as stored when it finished. */
  findings: readonly Finding[];
  /** Matched finding ids not readable yet (their lifecycle had not written them). */
  missing: number;
}
export interface ScanReportSink {
  snapshot(ctx: TenantContext, input: ScanSnapshotInput): Promise<void>;
}

/** The part of @cvecatcher/inventory's ScanProgressStore recordCheck writes (no package dependency from detect). */
export interface ScanDoneSink {
  put(ctx: TenantContext, record: { targetId: string; stage: 'done'; packages?: number; updatedAt: string }): Promise<void>;
}

const sortedUnique = (xs: Iterable<string>): string[] => [...new Set(xs)].sort();

/** The asset id inside a finding id (`finding:{tenant}|{advisory}|{asset}|{team}`), or null when it cannot be told. */
export function assetIdOfFinding(findingId: string): string | null {
  const parts = findingId.split('|');
  return parts.length === 4 && parts[0]!.startsWith('finding:') ? parts[2]! : null;
}

/** The state of a full match. */
export function stateOf(matched: readonly CheckedFinding[]): CheckStateLike {
  const byId = new Map<string, CheckedFinding>();
  for (const m of matched) {
    const prev = byId.get(m.findingId);
    // Same finding matched twice (two affected ranges): exploited if either says so, the higher EPSS.
    byId.set(m.findingId, prev ? { findingId: m.findingId, exploited: prev.exploited || m.exploited, ...maxEpss(prev.epss, m.epss) } : m);
  }
  const open = sortedUnique(byId.keys());
  const epss: Record<string, number> = {};
  for (const id of open) {
    const e = byId.get(id)!.epss;
    if (typeof e === 'number' && Number.isFinite(e)) epss[id] = e;
  }
  return { open, exploited: open.filter((id) => byId.get(id)!.exploited), epss };
}

function maxEpss(a: number | undefined, b: number | undefined): { epss?: number } {
  const xs = [a, b].filter((x): x is number => typeof x === 'number' && Number.isFinite(x));
  return xs.length ? { epss: Math.max(...xs) } : {};
}

/**
 * A delta check: the previous state, minus every finding on an asset the deltas touched (added, removed, changed before
 * or after), plus what the delta match found. Findings on untouched assets keep their previous exploited/EPSS values.
 */
export function carryOver(prev: CheckStateLike, touchedAssetIds: ReadonlySet<string>, matched: readonly CheckedFinding[]): CheckStateLike {
  const kept = prev.open.filter((id) => {
    const asset = assetIdOfFinding(id);
    return asset === null || !touchedAssetIds.has(asset);
  });
  const exploited = new Set(prev.exploited);
  const carried: CheckedFinding[] = kept.map((id) => ({ findingId: id, exploited: exploited.has(id), ...(id in prev.epss ? { epss: prev.epss[id]! } : {}) }));
  return stateOf([...carried, ...matched]);
}

/** A fixed version linked to an advisory (that is what Finding.fix holds). */
export const hasFix = (f: Finding): boolean => typeof f.fix?.targetVersion === 'string' && f.fix.targetVersion.trim() !== '';

/**
 * The `fixable` ids of the current check. `loaded` are the open findings as stored now; an open id that could not be read
 * keeps its previous status, and one never seen before counts as fixable, so a finding read late never looks like a
 * fix that just arrived.
 */
export function fixableIds(cur: CheckStateLike, loaded: readonly Finding[], prev: CheckStateLike | null): string[] {
  const byId = new Map(loaded.map((f) => [f.id, f]));
  const prevOpen = new Set(prev?.open ?? []);
  const prevFixable = prev?.fixable ? new Set(prev.fixable) : null;
  return sortedUnique(cur.open.filter((id) => {
    const f = byId.get(id);
    if (f) return hasFix(f);
    return !(prevFixable && prevOpen.has(id) && !prevFixable.has(id));
  }));
}

/**
 * Findings that gained a fix since the previous check: in `cur.fixable`, open at the previous check and not fixable then.
 * Nothing when either state has no `fixable` (baseline). Suppressed findings and those decided FIXED or NOT_AFFECTED are
 * left out; so are findings not readable now or without a fix.
 */
export function newlyFixable(prev: CheckStateLike | null, cur: CheckStateLike, loaded: readonly Finding[]): Finding[] {
  if (!prev?.fixable || !cur.fixable) return [];
  const prevOpen = new Set(prev.open);
  const prevFixable = new Set(prev.fixable);
  const byId = new Map(loaded.map((f) => [f.id, f]));
  return cur.fixable.flatMap((id) => {
    if (!prevOpen.has(id) || prevFixable.has(id)) return [];
    const f = byId.get(id);
    if (!f || !hasFix(f)) return [];
    if (f.state === 'FIXED' || f.state === 'NOT_AFFECTED') return [];
    if ((f as Finding & { suppression?: unknown }).suppression) return [];
    return [f];
  });
}

/** new / fixed / escalated between two states. `prev` null = first check: nothing to compare. */
export function diffStates(prev: CheckStateLike | null, cur: CheckStateLike): { newIds: string[]; fixedIds: string[]; escalatedIds: string[] } {
  if (!prev) return { newIds: [], fixedIds: [], escalatedIds: [] };
  const before = new Set(prev.open);
  const now = new Set(cur.open);
  const wasExploited = new Set(prev.exploited);
  const isExploited = new Set(cur.exploited);
  const escalatedIds = cur.open.filter((id) => {
    if (!before.has(id)) return false;
    if (isExploited.has(id) && !wasExploited.has(id)) return true;
    const a = prev.epss[id];
    const b = cur.epss[id];
    return typeof b === 'number' && b - (typeof a === 'number' ? a : 0) > EPSS_ESCALATION;
  });
  return {
    newIds: cur.open.filter((id) => !before.has(id)),
    fixedIds: prev.open.filter((id) => !now.has(id)),
    escalatedIds,
  };
}

export function createCheckActivities(deps: CheckActivityDeps): CheckHistoryActivities {
  const sleep = deps.checkEmail?.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));

  async function currentState(ctx: TenantContext, tenantId: TenantId, input: RecordCheckInput, prev: CheckStateLike | null): Promise<CheckStateLike> {
    if (input.scope === 'full') return stateOf(input.matched);
    const ids = sortedUnique(input.deltaIds ?? []);
    const touched = new Set<string>();
    let complete = !!prev && ids.length > 0 && !!deps.inventoryDeltas;
    for (const id of complete ? ids : []) {
      const d = await deps.inventoryDeltas!.get(ctx, id);
      if (!d || d.targetId !== input.targetId) {
        complete = false;
        break;
      }
      for (const a of [...d.added, ...d.removed]) touched.add(a.id);
      for (const c of d.changed) {
        touched.add(c.before.id);
        touched.add(c.after.id);
      }
    }
    if (complete) return carryOver(prev!, touched, input.matched);
    ctx.logger.info('delta check cannot carry over the previous check; matching the whole target', { target_id: input.targetId, deltas: ids.length });
    return stateOf(await deps.fullMatch(ctx, tenantId, input.targetId));
  }

  /** Findings by id; new ones may still be on their way (their lifecycle writes them). */
  async function load(ctx: TenantContext, ids: readonly string[], wait: boolean): Promise<Finding[]> {
    const found = new Map<string, Finding>();
    const cfg = deps.checkEmail?.findingWait ?? { tries: 5, delayMs: 2000 };
    const tries = wait ? Math.max(1, Math.trunc(cfg.tries)) : 1;
    for (let attempt = 0; attempt < tries; attempt++) {
      if (attempt > 0) await sleep(Math.max(0, cfg.delayMs));
      for (const id of ids) {
        if (found.has(id)) continue;
        const f = await deps.findings.get(ctx, id);
        if (f && f.tenantId === ctx.tenantId) found.set(id, f);
      }
      if (found.size === ids.length) break;
    }
    if (found.size < ids.length) ctx.logger.info('some findings of the check are not written yet; left to their lifecycle', { missing: ids.length - found.size });
    return ids.flatMap((id) => (found.has(id) ? [found.get(id)!] : []));
  }

  async function markScanDone(ctx: TenantContext, input: RecordCheckInput): Promise<void> {
    try {
      const sbom = await deps.sboms.latest(ctx, input.targetId);
      await deps.scanProgress!.put(ctx, {
        targetId: input.targetId, stage: 'done', updatedAt: input.checkedAt, ...(sbom ? { packages: sbom.components.length } : {}),
      });
    } catch (e) {
      ctx.logger.warn('scan progress not stored', { target_id: input.targetId, error: e instanceof Error ? e.name : 'unknown' });
    }
  }

  /** The scan's report. Waits briefly for findings still being written; never fails the check. */
  async function saveReport(ctx: TenantContext, input: RecordCheckInput, cur: CheckStateLike, revision: string | null): Promise<void> {
    try {
      const findings = await load(ctx, cur.open, true);
      await deps.scanReports!.snapshot(ctx, { targetId: input.targetId, checkId: input.checkId, checkedAt: input.checkedAt, revision, findings, missing: cur.open.length - findings.length });
    } catch (e) {
      ctx.logger.warn('scan report not saved', { target_id: input.targetId, error: e instanceof Error ? e.name : 'unknown' });
    }
  }

  return {
    async recordCheck(tenantId, input): Promise<RecordCheckResult> {
      const base = await deps.contextFor(tenantId);
      const ctx = { ...base, logger: base.logger.child({ component: 'detect-activities', activity: 'recordCheck' }) };
      if (input.kind === 'scan' && deps.scanProgress) await markScanDone(ctx, input);
      const store = deps.checkHistory;
      if (!store) return { checkId: input.checkId, newCount: 0, fixedCount: 0, escalatedCount: 0, email: 'none' };

      const previous = store.latestState ? await store.latestState(ctx, input.targetId, { excludeCheckId: input.checkId }) : null;
      const prev = previous?.state ?? null;
      let cur = await currentState(ctx, tenantId, input, prev);
      // Which open findings have a fix now (no wait: a finding still being written keeps its status).
      const fixMail = deps.checkEmail?.fixAvailable;
      let openFindings: Finding[] = [];
      if (fixMail) {
        try {
          openFindings = await load(ctx, cur.open, false);
          cur = { ...cur, fixable: fixableIds(cur, openFindings, prev) };
        } catch (e) {
          ctx.logger.warn('open findings not readable; fix baseline not stored', { target_id: input.targetId, error: e instanceof Error ? e.name : 'unknown' });
        }
      }
      const { newIds, fixedIds, escalatedIds } = diffStates(prev, cur);
      const sbom = await deps.sboms.latest(ctx, input.targetId);
      const record: CheckRecord & { state: CheckStateLike } = {
        tenantId, targetId: input.targetId, checkId: input.checkId, checkedAt: input.checkedAt, kind: input.kind,
        ...(sbom?.sourceRevision ? { revision: sbom.sourceRevision } : {}),
        counts: { open: cur.open.length, exploited: cur.exploited.length },
        newFindingIds: newIds, fixedFindingIds: fixedIds, escalatedFindingIds: escalatedIds, state: cur,
      };
      await store.record(ctx, record);
      if (input.kind === 'scan' && deps.scanReports) await saveReport(ctx, input, cur, sbom?.sourceRevision ?? null);
      let fixesNow = 0;
      if (fixMail) {
        const gained = newlyFixable(prev, cur, openFindings);
        fixesNow = gained.length;
        if (gained.length) {
          try {
            await fixMail.call(deps.checkEmail, ctx, { targetId: input.targetId, checkId: input.checkId, checkedAt: input.checkedAt, kind: input.kind, findings: gained });
          } catch (e) {
            ctx.logger.warn('fix-available e-mail failed', { target_id: input.targetId, error: e instanceof Error ? e.name : 'unknown' });
          }
        }
      }

      let email: RecordCheckResult['email'] = 'none';
      if (input.kind === 'daily-match' && deps.checkEmail) {
        const exploitedNow = new Set(cur.exploited);
        const nowExploitedIds = escalatedIds.filter((id) => exploitedNow.has(id));
        const newFindings = await load(ctx, newIds, true);
        const nowExploited = await load(ctx, nowExploitedIds, false);
        const decision = deps.checkEmail.decide({ newFindings, nowExploited, fixed: fixedIds.length });
        email = decision.send;
        if (decision.send === 'alert') await deps.checkEmail.alert(ctx, decision.findings);
      }
      ctx.logger.info('check recorded', {
        target_id: input.targetId, kind: input.kind, scope: input.scope, open: record.counts.open, exploited: record.counts.exploited,
        new: newIds.length, fixed: fixedIds.length, escalated: escalatedIds.length, email, first: !previous,
        ...(fixMail ? { fixes_now_available: fixesNow } : {}),
      });
      return { checkId: input.checkId, newCount: newIds.length, fixedCount: fixedIds.length, escalatedCount: escalatedIds.length, email };
    },
  };
}
