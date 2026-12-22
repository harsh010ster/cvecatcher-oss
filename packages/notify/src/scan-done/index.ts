/**
 * The "scan done" e-mail. ONE mail when the scan a person asked for finishes:
 *
 *   - asked for = the first scan after they added the repository (GitHub App or link: POST /v1/repos, /v1/repos/url,
 *     which the free scan's "keep watching" also uses) or a scan they started with "Try again"
 *     (POST /v1/scans/:targetId/retry). Those routes record a ScanDoneRequest; scheduled re-scans record nothing, so
 *     they never send it;
 *   - sent also when nothing was found ("no known vulnerabilities in P packages");
 *   - only to the person who asked, at their verified account address (Mailer `to: { userId }`), only after they opted
 *     in to optional e-mail (checked here and again by the Mailer's consent gate: `scan-done` is a `product` template
 *     with the one-click unsubscribe link);
 *   - a failed scan sends nothing (the app shows it); at most one mail per scan run (the request is taken before
 *     sending, and the Mailer idempotency key is per target + run).
 *
 * The scan's end is read from the scan tracker (scan_progress: `done` / `failed`, written by the worker) by the API's
 * hosted sweep (ScanDoneEmailService.sweep, every minute). Only a record written after the request counts.
 */
import type { Clock, Logger, Mailer, TenantContext } from '@cvecatcher/contracts';
import type { Db } from '@cvecatcher/platform-core';
import type { EmailConsent } from '../email/stores.js';

/** Why the person gets the mail: they added the repository, or pressed "Try again". */
export type ScanDoneReason = 'added' | 'retry';
export const SCAN_DONE_REASONS: readonly ScanDoneReason[] = ['added', 'retry'];

export interface ScanDoneRequest {
  tenantId: string;
  targetId: string;
  /** The person who added the repository / pressed "Try again" (account id, never an address). */
  userId: string;
  reason: ScanDoneReason;
  requestedAt: string;
}

export interface ScanDoneRequestStore {
  /** Records a request; a newer request for the same repository replaces the older one. */
  record(r: ScanDoneRequest): Promise<void>;
  /** Waiting requests, oldest first. */
  pending(limit: number): Promise<ScanDoneRequest[]>;
  /** Removes exactly this request (same requestedAt). True only for the call that removed it (claim). */
  take(r: Pick<ScanDoneRequest, 'tenantId' | 'targetId' | 'requestedAt'>): Promise<boolean>;
}

/** The repositories' scan tracker as the sweep needs it (@cvecatcher/inventory ScanProgressRecord). */
export interface ScanEnd {
  stage: string;
  updatedAt: string;
  /** done: packages in the inventory. */
  packages?: number;
}

export interface ScanDoneTiming {
  /** A request whose scan has not finished after this long is dropped. */
  maxWaitHours: number;
  /** A `failed` record is final after this long (an attempt can fail and be retried by the worker). */
  failedSettleMinutes: number;
  /** A `done` record is used once this old (the findings of the check are written right after it). */
  doneSettleSeconds: number;
  /** Clock difference tolerated between the API (requestedAt) and the worker (updatedAt). */
  clockSlackSeconds: number;
}

export const DEFAULT_SCAN_DONE_TIMING: ScanDoneTiming = { maxWaitHours: 48, failedSettleMinutes: 30, doneSettleSeconds: 60, clockSlackSeconds: 30 };

export type ScanDoneDecision = 'wait' | 'send' | 'drop-failed' | 'drop-expired';

/** What to do with a request at `now`, given the repository's latest scan record (pure). */
export function scanDoneDecision(req: Pick<ScanDoneRequest, 'requestedAt'>, end: ScanEnd | null, now: Date, t: ScanDoneTiming = DEFAULT_SCAN_DONE_TIMING): ScanDoneDecision {
  const n = now.getTime();
  const asked = Date.parse(req.requestedAt);
  const expired = n - asked > t.maxWaitHours * 3_600_000;
  // Only a record written after the request belongs to the scan that was asked for (an older `done` is the last run).
  const ended = end && Date.parse(end.updatedAt) >= asked - t.clockSlackSeconds * 1000 ? end : null;
  if (ended?.stage === 'done') {
    return n - Date.parse(ended.updatedAt) >= t.doneSettleSeconds * 1000 ? 'send' : 'wait';
  }
  if (ended?.stage === 'failed' && n - Date.parse(ended.updatedAt) >= t.failedSettleMinutes * 60_000) return 'drop-failed';
  return expired ? 'drop-expired' : 'wait';
}

/** "github.com/acme/web" (a repository added by link) -> "acme/web"; other hosts keep their name. */
export function displayRepo(ref: string): string {
  return ref.replace(/^https?:\/\//i, '').replace(/^github\.com\//i, '').replace(/\.git$/i, '');
}

/** The repository's report in the app (same link as the launch "report ready" mail). */
export function scanDoneReportUrl(app: string, targetId: string): string {
  return `${app.replace(/\/+$/, '')}/repos/${encodeURIComponent(targetId)}`;
}

/** At most one mail per scan run: the run is the `done` record's time. */
export const scanDoneIdempotencyKey = (tenantId: string, targetId: string, doneAt: string) => `scan-done:${tenantId}:${targetId}:${doneAt}`;

export interface ScanDoneEmailServiceOptions {
  requests: ScanDoneRequestStore;
  /** The repository's latest scan record, or null. */
  scanEnd(ctx: TenantContext, targetId: string): Promise<ScanEnd | null>;
  /** The repository's name and the report's summary tiles (open, with fix); null when the repository is gone. */
  report(ctx: TenantContext, targetId: string): Promise<{ repo: string; problems: number; withFix: number } | null>;
  contextFor(tenantId: string): TenantContext;
  /** Whether the person opted in to optional e-mail (LaunchUserState.optedInAt). */
  consent: EmailConsent;
  mailer: Mailer;
  /** The web app, e.g. https://app.example.com. */
  appUrl: string;
  clock: Clock;
  logger: Logger;
  timing?: Partial<ScanDoneTiming>;
}

export interface ScanDoneSweepResult {
  checked: number;
  sent: number;
  dropped: number;
  failed: number;
}

export class ScanDoneEmailService {
  private readonly timing: ScanDoneTiming;
  private readonly log: Logger;

  constructor(private readonly o: ScanDoneEmailServiceOptions) {
    this.timing = { ...DEFAULT_SCAN_DONE_TIMING, ...o.timing };
    this.log = o.logger.child({ component: 'scan-done-emails' });
  }

  /** Records who asked for a scan. Never throws (a request must not fail because of the e-mail). */
  async requested(r: ScanDoneRequest): Promise<void> {
    try {
      await this.o.requests.record(r);
    } catch (e) {
      this.log.warn('scan-done request not stored', { reason: r.reason, error: e instanceof Error ? e.name : 'unknown' });
    }
  }

  /** Sends the mail for every finished requested scan. Counts only in the result and the log. */
  async sweep(limit = 500): Promise<ScanDoneSweepResult> {
    const now = this.o.clock.now();
    const pending = await this.o.requests.pending(limit);
    const r: ScanDoneSweepResult = { checked: pending.length, sent: 0, dropped: 0, failed: 0 };
    for (const req of pending) {
      try {
        const out = await this.handle(req, now);
        if (out === 'sent') r.sent++;
        else if (out === 'dropped') r.dropped++;
      } catch (e) {
        r.failed++;
        this.log.warn('scan-done e-mail failed', { error: e instanceof Error ? e.name : 'unknown' });
      }
    }
    if (pending.length) this.log.info('scan-done sweep', { ...r });
    return r;
  }

  private async handle(req: ScanDoneRequest, now: Date): Promise<'sent' | 'dropped' | 'waiting'> {
    const ctx = this.o.contextFor(req.tenantId);
    const end = await this.o.scanEnd(ctx, req.targetId);
    const decision = scanDoneDecision(req, end, now, this.timing);
    if (decision === 'wait') return 'waiting';
    if (decision !== 'send') {
      await this.o.requests.take(req);
      this.log.info('scan-done request closed without mail', { why: decision, reason: req.reason });
      return 'dropped';
    }
    if (!(await this.o.consent.hasOptedIn(req.userId))) {
      await this.o.requests.take(req);
      this.log.info('scan-done request closed without mail', { why: 'not-opted-in', reason: req.reason });
      return 'dropped';
    }
    const report = await this.o.report(ctx, req.targetId);
    // At most once: claim first. A send that fails after the claim is not retried (logged by the caller).
    if (!(await this.o.requests.take(req))) return 'waiting';
    if (!report) {
      this.log.info('scan-done request closed without mail', { why: 'repo-gone', reason: req.reason });
      return 'dropped';
    }
    const data = {
      repo: displayRepo(report.repo), problems: report.problems, withFix: report.withFix, packages: end!.packages ?? 0,
      url: scanDoneReportUrl(this.o.appUrl, req.targetId),
    };
    const sent = await this.o.mailer.send({
      to: { userId: req.userId }, template: 'scan-done', data, idempotencyKey: scanDoneIdempotencyKey(req.tenantId, req.targetId, end!.updatedAt),
    });
    this.log.info('scan-done e-mail handled', { reason: req.reason, message_id: sent.messageId });
    return 'sent';
  }
}

// ---------------------------------------------------------------- stores

const key = (r: Pick<ScanDoneRequest, 'tenantId' | 'targetId'>) => `${r.tenantId}\0${r.targetId}`;

export class InMemoryScanDoneRequestStore implements ScanDoneRequestStore {
  readonly rows = new Map<string, ScanDoneRequest>();
  async record(r: ScanDoneRequest): Promise<void> {
    this.rows.set(key(r), { ...r });
  }
  async pending(limit: number): Promise<ScanDoneRequest[]> {
    return [...this.rows.values()].sort((a, b) => a.requestedAt.localeCompare(b.requestedAt)).slice(0, limit).map((r) => ({ ...r }));
  }
  async take(r: Pick<ScanDoneRequest, 'tenantId' | 'targetId' | 'requestedAt'>): Promise<boolean> {
    const cur = this.rows.get(key(r));
    if (!cur || Date.parse(cur.requestedAt) !== Date.parse(r.requestedAt)) return false;
    this.rows.delete(key(r));
    return true;
  }
}

const iso = (v: Date | string) => (v instanceof Date ? v.toISOString() : new Date(v).toISOString());

interface Row { tenant_id: string; target_id: string; user_id: string; reason: ScanDoneReason; requested_at: Date | string }

/** Postgres store over scan_done_requests (notify_0002_scan_done_requests.sql, in NOTIFY_MIGRATIONS). */
export class PgScanDoneRequestStore implements ScanDoneRequestStore {
  constructor(private readonly db: Db) {}

  async record(r: ScanDoneRequest): Promise<void> {
    if (!SCAN_DONE_REASONS.includes(r.reason)) throw new Error('unknown scan-done reason');
    await this.db.withPublic((sql) =>
      sql.query(
        `INSERT INTO scan_done_requests (tenant_id, target_id, user_id, reason, requested_at) VALUES ($1, $2, $3, $4, $5::timestamptz)
         ON CONFLICT (tenant_id, target_id) DO UPDATE SET user_id = EXCLUDED.user_id, reason = EXCLUDED.reason, requested_at = EXCLUDED.requested_at`,
        [r.tenantId, r.targetId, r.userId, r.reason, iso(r.requestedAt)],
      ),
    );
  }

  async pending(limit: number): Promise<ScanDoneRequest[]> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query<Row>(`SELECT tenant_id, target_id, user_id, reason, requested_at FROM scan_done_requests ORDER BY requested_at, tenant_id, target_id LIMIT $1`, [Math.max(1, Math.floor(limit))]),
    );
    return rows.map((x) => ({ tenantId: x.tenant_id, targetId: x.target_id, userId: x.user_id, reason: x.reason, requestedAt: iso(x.requested_at) }));
  }

  async take(r: Pick<ScanDoneRequest, 'tenantId' | 'targetId' | 'requestedAt'>): Promise<boolean> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query(`DELETE FROM scan_done_requests WHERE tenant_id = $1 AND target_id = $2 AND requested_at = $3::timestamptz RETURNING 1`, [r.tenantId, r.targetId, iso(r.requestedAt)]),
    );
    return rows.length > 0;
  }
}
