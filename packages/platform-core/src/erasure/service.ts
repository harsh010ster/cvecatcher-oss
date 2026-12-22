/**
 * Self-service deletion, end to end:
 *   request (typed confirmation checked by the API) -> 7-day undo window -> run (ErasureEngine) -> ledger entry ->
 *   signed receipt (stored + emailed) -> request closed with its ids cleared.
 * `reapplyLedger` is the restore procedure: it deletes again whatever a restored backup brought back.
 */
import type { Clock, Logger, TenantId } from '@cvecatcher/contracts';
import type { Db } from '../runtime/index.js';
import { ErasureEngine, type AccountErasureDeps } from './engine.js';
import type { DeletionLedger, SubjectHasher, SubjectKind } from './ledger.js';
import { RECEIPT_STATEMENTS, RECEIPT_VERSION, type DeletionReceiptBody, type PgReceiptStore, type ReceiptSigner, type SignedReceipt } from './receipt.js';
import { ErasureConflictError, type ErasureRequest, type PgErasureRequestStore } from './requests.js';
import { randomBytes } from 'node:crypto';

export const DEFAULT_UNDO_WINDOW_DAYS = 7;

/** Emails about deletion. Implemented over the contracts Mailer in apps/worker/src/erasure (templates: see README). */
export interface ErasureNotifier {
  scheduled(input: { requestId: string; scope: SubjectKind; to: { userId: string }; executeAfter: string }): Promise<void>;
  /** `to` is an address captured before an account was erased (the user row no longer has one). */
  completed(input: { requestId: string; scope: SubjectKind; to: { userId: string } | { email: string }; receiptId: string; receiptToken: string }): Promise<void>;
}

export interface DataRightsServiceOptions {
  db: Db;
  engine: ErasureEngine;
  requests: PgErasureRequestStore;
  receipts: PgReceiptStore;
  signer: ReceiptSigner;
  ledger: DeletionLedger;
  hasher: SubjectHasher;
  logger: Logger;
  clock?: Clock;
  notifier?: ErasureNotifier;
  undoWindowDays?: number;
  /** For account deletion. `getUser` gives the address to send the receipt to before it is erased. */
  accounts?: AccountErasureDeps['accounts'] & { getUser(userId: string): Promise<{ email: string } | null> };
  accountDeps?: Omit<AccountErasureDeps, 'accounts'>;
}

export interface RunOutcome {
  requestId: string;
  status: 'completed' | 'failed' | 'skipped';
  receiptId?: string;
}

export class DataRightsService {
  private readonly clock: Clock;
  private readonly logger: Logger;
  private readonly windowMs: number;

  constructor(private readonly o: DataRightsServiceOptions) {
    this.clock = o.clock ?? { now: () => new Date() };
    this.logger = o.logger.child({ component: 'data-rights' });
    this.windowMs = (o.undoWindowDays ?? DEFAULT_UNDO_WINDOW_DAYS) * 86_400_000;
  }

  private now(): string {
    return this.clock.now().toISOString();
  }

  subjectHash(kind: SubjectKind, id: string): string {
    return this.o.hasher.hash(kind, id);
  }

  async requestWorkspaceDeletion(input: { tenantId: TenantId; requestedBy: string; notifyUserId: string | null }): Promise<ErasureRequest> {
    return this.request('workspace', input.tenantId, input.requestedBy, input.notifyUserId);
  }

  async requestAccountDeletion(input: { userId: string; requestedBy: string }): Promise<ErasureRequest> {
    return this.request('account', input.userId, input.requestedBy, input.userId);
  }

  private async request(scope: SubjectKind, id: string, requestedBy: string, notifyUserId: string | null): Promise<ErasureRequest> {
    const subjectHash = this.subjectHash(scope, id);
    if (await this.o.ledger.has(scope, subjectHash)) throw new ErasureConflictError('already_requested', 'already deleted');
    const now = this.clock.now();
    const req = await this.o.requests.create({
      scope,
      tenantId: scope === 'workspace' ? (id as TenantId) : null,
      userId: scope === 'account' ? id : null,
      subjectHash,
      requestedBy,
      notifyUserId,
      requestedAt: now.toISOString(),
      executeAfter: new Date(now.getTime() + this.windowMs).toISOString(),
    });
    if (notifyUserId && this.o.notifier) {
      await this.o.notifier.scheduled({ requestId: req.id, scope, to: { userId: notifyUserId }, executeAfter: req.executeAfter }).catch((e: unknown) => {
        this.logger.warn('deletion-scheduled email failed', { error: e instanceof Error ? e.name : 'unknown' });
      });
    }
    this.logger.info('deletion requested', { scope, request_id: req.id, execute_after: req.executeAfter });
    return req;
  }

  /** The open or latest request of a workspace / person. */
  async status(scope: SubjectKind, id: string): Promise<ErasureRequest | null> {
    return this.o.requests.latestFor(this.subjectHash(scope, id));
  }

  /** Undo within the window. */
  async cancel(scope: SubjectKind, id: string): Promise<ErasureRequest> {
    const open = await this.o.requests.latestFor(this.subjectHash(scope, id));
    if (!open || open.status !== 'pending') throw new ErasureConflictError('not_found', 'no pending deletion');
    const out = await this.o.requests.cancel(open.id, this.now());
    this.logger.info('deletion cancelled', { scope, request_id: out.id });
    return out;
  }

  /** Runs every request whose undo window has closed (the worker's hourly sweep). */
  async runDue(limit = 20): Promise<RunOutcome[]> {
    const out: RunOutcome[] = [];
    for (const r of await this.o.requests.due(this.now(), limit)) out.push(await this.run(r.id));
    return out;
  }

  async run(requestId: string): Promise<RunOutcome> {
    const req = await this.o.requests.claim(requestId, this.now());
    if (!req) return { requestId, status: 'skipped' };
    try {
      const receipt = req.scope === 'workspace' ? await this.runWorkspace(req) : await this.runAccount(req);
      return { requestId, status: 'completed', receiptId: receipt.body.receiptId };
    } catch (e) {
      await this.o.requests.fail(req.id);
      this.logger.error('deletion run failed; will retry', { request_id: req.id, error: e instanceof Error ? e.name : 'unknown' });
      return { requestId, status: 'failed' };
    }
  }

  private async runWorkspace(req: ErasureRequest): Promise<SignedReceipt> {
    const tenantId = req.tenantId!;
    const result = await this.o.engine.eraseWorkspace(tenantId);
    return this.finish(req, tenantId, { deleted: result.deleted, external: result.external, retained: result.retained }, req.notifyUserId ? { userId: req.notifyUserId } : null);
  }

  private async runAccount(req: ErasureRequest): Promise<SignedReceipt> {
    const userId = req.userId!;
    const user = this.o.accounts ? await this.o.accounts.getUser(userId) : null;
    const email = user?.email || null;
    const deleted = await this.o.engine.eraseAccount({ userId, email }, { ...this.o.accountDeps, ...(this.o.accounts ? { accounts: this.o.accounts } : {}) });
    return this.finish(req, userId, { deleted, external: [], retained: [] }, email ? { email } : null);
  }

  private async finish(
    req: ErasureRequest,
    subjectId: string,
    parts: Pick<DeletionReceiptBody, 'deleted' | 'external' | 'retained'>,
    to: { userId: string } | { email: string } | null,
  ): Promise<SignedReceipt> {
    const completedAt = this.now();
    await this.o.ledger.append({ kind: req.scope, subjectHash: req.subjectHash, erasedAt: completedAt });
    const body: DeletionReceiptBody = {
      version: RECEIPT_VERSION,
      receiptId: `rcpt_${randomBytes(12).toString('hex')}`,
      kind: req.scope,
      subjectId,
      subjectHash: req.subjectHash,
      requestedAt: req.requestedAt,
      completedAt,
      deleted: parts.deleted,
      external: parts.external,
      retained: parts.retained,
      statements: [...RECEIPT_STATEMENTS],
    };
    const signed = this.o.signer.sign(body);
    const { token } = await this.o.receipts.put(signed, completedAt);
    await this.o.requests.complete(req.id, body.receiptId, completedAt);
    if (to && this.o.notifier) {
      await this.o.notifier.completed({ requestId: req.id, scope: req.scope, to, receiptId: body.receiptId, receiptToken: token }).catch((e: unknown) => {
        this.logger.warn('deletion-completed email failed', { error: e instanceof Error ? e.name : 'unknown' });
      });
    }
    this.logger.info('deletion completed', { scope: req.scope, request_id: req.id, receipt_id: body.receiptId });
    return signed;
  }

  /**
   * Restore procedure: after restoring any database backup, run this BEFORE serving traffic. Every workspace and
   * person present in the restored database whose hash is in the ledger is deleted again (no new receipt: the
   * original one stands), and their restored requests are closed.
   */
  async reapplyLedger(): Promise<{ workspaces: number; accounts: number }> {
    const entries = await this.o.ledger.list();
    const ws = new Set(entries.filter((e) => e.kind === 'workspace').map((e) => e.subjectHash));
    const acc = new Set(entries.filter((e) => e.kind === 'account').map((e) => e.subjectHash));
    const now = this.now();
    let workspaces = 0;
    let accounts = 0;
    for (const tenantId of await this.candidateTenants()) {
      const h = this.subjectHash('workspace', tenantId);
      if (!ws.has(h)) continue;
      await this.o.engine.eraseWorkspace(tenantId);
      await this.o.requests.closeErased(h, now);
      workspaces++;
    }
    for (const u of await this.candidateUsers()) {
      const h = this.subjectHash('account', u.id);
      if (!acc.has(h)) continue;
      await this.o.engine.eraseAccount({ userId: u.id, email: u.email }, { ...this.o.accountDeps, ...(this.o.accounts ? { accounts: this.o.accounts } : {}) });
      await this.o.requests.closeErased(h, now);
      accounts++;
    }
    this.logger.info('deletion ledger re-applied', { entries: entries.length, workspaces, accounts });
    return { workspaces, accounts };
  }

  /** Every tenant id that has any row anywhere (tenants table plus tenant_keys / targets, which have no FK to it). */
  private async candidateTenants(): Promise<TenantId[]> {
    return this.o.db.admin(async (sql) => {
      const sources = ['tenants:id', 'tenant_keys:tenant_id', 'targets:tenant_id', 'findings:tenant_id', 'memberships:tenant_id', 'git_connections:tenant_id'];
      const ids = new Set<string>();
      for (const s of sources) {
        const [table, col] = s.split(':') as [string, string];
        const { rows: ex } = await sql.query<{ ok: boolean }>(`SELECT to_regclass($1) IS NOT NULL AS ok`, [`public.${table}`]);
        if (!ex[0]?.ok) continue;
        // Owner/superuser read without a tenant GUC: under FORCE RLS a non-superuser owner sees nothing, so production
        // runs this as a role with BYPASSRLS (the restore runbook says so).
        const { rows } = await sql.query<{ id: string }>(`SELECT DISTINCT ${col} AS id FROM ${table}`);
        for (const r of rows) ids.add(r.id);
      }
      return [...ids].sort() as TenantId[];
    });
  }

  private async candidateUsers(): Promise<{ id: string; email: string | null }[]> {
    return this.o.db.admin(async (sql) => {
      const { rows: ex } = await sql.query<{ ok: boolean }>(`SELECT to_regclass('public.users') IS NOT NULL AS ok`);
      if (!ex[0]?.ok) return [];
      const { rows } = await sql.query<{ id: string; email: string | null }>(`SELECT id, email FROM users WHERE email IS NOT NULL ORDER BY id`);
      return rows;
    });
  }
}
