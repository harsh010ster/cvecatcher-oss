/** Deletion requests with an undo window (global table `erasure_requests`, reached only through this store). */
import { randomBytes } from 'node:crypto';
import type { TenantId } from '@cvecatcher/contracts';
import type { Db, Sql } from '../runtime/index.js';
import { iso, type SubjectKind } from './ledger.js';

export type ErasureStatus = 'pending' | 'cancelled' | 'running' | 'completed' | 'failed';

export interface ErasureRequest {
  id: string;
  scope: SubjectKind;
  /** Workspace scope; cleared (null) once completed. */
  tenantId: TenantId | null;
  /** Account scope; cleared (null) once completed. */
  userId: string | null;
  subjectHash: string;
  requestedBy: string;
  notifyUserId: string | null;
  requestedAt: string;
  /** End of the undo window: the run starts at or after this time. */
  executeAfter: string;
  status: ErasureStatus;
  cancelledAt?: string;
  startedAt?: string;
  completedAt?: string;
  receiptId?: string;
  attempts: number;
}

export class ErasureConflictError extends Error {
  constructor(readonly code: 'already_requested' | 'not_cancellable' | 'not_found', message: string) {
    super(message);
    this.name = 'ErasureConflictError';
  }
}

interface Row {
  id: string; scope: SubjectKind; tenant_id: string | null; user_id: string | null; subject_hash: string; requested_by: string;
  notify_user_id: string | null; requested_at: unknown; execute_after: unknown; status: ErasureStatus; cancelled_at: unknown;
  started_at: unknown; completed_at: unknown; receipt_id: string | null; attempts: number;
}

const COLS = 'id, scope, tenant_id, user_id, subject_hash, requested_by, notify_user_id, requested_at, execute_after, status, cancelled_at, started_at, completed_at, receipt_id, attempts';

function toRequest(r: Row): ErasureRequest {
  return {
    id: r.id, scope: r.scope, tenantId: (r.tenant_id as TenantId | null) ?? null, userId: r.user_id ?? null, subjectHash: r.subject_hash,
    requestedBy: r.requested_by, notifyUserId: r.notify_user_id ?? null, requestedAt: iso(r.requested_at), executeAfter: iso(r.execute_after),
    status: r.status, attempts: Number(r.attempts),
    ...(r.cancelled_at ? { cancelledAt: iso(r.cancelled_at) } : {}),
    ...(r.started_at ? { startedAt: iso(r.started_at) } : {}),
    ...(r.completed_at ? { completedAt: iso(r.completed_at) } : {}),
    ...(r.receipt_id ? { receiptId: r.receipt_id } : {}),
  };
}

export class PgErasureRequestStore {
  constructor(private readonly db: Db, private readonly newId: () => string = () => `er_${randomBytes(12).toString('hex')}`) {}

  async create(input: Pick<ErasureRequest, 'scope' | 'tenantId' | 'userId' | 'subjectHash' | 'requestedBy' | 'notifyUserId' | 'requestedAt' | 'executeAfter'>): Promise<ErasureRequest> {
    const id = this.newId();
    try {
      const { rows } = await this.db.withPublic((sql) =>
        sql.query<Row>(
          `INSERT INTO erasure_requests (id, scope, tenant_id, user_id, subject_hash, requested_by, notify_user_id, requested_at, execute_after, status)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz, $9::timestamptz, 'pending') RETURNING ${COLS}`,
          [id, input.scope, input.tenantId, input.userId, input.subjectHash, input.requestedBy, input.notifyUserId, input.requestedAt, input.executeAfter],
        ),
      );
      return toRequest(rows[0]!);
    } catch (e) {
      if (isUniqueViolation(e)) throw new ErasureConflictError('already_requested', 'a deletion is already scheduled');
      throw e;
    }
  }

  async get(id: string): Promise<ErasureRequest | null> {
    const { rows } = await this.db.withPublic((sql) => sql.query<Row>(`SELECT ${COLS} FROM erasure_requests WHERE id = $1`, [id]));
    return rows[0] ? toRequest(rows[0]) : null;
  }

  /** The open (pending or running) request for a subject, else the latest one. */
  async latestFor(subjectHash: string): Promise<ErasureRequest | null> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query<Row>(
        `SELECT ${COLS} FROM erasure_requests WHERE subject_hash = $1 ORDER BY (status IN ('pending', 'running')) DESC, requested_at DESC LIMIT 1`,
        [subjectHash],
      ),
    );
    return rows[0] ? toRequest(rows[0]) : null;
  }

  /** Cancels a pending request whose undo window is still open. */
  async cancel(id: string, now: string): Promise<ErasureRequest> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query<Row>(
        `UPDATE erasure_requests SET status = 'cancelled', cancelled_at = $2::timestamptz
         WHERE id = $1 AND status = 'pending' AND execute_after > $2::timestamptz RETURNING ${COLS}`,
        [id, now],
      ),
    );
    if (!rows[0]) throw new ErasureConflictError('not_cancellable', 'the undo window has closed or the request is not pending');
    return toRequest(rows[0]);
  }

  /** Requests whose window closed: pending, or running for over an hour (a crashed run is retried). */
  async due(now: string, limit = 20): Promise<ErasureRequest[]> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query<Row>(
        `SELECT ${COLS} FROM erasure_requests
         WHERE execute_after <= $1::timestamptz AND (status = 'pending' OR status = 'failed' OR (status = 'running' AND started_at < $1::timestamptz - interval '1 hour'))
           AND attempts < 10
         ORDER BY execute_after LIMIT $2`,
        [now, limit],
      ),
    );
    return rows.map(toRequest);
  }

  /** Claims a due request for one runner (compare-and-set on status). */
  async claim(id: string, now: string): Promise<ErasureRequest | null> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query<Row>(
        `UPDATE erasure_requests SET status = 'running', started_at = $2::timestamptz, attempts = attempts + 1
         WHERE id = $1 AND execute_after <= $2::timestamptz
           AND (status IN ('pending', 'failed') OR (status = 'running' AND started_at < $2::timestamptz - interval '1 hour'))
         RETURNING ${COLS}`,
        [id, now],
      ),
    );
    return rows[0] ? toRequest(rows[0]) : null;
  }

  async fail(id: string): Promise<void> {
    await this.db.withPublic((sql) => sql.query(`UPDATE erasure_requests SET status = 'failed' WHERE id = $1 AND status = 'running'`, [id]));
  }

  /** Completion clears the ids: only the subject hash and the receipt id remain. */
  async complete(id: string, receiptId: string, now: string): Promise<void> {
    await this.db.withPublic((sql) => markCompleted(sql, id, receiptId, now));
  }

  /** Every request still holding ids for a subject that the ledger says is erased (after a restore). */
  async closeErased(subjectHash: string, now: string): Promise<number> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query(
        `UPDATE erasure_requests SET status = 'completed', completed_at = coalesce(completed_at, $2::timestamptz), tenant_id = NULL, user_id = NULL, notify_user_id = NULL
         WHERE subject_hash = $1 AND (status <> 'completed' OR tenant_id IS NOT NULL OR user_id IS NOT NULL) RETURNING id`,
        [subjectHash, now],
      ),
    );
    return rows.length;
  }
}

async function markCompleted(sql: Sql, id: string, receiptId: string, now: string): Promise<void> {
  await sql.query(
    `UPDATE erasure_requests SET status = 'completed', completed_at = $3::timestamptz, receipt_id = $2, tenant_id = NULL, user_id = NULL, notify_user_id = NULL WHERE id = $1`,
    [id, receiptId, now],
  );
}

function isUniqueViolation(e: unknown): boolean {
  return typeof e === 'object' && e !== null && (e as { code?: unknown }).code === '23505';
}
