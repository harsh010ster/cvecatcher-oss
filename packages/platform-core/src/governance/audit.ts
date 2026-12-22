import type { AuditEvent, AuditEventInput, AuditLog, Clock, Logger, TenantId } from '@cvecatcher/contracts';
import { GENESIS_HASH, auditHash } from '@cvecatcher/contracts/fakes';
import type { Db } from '../runtime/db.js';
import { isPersonalRefId } from './refs.js';

export interface PgAuditLogOptions {
  clock?: Clock;
  logger?: Logger;
  /**
   * Reject `actor.type === 'human'` events whose `actor.ref` is not a personal_refs id (default true).
   * People must only ever appear in the audit trail pseudonymously, so their reference can be erased.
   */
  requirePersonalRefForHumans?: boolean;
}

interface AuditRow {
  tenant_id: string;
  seq: number | string | bigint;
  at: Date | string;
  actor_type: string;
  actor_ref: string;
  action: string;
  subject_type: string;
  subject_id: string;
  data: unknown;
  prev_hash: string;
  hash: string;
}

const SELECT_COLS = 'tenant_id, seq, at, actor_type, actor_ref, action, subject_type, subject_id, data, prev_hash, hash';

function toIso(v: Date | string): string {
  return (v instanceof Date ? v : new Date(v)).toISOString();
}

function parseData(v: unknown): Record<string, unknown> {
  const d = typeof v === 'string' ? (JSON.parse(v) as unknown) : v;
  return d && typeof d === 'object' && !Array.isArray(d) ? (d as Record<string, unknown>) : {};
}

function rowToEvent(r: AuditRow): AuditEvent {
  return {
    tenantId: r.tenant_id,
    actor: { type: r.actor_type as AuditEvent['actor']['type'], ref: r.actor_ref },
    action: r.action,
    subject: { type: r.subject_type, id: r.subject_id },
    data: parseData(r.data),
    seq: Number(r.seq),
    at: toIso(r.at),
    prevHash: r.prev_hash,
    hash: r.hash,
  };
}

/** The hashed part of an event, in exactly the shape InMemoryAuditLog hashes. */
function hashedPart(e: AuditEvent): Omit<AuditEvent, 'hash' | 'prevHash'> {
  const { hash: _h, prevHash: _p, ...rest } = e;
  return rest;
}

/**
 * Append-only, hash-chained audit log in Postgres (table audit_log, migration platform_core_0300).
 * - hash = auditHash(prevHash, event without hash/prevHash), identical to the contracts fake.
 * - seq is per tenant, gap-free, assigned under pg_advisory_xact_lock(hashtext(tenant_id)).
 * - The app role has SELECT/INSERT only; UPDATE is additionally blocked by a trigger.
 */
export class PgAuditLog implements AuditLog {
  private readonly clock: Clock;
  private readonly logger: Logger | undefined;
  private readonly requirePersonalRefForHumans: boolean;

  constructor(private readonly db: Db, opts: PgAuditLogOptions = {}) {
    this.clock = opts.clock ?? { now: () => new Date() };
    this.logger = opts.logger;
    this.requirePersonalRefForHumans = opts.requirePersonalRefForHumans ?? true;
  }

  async append(input: AuditEventInput): Promise<AuditEvent> {
    if (!input.tenantId) throw new Error('audit: tenantId required');
    if (!input.action) throw new Error('audit: action required');
    if (!['system', 'ai', 'human'].includes(input.actor.type)) throw new Error(`audit: invalid actor type ${String(input.actor.type)}`);
    if (input.actor.type === 'human' && this.requirePersonalRefForHumans && !isPersonalRefId(input.actor.ref)) {
      throw new Error('audit: human actors must be referenced by a PersonalRefStore id');
    }
    // Normalise to what JSONB will hand back (drops undefined, Dates become strings, ...),
    // so the hash computed now is the hash verify() recomputes later.
    const data = JSON.parse(JSON.stringify(input.data ?? {})) as Record<string, unknown>;
    // Millisecond ISO timestamps round-trip exactly through TIMESTAMPTZ.
    const at = this.clock.now().toISOString();

    const ev = await this.db.withTenant(input.tenantId, async (sql) => {
      await sql.query(`SELECT pg_advisory_xact_lock(hashtext($1))`, [input.tenantId]);
      const last = (await sql.query<{ seq: number | string | bigint; hash: string }>(
        `SELECT seq, hash FROM audit_log WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1`, [input.tenantId],
      )).rows[0];
      const prevHash = last?.hash ?? GENESIS_HASH;
      const base: Omit<AuditEvent, 'hash' | 'prevHash'> = {
        tenantId: input.tenantId,
        actor: { type: input.actor.type, ref: input.actor.ref },
        action: input.action,
        subject: { type: input.subject.type, id: input.subject.id },
        data,
        seq: (last ? Number(last.seq) : 0) + 1,
        at,
      };
      const event: AuditEvent = { ...base, prevHash, hash: auditHash(prevHash, base) };
      await sql.query(
        `INSERT INTO audit_log (tenant_id, seq, at, actor_type, actor_ref, action, subject_type, subject_id, data, prev_hash, hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11)`,
        [event.tenantId, event.seq, event.at, event.actor.type, event.actor.ref, event.action, event.subject.type, event.subject.id,
          JSON.stringify(event.data), event.prevHash, event.hash],
      );
      return event;
    });
    this.logger?.debug('audit.appended', { tenant_id: ev.tenantId, seq: ev.seq, action: ev.action });
    return ev;
  }

  async list(tenantId: TenantId, opts: { afterSeq?: number; limit?: number } = {}): Promise<AuditEvent[]> {
    const limit = opts.limit === undefined ? null : Math.max(0, Math.floor(opts.limit));
    const rows = await this.db.withTenant(tenantId, (sql) => sql.query<AuditRow>(
      `SELECT ${SELECT_COLS} FROM audit_log WHERE tenant_id = $1 AND seq > $2 ORDER BY seq ASC LIMIT $3`,
      [tenantId, opts.afterSeq ?? 0, limit],
    ));
    return rows.rows.map(rowToEvent);
  }

  async verify(tenantId: TenantId): Promise<{ ok: true } | { ok: false; brokenAtSeq: number }> {
    const PAGE = 1000;
    let prevHash = GENESIS_HASH;
    let expectedSeq = 1;
    for (;;) {
      const page = await this.list(tenantId, { afterSeq: expectedSeq - 1, limit: PAGE });
      for (const e of page) {
        // A missing seq (deleted row) breaks the chain at the expected position.
        if (e.seq !== expectedSeq) return this.broken(tenantId, expectedSeq);
        if (e.prevHash !== prevHash || auditHash(prevHash, hashedPart(e)) !== e.hash) return this.broken(tenantId, e.seq);
        prevHash = e.hash;
        expectedSeq++;
      }
      if (page.length < PAGE) return { ok: true };
    }
  }

  private broken(tenantId: TenantId, seq: number): { ok: false; brokenAtSeq: number } {
    this.logger?.error('audit.chain_broken', { tenant_id: tenantId, seq });
    return { ok: false, brokenAtSeq: seq };
  }
}
