/**
 * The deletion ledger: HMAC(subject) and a timestamp for every completed deletion, nothing else.
 *
 * Backups expire after 30 days, but within those 30 days a restore would bring deleted workspaces back. So after any
 * restore, `reapplyLedger` runs: every ledger entry whose subject still has data is deleted again before the restored
 * database serves traffic. The ledger must therefore live OUTSIDE the database backups (or be newer than any of
 * them): production writes to both `PgDeletionLedger` and a `FileDeletionLedger` on separate storage
 * (`TeeDeletionLedger`), and reads the union.
 */
import { createHmac } from 'node:crypto';
import { appendFile, mkdir, readFile } from 'node:fs/promises';
import { dirname } from 'node:path';
import type { Db } from '../runtime/index.js';

export type SubjectKind = 'workspace' | 'account';

export interface LedgerEntry {
  kind: SubjectKind;
  /** HMAC-SHA256(pepper, kind + ":" + id), lowercase hex. */
  subjectHash: string;
  erasedAt: string;
}

export interface DeletionLedger {
  append(entry: LedgerEntry): Promise<void>;
  /** Every entry, oldest first. */
  list(): Promise<LedgerEntry[]>;
  has(kind: SubjectKind, subjectHash: string): Promise<boolean>;
}

/** Keyed hash of a workspace or person id. The pepper (VC_ERASURE_PEPPER) keeps the ledger from confirming guesses. */
export class SubjectHasher {
  constructor(private readonly pepper: string) {
    if (!pepper || pepper.length < 16) throw new Error('erasure pepper must be at least 16 characters');
  }
  hash(kind: SubjectKind, id: string): string {
    return createHmac('sha256', this.pepper).update(`${kind}:${id}`).digest('hex');
  }
}

export class PgDeletionLedger implements DeletionLedger {
  constructor(private readonly db: Db) {}
  async append(e: LedgerEntry): Promise<void> {
    await this.db.withPublic((sql) =>
      sql.query(`INSERT INTO erasure_ledger (subject_kind, subject_hash, erased_at) VALUES ($1, $2, $3::timestamptz) ON CONFLICT DO NOTHING`, [e.kind, e.subjectHash, e.erasedAt]),
    );
  }
  async list(): Promise<LedgerEntry[]> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query<{ subject_kind: SubjectKind; subject_hash: string; erased_at: unknown }>(`SELECT subject_kind, subject_hash, erased_at FROM erasure_ledger ORDER BY erased_at, subject_hash`),
    );
    return rows.map((r) => ({ kind: r.subject_kind, subjectHash: r.subject_hash, erasedAt: iso(r.erased_at) }));
  }
  async has(kind: SubjectKind, subjectHash: string): Promise<boolean> {
    const { rows } = await this.db.withPublic((sql) => sql.query(`SELECT 1 FROM erasure_ledger WHERE subject_kind = $1 AND subject_hash = $2`, [kind, subjectHash]));
    return rows.length > 0;
  }
}

/** Append-only JSON-lines file on storage that is not part of the database backup (mounted volume, synced bucket). */
export class FileDeletionLedger implements DeletionLedger {
  constructor(private readonly path: string) {}
  async append(e: LedgerEntry): Promise<void> {
    if (!/^[0-9a-f]{64}$/.test(e.subjectHash)) throw new Error('ledger subject hash must be 64 hex characters');
    await mkdir(dirname(this.path), { recursive: true });
    await appendFile(this.path, `${JSON.stringify({ kind: e.kind, subjectHash: e.subjectHash, erasedAt: e.erasedAt })}\n`, 'utf8');
  }
  async list(): Promise<LedgerEntry[]> {
    let text = '';
    try { text = await readFile(this.path, 'utf8'); } catch (err) { if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []; throw err; }
    const out: LedgerEntry[] = [];
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      const v = JSON.parse(line) as Partial<LedgerEntry>;
      if ((v.kind === 'workspace' || v.kind === 'account') && typeof v.subjectHash === 'string' && typeof v.erasedAt === 'string') {
        out.push({ kind: v.kind, subjectHash: v.subjectHash, erasedAt: v.erasedAt });
      }
    }
    return out;
  }
  async has(kind: SubjectKind, subjectHash: string): Promise<boolean> {
    return (await this.list()).some((e) => e.kind === kind && e.subjectHash === subjectHash);
  }
}

/** Writes to every ledger; reads the union (so a restored database ledger missing recent entries is still covered). */
export class TeeDeletionLedger implements DeletionLedger {
  constructor(private readonly ledgers: readonly DeletionLedger[]) {
    if (ledgers.length === 0) throw new Error('TeeDeletionLedger needs at least one ledger');
  }
  async append(e: LedgerEntry): Promise<void> {
    for (const l of this.ledgers) await l.append(e);
  }
  async list(): Promise<LedgerEntry[]> {
    const seen = new Map<string, LedgerEntry>();
    for (const l of this.ledgers) for (const e of await l.list()) {
      const k = `${e.kind}:${e.subjectHash}`;
      const prev = seen.get(k);
      if (!prev || e.erasedAt < prev.erasedAt) seen.set(k, e);
    }
    return [...seen.values()].sort((a, b) => (a.erasedAt < b.erasedAt ? -1 : a.erasedAt > b.erasedAt ? 1 : a.subjectHash.localeCompare(b.subjectHash)));
  }
  async has(kind: SubjectKind, subjectHash: string): Promise<boolean> {
    for (const l of this.ledgers) if (await l.has(kind, subjectHash)) return true;
    return false;
  }
}

export function iso(v: unknown): string {
  if (v instanceof Date) return v.toISOString();
  if (typeof v === 'string') return new Date(v).toISOString();
  throw new Error('expected a timestamp');
}
