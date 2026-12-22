import type { AuditEvent, AuditLog, Logger, TenantId } from '@cvecatcher/contracts';
import { GENESIS_HASH, auditHash, canonicalJson, sha256Hex } from '@cvecatcher/contracts';

/** The chain formula comes from contracts (v0.2), shared with every AuditLog implementation. */
export { GENESIS_HASH };

export function auditEventHash(prevHash: string, e: Omit<AuditEvent, 'hash' | 'prevHash'>): string {
  return auditHash(prevHash, e);
}

export type ChainBreakReason = 'seq_gap' | 'prev_hash_mismatch' | 'hash_mismatch' | 'tenant_mismatch' | 'malformed';

export interface ChainVerification {
  ok: boolean;
  brokenAtSeq?: number;
  reason?: ChainBreakReason;
}

export interface AuditExportSummary {
  tenantId: TenantId;
  count: number;
  firstSeq: number | null;
  lastSeq: number | null;
  firstAt: string | null;
  lastAt: string | null;
  /** Hash of the last event: pin it (e.g. in WORM storage) to detect later truncation. */
  headHash: string;
  /** sha256 of the JSONL file itself. */
  fileSha256: string;
  /** Independent recomputation over the exported lines. */
  chain: ChainVerification;
  /** What AuditLog.verify reported at export time. */
  storeVerify: { ok: true } | { ok: false; brokenAtSeq: number };
}

export interface AuditExport {
  jsonl: string;
  summary: AuditExportSummary;
}

/** Verifies a sequence of events from seq 1 (a full export). */
export function verifyChain(tenantId: TenantId, events: readonly AuditEvent[]): ChainVerification {
  let prevHash = GENESIS_HASH;
  let expectedSeq = 1;
  for (const e of events) {
    if (e.tenantId !== tenantId) return { ok: false, brokenAtSeq: e.seq, reason: 'tenant_mismatch' };
    if (e.seq !== expectedSeq) return { ok: false, brokenAtSeq: e.seq, reason: 'seq_gap' };
    if (e.prevHash !== prevHash) return { ok: false, brokenAtSeq: e.seq, reason: 'prev_hash_mismatch' };
    const { hash, prevHash: _p, ...rest } = e;
    if (auditEventHash(prevHash, rest) !== hash) return { ok: false, brokenAtSeq: e.seq, reason: 'hash_mismatch' };
    prevHash = hash;
    expectedSeq++;
  }
  return { ok: true };
}

function summarize(tenantId: TenantId, events: readonly AuditEvent[], jsonl: string, storeVerify: AuditExportSummary['storeVerify']): AuditExportSummary {
  const first = events[0];
  const last = events.at(-1);
  return {
    tenantId,
    count: events.length,
    firstSeq: first?.seq ?? null,
    lastSeq: last?.seq ?? null,
    firstAt: first?.at ?? null,
    lastAt: last?.at ?? null,
    headHash: last?.hash ?? GENESIS_HASH,
    fileSha256: sha256Hex(jsonl),
    chain: verifyChain(tenantId, events),
    storeVerify,
  };
}

/**
 * Exports a tenant's whole audit log as JSONL (one canonicalJson event per line, ascending seq) and
 * re-verifies the hash chain over exactly the exported bytes. Pages through AuditLog.list.
 * Events carry only personal_refs ids for humans (never raw handles), so the export holds no direct personal data.
 */
export async function exportAuditJsonl(log: AuditLog, tenantId: TenantId, opts: { pageSize?: number; logger?: Logger } = {}): Promise<AuditExport> {
  const pageSize = opts.pageSize ?? 500;
  if (!Number.isInteger(pageSize) || pageSize < 1) throw new RangeError('pageSize must be a positive integer');
  const events: AuditEvent[] = [];
  let afterSeq = 0;
  for (;;) {
    const page = await log.list(tenantId, { afterSeq, limit: pageSize });
    if (!page.length) break;
    for (const e of page) {
      if (e.seq <= afterSeq) throw new Error('AuditLog.list returned non-ascending seq');
      events.push(e);
      afterSeq = e.seq;
    }
    if (page.length < pageSize) break;
  }
  const storeVerify = await log.verify(tenantId);
  const jsonl = events.map((e) => canonicalJson(e) + '\n').join('');
  const summary = summarize(tenantId, events, jsonl, storeVerify);
  opts.logger?.info('comply.audit_export', {
    tenant_id: tenantId,
    count: summary.count,
    last_seq: summary.lastSeq,
    chain_ok: summary.chain.ok,
    store_ok: storeVerify.ok,
  });
  return { jsonl, summary };
}

/** Offline re-verification of an exported JSONL file (what an auditor runs). */
export function verifyAuditJsonl(tenantId: TenantId, jsonl: string): ChainVerification & { count: number; headHash: string } {
  const events: AuditEvent[] = [];
  const lines = jsonl.split('\n').filter((l) => l.length > 0);
  for (let i = 0; i < lines.length; i++) {
    try {
      events.push(JSON.parse(lines[i]!) as AuditEvent);
    } catch {
      return { ok: false, brokenAtSeq: i + 1, reason: 'malformed', count: events.length, headHash: events.at(-1)?.hash ?? GENESIS_HASH };
    }
  }
  return { ...verifyChain(tenantId, events), count: events.length, headHash: events.at(-1)?.hash ?? GENESIS_HASH };
}
