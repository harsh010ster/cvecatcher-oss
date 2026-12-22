import { describe, expect, it } from 'vitest';
import { auditLogConformance } from '@cvecatcher/contracts/conformance';
import { fixedClock, InMemoryAuditLog, RecordingLogger, T } from '@cvecatcher/contracts/fakes';
import { exportAuditJsonl, verifyAuditJsonl, verifyChain } from '../src/index.js';

// Sanity: the fake we export from honours the AuditLog contract.
auditLogConformance('InMemoryAuditLog (export source)', () => new InMemoryAuditLog());

async function seeded(count: number) {
  const log = new InMemoryAuditLog(fixedClock('2026-03-01T00:00:00.000Z'));
  for (let i = 0; i < count; i++) {
    await log.append({ tenantId: T, actor: { type: i % 2 ? 'ai' : 'human', ref: i % 2 ? 'ai-reachability' : 'pref-1' }, action: 'finding.transition', subject: { type: 'finding', id: `f${i}` }, data: { to: 'AFFECTED', i } });
  }
  await log.append({ tenantId: 't-other', actor: { type: 'system', ref: 'x' }, action: 'a', subject: { type: 't', id: '1' }, data: {} });
  return log;
}

describe('audit export', () => {
  it('exports every event as JSONL across pages and verifies the chain', async () => {
    const log = await seeded(7);
    const logger = new RecordingLogger();
    const { jsonl, summary } = await exportAuditJsonl(log, T, { pageSize: 3, logger });
    const lines = jsonl.trimEnd().split('\n');
    expect(lines).toHaveLength(7);
    expect(lines.map((l) => JSON.parse(l).seq)).toEqual([1, 2, 3, 4, 5, 6, 7]);
    expect(summary).toMatchObject({ tenantId: T, count: 7, firstSeq: 1, lastSeq: 7, chain: { ok: true }, storeVerify: { ok: true } });
    expect(summary.headHash).toBe(JSON.parse(lines[6]!).hash);
    expect(summary.fileSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(verifyAuditJsonl(T, jsonl)).toMatchObject({ ok: true, count: 7, headHash: summary.headHash });
    // logs counts only, never event data
    expect(JSON.stringify(logger.lines)).not.toContain('pref-1');
    expect(logger.lines[0]!.fields).toMatchObject({ count: 7, chain_ok: true });
  });

  it('is byte-identical for page sizes and repeated runs', async () => {
    const log = await seeded(5);
    const a = await exportAuditJsonl(log, T, { pageSize: 1 });
    const b = await exportAuditJsonl(log, T, { pageSize: 100 });
    expect(a.jsonl).toBe(b.jsonl);
    expect(a.summary).toEqual(b.summary);
  });

  it('detects tampering, gaps and malformed lines', async () => {
    const { jsonl } = await exportAuditJsonl(await seeded(4), T);
    const lines = jsonl.trimEnd().split('\n');
    const tampered = lines.map((l, i) => (i === 2 ? l.replace('"AFFECTED"', '"FIXED"') : l)).join('\n');
    expect(verifyAuditJsonl(T, tampered)).toMatchObject({ ok: false, brokenAtSeq: 3, reason: 'hash_mismatch' });
    const gap = [lines[0], lines[2], lines[3]].join('\n');
    expect(verifyAuditJsonl(T, gap)).toMatchObject({ ok: false, brokenAtSeq: 3, reason: 'seq_gap' });
    expect(verifyAuditJsonl(T, `${lines[0]}\n{not json`)).toMatchObject({ ok: false, reason: 'malformed' });
    expect(verifyAuditJsonl('t-other', jsonl)).toMatchObject({ ok: false, reason: 'tenant_mismatch' });
  });

  it('reports a broken store chain', async () => {
    const log = await seeded(3);
    log.events.get(T)![1]!.data = { forged: true };
    const { summary } = await exportAuditJsonl(log, T);
    expect(summary.storeVerify).toEqual({ ok: false, brokenAtSeq: 2 });
    expect(summary.chain).toEqual({ ok: false, brokenAtSeq: 2, reason: 'hash_mismatch' });
  });

  it('handles an empty log', async () => {
    const { jsonl, summary } = await exportAuditJsonl(new InMemoryAuditLog(), T);
    expect(jsonl).toBe('');
    expect(summary).toMatchObject({ count: 0, firstSeq: null, chain: { ok: true } });
    expect(verifyChain(T, [])).toEqual({ ok: true });
  });
});
