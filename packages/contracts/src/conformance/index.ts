/**
 * Conformance suites. Every real implementation MUST call the matching suite from its own tests:
 *   import { kmsConformance } from '@cvecatcher/contracts/conformance';
 *   kmsConformance('aws-kms', async () => new AwsKms(...));
 * The contracts package runs each suite against its fake, so fakes and real impls behave the same.
 */
import { describe, expect, it } from 'vitest';
import type {
  AdvisoryFeed, AdvisoryStore, AuditLog, AutoMergePolicy, EcosystemAdapter, FindingRepository, Kms,
  LogScrubber, Notifier, PersonalRefStore, Redactor, VerdictCache, VersionScheme, VexBuilder,
} from '../interfaces.js';
import type { AffectedRange } from '../domain.js';
import { ADV_LODASH, sampleFinding, sampleFix, sampleTeam, T } from '../fakes/fixtures.js';
import { tenantContext } from '../fakes/platform.js';
import { canonicalJson, encodeAdvisoryCursor } from '../ids.js';

type Make<X> = () => Promise<X> | X;

export function versionSchemeConformance(name: string, make: Make<VersionScheme>, cases: { lower: string; higher: string; patchOf: string; minorOf: string; majorOf: string }) {
  describe(`VersionScheme conformance: ${name}`, () => {
    it('orders versions', async () => {
      const s = await make();
      expect(s.compare(cases.lower, cases.higher)).toBeLessThan(0);
      expect(s.compare(cases.higher, cases.lower)).toBeGreaterThan(0);
      expect(s.compare(cases.lower, cases.lower)).toBe(0);
    });
    it('applies OSV introduced/fixed semantics (fixed is exclusive)', async () => {
      const s = await make();
      const r: AffectedRange = { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: cases.higher }] }] };
      expect(s.isAffected(cases.lower, r)).toBe(true);
      expect(s.isAffected(cases.higher, r)).toBe(false);
    });
    it('applies last_affected (inclusive)', async () => {
      const s = await make();
      const r: AffectedRange = { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { last_affected: cases.lower }] }] };
      expect(s.isAffected(cases.lower, r)).toBe(true);
      expect(s.isAffected(cases.higher, r)).toBe(false);
    });
    it('applies introduced_exclusive (exclusive lower bound)', async () => {
      const s = await make();
      const r: AffectedRange = { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced_exclusive: cases.lower }] }] };
      expect(s.isAffected(cases.lower, r)).toBe(false);
      expect(s.isAffected(cases.higher, r)).toBe(true);
    });
    it('honours explicit versions list', async () => {
      const s = await make();
      expect(s.isAffected(cases.higher, { ranges: [], versions: [cases.higher] })).toBe(true);
    });
    it('classifies bumps', async () => {
      const s = await make();
      expect(s.bumpType(cases.lower, cases.patchOf)).toBe('patch');
      expect(s.bumpType(cases.lower, cases.minorOf)).toBe('minor');
      expect(s.bumpType(cases.lower, cases.majorOf)).toBe('major');
    });
  });
}

export function advisoryFeedConformance(name: string, make: Make<AdvisoryFeed>) {
  describe(`AdvisoryFeed conformance: ${name}`, () => {
    it('returns a well-formed page and a cursor that advances or stays', async () => {
      const f = await make();
      const p = await f.fetchSince(null);
      expect(Array.isArray(p.advisories)).toBe(true);
      expect(Array.isArray(p.enrichments)).toBe(true);
      for (const a of p.advisories) {
        expect(a.id).toBeTruthy();
        expect(a.sources).toContain(f.key);
        expect(Array.isArray(a.aliases)).toBe(true);
        expect(a.aliases).not.toContain(a.id);
      }
      if (p.hasMore) expect(p.nextCursor).not.toBeNull();
    });
    it('is deterministic for the same cursor', async () => {
      const f = await make();
      const a = await f.fetchSince(null);
      const b = await f.fetchSince(null);
      expect(canonicalJson(a)).toBe(canonicalJson(b));
    });
  });
}

export function advisoryStoreConformance(name: string, make: Make<AdvisoryStore>) {
  describe(`AdvisoryStore conformance: ${name}`, () => {
    it('merges records that share an alias and prefers CVE as canonical id', async () => {
      const s = await make();
      await s.upsert([{ ...ADV_LODASH, id: 'GHSA-35jh-r3h4-6jhm', aliases: [], sources: ['ghsa'] }]);
      await s.upsert([{ ...ADV_LODASH, sources: ['osv'] }]);
      const a = await s.findByAlias('GHSA-35jh-r3h4-6jhm');
      expect(a?.id).toBe('CVE-2021-23337');
      expect(a?.sources.sort()).toEqual(['ghsa', 'osv']);
      expect((await s.get('CVE-2021-23337'))?.id).toBe('CVE-2021-23337');
    });
    it('unions affected ranges across source records that share an alias (no silent false negatives)', async () => {
      const s = await make();
      const wide = { ecosystem: 'pypi' as const, packageName: 'django', origin: 'GHSA-h7pc-vwp9-298g', ranges: [{ type: 'ECOSYSTEM' as const, events: [{ introduced: '0' }, { fixed: '5.2.15' }] }] };
      const narrow = { ecosystem: 'pypi' as const, packageName: 'django', origin: 'PYSEC-2026-199', ranges: [{ type: 'ECOSYSTEM' as const, events: [{ introduced: '5.2' }, { fixed: '5.2.15' }] }] };
      const base = { ...ADV_LODASH, id: 'GHSA-h7pc-vwp9-298g', aliases: ['CVE-2026-6873'], sources: ['osv' as const] };
      await s.upsert([{ ...base, affected: [wide] }]);
      await s.upsert([{ ...base, id: 'PYSEC-2026-199', aliases: ['CVE-2026-6873'], affected: [narrow] }]);
      const got = (await s.get('CVE-2026-6873'))!;
      expect(got.affected.map((a) => a.origin).sort()).toEqual(['GHSA-h7pc-vwp9-298g', 'PYSEC-2026-199']);
      // re-publishing the same record replaces its own ranges only
      await s.upsert([{ ...base, affected: [{ ...wide, ranges: [{ type: 'ECOSYSTEM' as const, events: [{ introduced: '0' }, { fixed: '5.2.16' }] }] }] }]);
      const again = (await s.get('CVE-2026-6873'))!;
      expect(again.affected).toHaveLength(2);
      expect(JSON.stringify(again.affected)).toContain('5.2.16');
      expect(JSON.stringify(again.affected)).not.toContain('"fixed":"5.2.15"},{"introduced":"0"');
    });
    it('applies enrichments by alias', async () => {
      const s = await make();
      await s.upsert([ADV_LODASH]);
      await s.applyEnrichments([{ alias: 'CVE-2021-23337', kev: { dateAdded: '2026-01-01' } }]);
      expect((await s.get('CVE-2021-23337'))?.kev?.dateAdded).toBe('2026-01-01');
    });
    it('queries by package', async () => {
      const s = await make();
      await s.upsert([ADV_LODASH]);
      expect((await s.query({ ecosystem: 'npm', packageName: 'lodash' })).map((a) => a.id)).toEqual(['CVE-2021-23337']);
      expect(await s.query({ ecosystem: 'npm', packageName: 'express' })).toEqual([]);
    });
    it('pages by keyset without skipping advisories that share a modified timestamp', async () => {
      const s = await make();
      const mk = (id: string) => ({ ...ADV_LODASH, id, aliases: [], modified: '2026-01-01T00:00:00.000Z', affected: [] });
      await s.upsert([mk('OSV-A'), mk('OSV-B'), mk('OSV-C')]);
      const p1 = await s.listModifiedSince('', 2);
      const last = p1.at(-1)!;
      const p2 = await s.listModifiedSince(encodeAdvisoryCursor(last.modified, last.id), 2);
      expect([...p1, ...p2].map((a) => a.id)).toEqual(['OSV-A', 'OSV-B', 'OSV-C']);
    });
    it('headCursor points past every record (contracts v0.3)', async () => {
      const s = await make();
      expect(await s.headCursor()).toBeNull();
      const mk = (id: string, modified: string) => ({ ...ADV_LODASH, id, aliases: [], modified, affected: [] });
      await s.upsert([mk('OSV-A', '2026-01-02T00:00:00.000Z'), mk('OSV-B', '2026-01-02T00:00:00.000Z'), mk('OSV-C', '2026-01-01T00:00:00.000Z')]);
      const head = (await s.headCursor())!;
      expect(head).toMatch(/OSV-B$/);
      expect(await s.listModifiedSince(head, 10)).toEqual([]);
      await s.upsert([mk('OSV-D', '2026-01-03T00:00:00.000Z')]);
      expect((await s.listModifiedSince(head, 10)).map((a) => a.id)).toEqual(['OSV-D']);
    });
    it('persists cursors', async () => {
      const s = await make();
      await s.setCursor('osv', 'abc');
      expect(await s.getCursor('osv')).toBe('abc');
    });
  });
}

export function kmsConformance(name: string, make: Make<Kms>) {
  describe(`Kms conformance: ${name}`, () => {
    it('round-trips', async () => {
      const k = await make();
      const ct = await k.encrypt(T, new TextEncoder().encode('hello'), 'ctx');
      expect(new TextDecoder().decode(await k.decrypt(T, ct, 'ctx'))).toBe('hello');
    });
    it('ciphertext does not contain plaintext', async () => {
      const k = await make();
      const ct = await k.encrypt(T, new TextEncoder().encode('super-secret-value'), 'ctx');
      expect(Buffer.from(ct).toString('latin1')).not.toContain('super-secret-value');
    });
    it('rejects other tenants and wrong aad', async () => {
      const k = await make();
      const ct = await k.encrypt(T, new TextEncoder().encode('x'), 'ctx');
      await expect(k.decrypt('t-other', ct, 'ctx')).rejects.toThrow();
      await expect(k.decrypt(T, ct, 'other-ctx')).rejects.toThrow();
    });
  });
}

export function logScrubberConformance(name: string, make: Make<LogScrubber>) {
  describe(`LogScrubber conformance: ${name}`, () => {
    it('removes secrets, emails and code fields', async () => {
      const s = await make();
      const out = JSON.stringify(s.scrub({ msg: 'key AKIAABCDEFGHIJKLMNOP by dev@acme.io', token: 'abc', nested: { snippet: 'eval(x)' }, ok: 'finding:1' }));
      expect(out).not.toContain('AKIAABCDEFGHIJKLMNOP');
      expect(out).not.toContain('dev@acme.io');
      expect(out).not.toContain('eval(x)');
      expect(out).not.toContain('"abc"');
      expect(out).toContain('finding:1');
    });
  });
}

export function auditLogConformance(name: string, make: Make<AuditLog>) {
  describe(`AuditLog conformance: ${name}`, () => {
    it('chains and verifies', async () => {
      const l = await make();
      await l.append({ tenantId: T, actor: { type: 'system', ref: 'test' }, action: 'a', subject: { type: 'finding', id: '1' }, data: {} });
      const e2 = await l.append({ tenantId: T, actor: { type: 'system', ref: 'test' }, action: 'b', subject: { type: 'finding', id: '1' }, data: { x: 1 } });
      expect(e2.seq).toBe(2);
      expect(await l.verify(T)).toEqual({ ok: true });
      expect((await l.list(T)).length).toBe(2);
    });
    it('isolates tenants', async () => {
      const l = await make();
      await l.append({ tenantId: T, actor: { type: 'system', ref: 'x' }, action: 'a', subject: { type: 't', id: '1' }, data: {} });
      expect(await l.list('t-other')).toEqual([]);
    });
  });
}

export function personalRefConformance(name: string, make: Make<PersonalRefStore>) {
  describe(`PersonalRefStore conformance: ${name}`, () => {
    it('is idempotent and erasable', async () => {
      const s = await make();
      const a = await s.ref(T, 'github', 'octocat');
      expect(await s.ref(T, 'github', 'octocat')).toBe(a);
      expect(await s.resolve(T, a)).toBe('octocat');
      await s.erase(T, a);
      expect(await s.resolve(T, a)).toBeNull();
      expect((await s.get(T, a))?.erasedAt).toBeTruthy();
      expect(await s.ref(T, 'github', 'octocat')).not.toBe(a);
    });
    it('isolates tenants', async () => {
      const s = await make();
      const a = await s.ref(T, 'slack', 'U123');
      expect(await s.resolve('t-other', a)).toBeNull();
    });
  });
}

export function findingRepositoryConformance(name: string, make: Make<FindingRepository>) {
  describe(`FindingRepository conformance: ${name}`, () => {
    const ctx = tenantContext();
    it('enforces the state machine', async () => {
      const r = await make();
      const f = sampleFinding();
      await r.upsert(ctx, f);
      await expect(r.transition(ctx, f.id, 'FIXED')).rejects.toThrow();
      const g = await r.transition(ctx, f.id, 'AFFECTED');
      expect(g.state).toBe('AFFECTED');
      expect((await r.countByState(ctx)).AFFECTED).toBe(1);
    });
    it('isolates tenants', async () => {
      const r = await make();
      const f = sampleFinding();
      await r.upsert(ctx, f);
      expect(await r.get(tenantContext('t-other'), f.id)).toBeNull();
      await expect(r.upsert(tenantContext('t-other'), f)).rejects.toThrow();
    });
  });
}

export function verdictCacheConformance(name: string, make: Make<VerdictCache>) {
  describe(`VerdictCache conformance: ${name}`, () => {
    it('stores per tenant', async () => {
      const c = await make();
      await c.put(T, 'k', { v: 1 });
      expect(await c.get(T, 'k')).toEqual({ v: 1 });
      expect(await c.get('t-other', 'k')).toBeNull();
    });
  });
}

export function redactorConformance(name: string, make: Make<Redactor>) {
  describe(`Redactor conformance: ${name}`, () => {
    it('removes secrets and emails and brands the bundle', async () => {
      const r = await make();
      const res = await r.redact({ files: [{ path: 'a.js', startLine: 1, content: 'const k="AKIAABCDEFGHIJKLMNOP"; // owner dev@acme.io' }], notes: [] }, { maxFiles: 5, maxBytes: 10_000 });
      expect(res.ok).toBe(true);
      if (!res.ok) return;
      const text = res.bundle.files[0]!.content;
      expect(text).not.toContain('AKIAABCDEFGHIJKLMNOP');
      expect(text).not.toContain('dev@acme.io');
      expect(res.bundle.__redacted).toBe(true);
      expect(res.bundle.redactions.length).toBeGreaterThan(0);
    });
    it('refuses oversized bundles', async () => {
      const r = await make();
      const res = await r.redact({ files: [{ path: 'a', startLine: 1, content: 'x'.repeat(100) }], notes: [] }, { maxFiles: 5, maxBytes: 10 });
      expect(res.ok).toBe(false);
    });
  });
}

export function notifierConformance(name: string, make: Make<Notifier>) {
  describe(`Notifier conformance: ${name}`, () => {
    it('returns a ref usable for update', async () => {
      const n = await make();
      const ctx = tenantContext();
      const ev = { kind: 'affected' as const, finding: sampleFinding(), actions: ['not_affected' as const, 'take_it' as const], aiDerived: false, mentionOnCall: false };
      const ref = await n.notify(ctx, sampleTeam(), ev);
      expect(ref.provider).toBe(n.key);
      expect(ref.id).toBeTruthy();
      await expect(n.update(ctx, ref, { ...ev, kind: 'state_changed' })).resolves.toBeUndefined();
    });
  });
}

export function ecosystemAdapterConformance(name: string, make: Make<EcosystemAdapter>, c: { packageName: string; vulnerable: string; expectedFix: string; advisory: import('../domain.js').Advisory }) {
  describe(`EcosystemAdapter conformance: ${name}`, () => {
    it('finds the minimal fixed version', async () => {
      const a = await make();
      const fix = await a.minimalSafeUpgrade({ packageName: c.packageName, currentVersion: c.vulnerable, advisory: c.advisory, otherAdvisories: [], now: '2026-01-01T00:00:00Z' });
      expect(fix?.targetVersion).toBe(c.expectedFix);
      expect(fix?.remainingAdvisories).toEqual([]);
    });
  });
}

export function autoMergePolicyConformance(name: string, policy: AutoMergePolicy) {
  describe(`AutoMergePolicy conformance: ${name}`, () => {
    const base = {
      fix: sampleFix(),
      remediation: { kind: 'pr' as const, provider: 'github' as const, id: '1', url: 'u', aiAuthored: false, remediator: 'renovate' as const },
      ci: { status: 'success' as const },
      policy: { allowedBumps: ['patch' as const, 'minor' as const], minRiskConfidence: 0.8, requireRiskAssessment: true, allowAiAuthored: false as const },
    };
    it('merges a clean patch bump', () => expect(policy(base).merge).toBe(true));
    it('never merges AI-authored changes', () => expect(policy({ ...base, remediation: { ...base.remediation, aiAuthored: true } }).merge).toBe(false));
    it('never merges on red CI', () => expect(policy({ ...base, ci: { status: 'failure' } }).merge).toBe(false));
    it('never merges on CI timeout', () => expect(policy({ ...base, ci: { status: 'timeout' } }).merge).toBe(false));
    it('blocks major bumps by default', () => expect(policy({ ...base, fix: sampleFix({ bump: 'major' }) }).merge).toBe(false));
    it('blocks breaking or low-confidence risk', () => {
      expect(policy({ ...base, fix: sampleFix({ risk: { breaking: true, areas: [], confidence: 0.99, source: 'ai' } }) }).merge).toBe(false);
      expect(policy({ ...base, fix: sampleFix({ risk: { breaking: false, areas: [], confidence: 0.5, source: 'ai' } }) }).merge).toBe(false);
    });
    it('blocks targets with remaining advisories', () => expect(policy({ ...base, fix: sampleFix({ remainingAdvisories: ['CVE-X'] }) }).merge).toBe(false));
    it('always explains', () => expect(policy(base).reasons.length).toBeGreaterThan(0));
  });
}

export function vexBuilderConformance(name: string, make: Make<VexBuilder>) {
  describe(`VexBuilder conformance: ${name}`, () => {
    it('is deterministic regardless of input order', async () => {
      const b = await make();
      const f1 = sampleFinding(undefined, undefined, { state: 'NOT_AFFECTED', verdict: { verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', confidence: 1, evidence: [], source: 'deterministic', analyzer: 'x', inputHash: 'h' } });
      const f2 = sampleFinding(undefined, undefined, { id: 'finding:z', state: 'AFFECTED' });
      const meta = { author: 'cvecatcher', timestamp: '2026-01-01T00:00:00Z', docId: 'doc-1' };
      expect(canonicalJson(b.build([f1, f2], meta))).toBe(canonicalJson(b.build([f2, f1], meta)));
      const doc = b.build([f1], meta);
      expect(doc.statements[0]?.status).toBe('not_affected');
      expect(doc.statements[0]?.justification).toBe('vulnerable_code_not_in_execute_path');
    });
  });
}
