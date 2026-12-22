/**
 * The worker's activity decorators emit each product event once, with pseudonymous fields only (workspace id,
 * enumerations, counts): never a repo, target, finding, package, PR or user id.
 */
import { describe, expect, it } from 'vitest';
import type { CiResult, Finding, FixCandidate, RemediationRef, Sbom } from '@cvecatcher/contracts';
import {
  FakeEventSink, InMemoryFindingRepository, RecordingLogger, T, fixedClock, sampleAsset, sampleFinding, sampleSbom, tenantContext,
} from '@cvecatcher/contracts/fakes';
import type { FixActivities, InventoryActivities, PlatformActivities } from '@cvecatcher/contracts/temporal';
import { createTelemetryWiring, InMemoryFirstScanLedger, isFinalFailure, SCAN_MAX_ATTEMPTS, type AttemptOf } from '../../src/telemetry/index.js';

const NOW = '2026-11-30T12:00:00.000Z';
const TARGET = 'tgt-payments-secret';
const PR: RemediationRef = { kind: 'pr', provider: 'github', id: 'acme/payments-secret#42', url: 'https://github.com/acme/payments-secret/pull/42', aiAuthored: false, remediator: 'renovate' };
const FIX: FixCandidate = { currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch', fixedVersions: ['4.17.21'], remainingAdvisories: [], withinConstraint: true, foundAt: NOW };
const RED: CiResult = { status: 'failure', summary: 'tests failed in payments-secret' };
const GREEN: CiResult = { status: 'success' };

/** Nothing identifying may leave the decorators: repo, target, finding, package, PR, URL. */
const FORBIDDEN = /payments|secret|lodash|acme|github\.com|tgt-|#42|f-|sbom-/;
/** The events minus their workspace id (the fake tenant is "t-acme"): what must not carry identifiers. */
const leakable = (events: readonly { tenantId: string }[]) => JSON.stringify(events.map(({ tenantId: _t, ...rest }) => rest));

function world(opts: { attempt?: AttemptOf; sbom?: Sbom | null; seen?: string[] } = {}) {
  const sink = new FakeEventSink();
  const logger = new RecordingLogger();
  const clock = fixedClock(NOW);
  const findings = new InMemoryFindingRepository(clock);
  const wiring = createTelemetryWiring({
    sink, clock, logger, findings,
    context: async (tenantId) => tenantContext(tenantId),
    firstScan: new InMemoryFirstScanLedger(opts.seen ?? []),
    attempt: opts.attempt ?? (() => 1),
  });
  const sbom = opts.sbom === undefined
    ? sampleSbom([sampleAsset('lodash', '4.17.20'), sampleAsset('requests', '2.0.0', 'pypi'), sampleAsset('internal-secret-lib', '1.0.0', 'npm')], {
        targetId: TARGET,
        gaps: [{ kind: 'unread-manifest', ecosystem: 'maven', path: 'services/payments-secret/pom.xml', message: 'not read' } as unknown as NonNullable<Sbom['gaps']>[number]],
      })
    : opts.sbom;
  let generate: () => Promise<{ sbomId: string; changed: boolean }> = async () => ({ sbomId: 'sbom-1', changed: true });
  const inventory: InventoryActivities = {
    listTargets: async () => [],
    generateAndStoreSbom: () => generate(),
    uploadSbomToDependencyTrack: async () => {},
    latestSbom: async () => sbom,
    assetPresent: async () => ({ sbomId: 'sbom-1', present: true }),
  };
  const fixActs: FixActivities = {
    proposeRemediation: async () => PR,
    attemptAiPatch: async (_t, _f, r) => ({ ...r, aiAuthored: true, remediator: 'ai-patch' }),
    evaluateAutoMerge: async () => ({ merge: false, reasons: ['review'] }),
    mergeRemediation: async () => {},
  };
  const audits: string[] = [];
  const platform: PlatformActivities = {
    hasEntitlement: async () => true,
    getFinding: async () => null,
    upsertFinding: async () => {},
    transitionFinding: async () => { throw new Error('unused'); },
    audit: async (_t, action) => { audits.push(action); },
  };
  return {
    sink, logger, findings, wiring, audits,
    inv: wiring.inventory(inventory),
    fix: wiring.fix(fixActs),
    platform: wiring.platform(platform),
    failNext(err: Error) { generate = async () => { throw err; }; },
    async settle() { await wiring.idle(); },
  };
}

async function seedFinding(w: ReturnType<typeof world>, over: Partial<Finding> = {}): Promise<Finding> {
  const f = sampleFinding(sampleAsset('lodash', '4.17.20', 'npm'), undefined, over);
  await w.findings.upsert(tenantContext(T), f);
  return f;
}

describe('scan events', () => {
  it('emits scan_completed per scanned target and first_scan_completed once per workspace', async () => {
    const w = world();
    await w.inv.generateAndStoreSbom(T, TARGET);
    await w.settle();
    await w.inv.generateAndStoreSbom(T, TARGET);
    await w.settle();
    expect(w.sink.events.map((e) => e.name)).toEqual(['scan_completed', 'first_scan_completed', 'scan_completed']);
    expect(w.sink.events[0]).toEqual({
      name: 'scan_completed', tenantId: T, at: NOW,
      props: { 'components.maven': 0, 'gaps.maven': 1, 'components.npm': 2, 'gaps.npm': 0, 'components.pypi': 1, 'gaps.pypi': 0, components: 3, gaps: 1, ecosystems: 3, durationMs: 0 },
    });
    expect(w.sink.events[1]).toEqual({ name: 'first_scan_completed', tenantId: T, at: NOW, props: { components: 3, durationMs: 0 } });
    expect(w.sink.events.every((e) => e.actor === undefined)).toBe(true);
    expect(leakable(w.sink.events)).not.toMatch(FORBIDDEN);
  });

  it('does not repeat first_scan_completed for a workspace that already scanned', async () => {
    const w = world({ seen: [T] });
    await w.inv.generateAndStoreSbom(T, TARGET);
    await w.settle();
    expect(w.sink.events.map((e) => e.name)).toEqual(['scan_completed']);
  });

  it('concurrent targets of one run claim the first scan once', async () => {
    const w = world();
    await Promise.all([w.inv.generateAndStoreSbom(T, 'a'), w.inv.generateAndStoreSbom(T, 'b'), w.inv.generateAndStoreSbom(T, 'c')]);
    await w.settle();
    expect(w.sink.events.filter((e) => e.name === 'first_scan_completed')).toHaveLength(1);
    expect(w.sink.events.filter((e) => e.name === 'scan_completed')).toHaveLength(3);
  });

  it('emits scan_failed only when Temporal will not retry, with the error class as reason', async () => {
    let attempt = 1;
    const w = world({ attempt: () => attempt });
    const clone = Object.assign(new Error('git clone of github.com/acme/payments-secret failed'), { name: 'GitCloneError' });
    w.failNext(clone);
    for (attempt = 1; attempt < SCAN_MAX_ATTEMPTS; attempt++) await expect(w.inv.generateAndStoreSbom(T, TARGET)).rejects.toBe(clone);
    await w.settle();
    expect(w.sink.events).toEqual([]);
    attempt = SCAN_MAX_ATTEMPTS;
    await expect(w.inv.generateAndStoreSbom(T, TARGET)).rejects.toBe(clone);
    await w.settle();
    expect(w.sink.events).toEqual([{ name: 'scan_failed', tenantId: T, at: NOW, props: { reason: 'clone-failed', durationMs: 0 } }]);
    expect(leakable(w.sink.events)).not.toMatch(FORBIDDEN);
  });

  it('a non-retryable failure is final on the first attempt', async () => {
    const w = world({ attempt: () => 1 });
    w.failNext(Object.assign(new Error('x'), { name: 'TenantIsolationError' }));
    await expect(w.inv.generateAndStoreSbom(T, TARGET)).rejects.toThrow();
    await w.settle();
    expect(w.sink.events.map((e) => [e.name, e.props?.reason])).toEqual([['scan_failed', 'other']]);
    expect(isFinalFailure({ nonRetryable: true }, 1)).toBe(true);
    expect(isFinalFailure(new Error('x'), undefined)).toBe(true);
    expect(isFinalFailure(new Error('x'), 2)).toBe(false);
  });

  it('a scan whose SBOM cannot be read back still counts, with zero components', async () => {
    const w = world({ sbom: null });
    await w.inv.generateAndStoreSbom(T, TARGET);
    await w.settle();
    expect(w.sink.events[0]).toMatchObject({ name: 'scan_completed', props: { components: 0, gaps: 0, ecosystems: 0 } });
  });

  it('never fails the activity when the sink or the ledger fails', async () => {
    const w = world();
    const broken = createTelemetryWiring({
      sink: { record: () => Promise.reject(new Error('db down')) }, clock: fixedClock(NOW), logger: w.logger, findings: w.findings,
      context: async (t) => tenantContext(t), firstScan: { claimFirst: () => Promise.reject(new Error('db down')) }, attempt: () => 1,
    });
    const inv = broken.inventory({ ...w.inv, generateAndStoreSbom: async () => ({ sbomId: 's', changed: false }) });
    await expect(inv.generateAndStoreSbom(T, TARGET)).resolves.toEqual({ sbomId: 's', changed: false });
    await broken.idle();
  });
});

describe('fix PR events', () => {
  it('fix_pr_opened when a PR is opened, with the finding\'s ecosystem only', async () => {
    const w = world();
    const f = await seedFinding(w);
    await expect(w.fix.proposeRemediation(T, f.id, FIX)).resolves.toEqual(PR);
    await w.settle();
    expect(w.sink.events).toEqual([{ name: 'fix_pr_opened', tenantId: T, at: NOW, props: { ecosystem: 'npm', source: 'worker' } }]);
    expect(leakable(w.sink.events)).not.toMatch(FORBIDDEN);
  });

  it('nothing for a noop or a ticket', async () => {
    const w = world();
    const f = await seedFinding(w);
    const noop = w.wiring.fix({ proposeRemediation: async () => ({ kind: 'noop', reason: 'up to date' }), attemptAiPatch: async () => null, evaluateAutoMerge: async () => ({ merge: false, reasons: [] }), mergeRemediation: async () => {} });
    await noop.proposeRemediation(T, f.id, FIX);
    const ticket = w.wiring.fix({ proposeRemediation: async () => ({ ...PR, kind: 'ticket', provider: 'jira' }), attemptAiPatch: async () => null, evaluateAutoMerge: async () => ({ merge: false, reasons: [] }), mergeRemediation: async () => {} });
    await ticket.proposeRemediation(T, f.id, FIX);
    await w.settle();
    expect(w.sink.events).toEqual([]);
  });

  it('a red CI on a breaking fix counts once: at ai-patch, not again at the auto-merge decision', async () => {
    const w = world();
    const f = await seedFinding(w);
    const breaking: FixCandidate = { ...FIX, risk: { breaking: true, source: 'changelog', confidence: 0.9 } as unknown as FixCandidate['risk'] };
    await w.fix.attemptAiPatch(T, f.id, PR, RED);
    await w.fix.evaluateAutoMerge(T, breaking, PR, RED); // ai-patch returned null and CI is still red
    await w.fix.evaluateAutoMerge(T, breaking, { ...PR, aiAuthored: true }, GREEN);
    await w.settle();
    expect(w.sink.events).toEqual([{ name: 'fix_pr_failed_ci', tenantId: T, at: NOW, props: { ecosystem: 'npm', source: 'worker' } }]);
  });

  it('a red CI on a non-breaking fix counts at the decision; the ecosystem comes from the PR_OPEN finding', async () => {
    const w = world();
    await seedFinding(w, { state: 'PR_OPEN', remediation: PR });
    await w.fix.evaluateAutoMerge(T, FIX, PR, RED);
    await w.fix.evaluateAutoMerge(T, FIX, PR, GREEN);
    await w.settle();
    expect(w.sink.events).toEqual([{ name: 'fix_pr_failed_ci', tenantId: T, at: NOW, props: { ecosystem: 'npm', source: 'worker' } }]);
  });

  it('a PR this process opened needs no lookup for its ecosystem', async () => {
    const w = world();
    const f = await seedFinding(w, { asset: sampleAsset('requests', '2.0.0', 'pypi') });
    await w.fix.proposeRemediation(T, f.id, FIX);
    await w.settle();
    await w.fix.evaluateAutoMerge(T, FIX, PR, RED);
    await w.settle();
    expect(w.sink.events.map((e) => [e.name, e.props?.ecosystem])).toEqual([['fix_pr_opened', 'pypi'], ['fix_pr_failed_ci', 'pypi']]);
  });

  it('fix_pr_merged on the pr.merged and pr.auto_merged audits, nothing on other audits', async () => {
    const w = world();
    const f = await seedFinding(w);
    await w.platform.audit(T, 'remediation.opened', { type: 'finding', id: f.id }, { prId: PR.id });
    await w.platform.audit(T, 'pr.merged', { type: 'finding', id: f.id }, { prId: PR.id, url: PR.url }, { type: 'human', ref: 'pr_1' });
    await w.platform.audit(T, 'pr.auto_merged', { type: 'finding', id: f.id }, { prId: PR.id, url: PR.url });
    await w.settle();
    expect(w.audits).toEqual(['remediation.opened', 'pr.merged', 'pr.auto_merged']);
    expect(w.sink.events).toEqual([
      { name: 'fix_pr_merged', tenantId: T, at: NOW, props: { ecosystem: 'npm', source: 'worker' } },
      { name: 'fix_pr_merged', tenantId: T, at: NOW, props: { ecosystem: 'npm', source: 'worker', auto: true } },
    ]);
    expect(leakable(w.sink.events)).not.toMatch(FORBIDDEN);
  });

  it('an audit that fails emits nothing (the workflow retries it)', async () => {
    const w = world();
    const failing = w.wiring.platform({ ...w.platform, audit: async () => { throw new Error('db down'); } });
    await expect(failing.audit(T, 'pr.merged', { type: 'finding', id: 'f-1' }, {})).rejects.toThrow('db down');
    await w.settle();
    expect(w.sink.events).toEqual([]);
  });

  it('an unknown finding still counts, as ecosystem "other"', async () => {
    const w = world();
    await w.fix.proposeRemediation(T, 'f-missing', FIX);
    await w.settle();
    expect(w.sink.events).toEqual([{ name: 'fix_pr_opened', tenantId: T, at: NOW, props: { ecosystem: 'other', source: 'worker' } }]);
  });
});
