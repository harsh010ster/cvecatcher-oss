import { describe, expect, it } from 'vitest';
import type { Finding, MatchCandidate, NotificationEvent, Verdict } from '@cvecatcher/contracts';
import { findingId } from '@cvecatcher/contracts';
import { ReferenceVexBuilder } from '@cvecatcher/contracts/fakes';
import { buildFakeWorld, DEFAULT_TEAM_ID, FIXTURE_NOW, repoFixtures, type FakeWorld } from '../src/index.js';

/** Runs the Detect -> Triage pipeline through the fake activities, like the Wave 2 workflows will. */
async function detectAndTriage(w: FakeWorld) {
  const a = w.activities;
  const t = w.tenantId;
  const findings: { finding: Finding; verdict: Verdict }[] = [];
  for (const target of await a.listTargets(t, [])) {
    const candidates: MatchCandidate[] = await a.matchTarget(t, target.id, 'all');
    for (const c of candidates) {
      const owner = await a.resolveOwner(t, c.asset, target.id);
      const priority = await a.scoreCandidate(t, c);
      const advisory = (await a.getAdvisory(c.advisoryId))!;
      const id = findingId(t, c.advisoryId, c.asset.id, owner.teamId);
      await a.upsertFinding(t, { id, tenantId: t, advisoryId: c.advisoryId, aliases: advisory.aliases, asset: c.asset, targetRef: target.ref, owner, state: 'NEW', priority, createdAt: FIXTURE_NOW, updatedAt: FIXTURE_NOW });
      const verdict = await a.analyzeReachability(t, id);
      const state = verdict.verdict === 'not_affected' ? 'NOT_AFFECTED' : verdict.verdict === 'affected' ? 'AFFECTED' : 'NEEDS_HUMAN';
      findings.push({ finding: await a.transitionFinding(t, id, state, { verdict }), verdict });
    }
  }
  return findings.sort((x, y) => x.finding.id.localeCompare(y.finding.id));
}

const key = (f: Finding) => `${f.advisoryId} ${f.asset.name} ${f.asset.location.manifestPath} -> ${f.owner.teamId}`;

describe('buildFakeWorld', () => {
  it('seeds tenant, entitlements, advisories, targets, SBOMs and teams', async () => {
    const w = await buildFakeWorld();
    expect(await w.platform.tenants.get(w.tenantId)).toMatchObject({ id: 't-acme', aiProvider: 'anthropic-api' });
    expect(await w.activities.hasEntitlement(w.tenantId, 'fix', FIXTURE_NOW)).toBe(true);
    expect(await w.activities.hasEntitlement(w.tenantId, 'vendor', FIXTURE_NOW)).toBe(false);
    expect((await w.activities.listTargets(w.tenantId, [])).map((x) => x.id)).toEqual(['tgt-go-negative', 'tgt-java-log4j', 'tgt-monorepo', 'tgt-node-lodash', 'tgt-python-requests']);
    expect(await w.advisories.store.get('CVE-2021-44228')).toMatchObject({ kev: { knownRansomwareUse: true } });
    expect((await w.ownership.teams.list(w.ctx)).map((x) => x.id)).toContain(DEFAULT_TEAM_ID);
    expect(w.reachability.list().map((r) => r.key)).toEqual(['govulncheck', 'osv-callanalysis', 'ai-reachability']);
  });

  it('detect + triage yields exactly the expected findings, owners and verdicts', async () => {
    const w = await buildFakeWorld();
    const results = await detectAndTriage(w);
    const expected = repoFixtures().flatMap((r) => r.expectedFindings.map((e) => `${e.advisoryId} ${e.packageName} ${e.manifestPath} -> ${e.teamId}`));
    expect(results.map((r) => key(r.finding)).sort()).toEqual(expected.sort());

    const byKey = Object.fromEntries(results.map((r) => [key(r.finding), r.finding]));
    // deterministic analyzers on fixture source
    expect(byKey['CVE-2021-23337 lodash package-lock.json -> checkout']!.state).toBe('AFFECTED');
    expect(byKey['CVE-2021-23337 lodash services/payments/package-lock.json -> payments']!.verdict).toMatchObject({ verdict: 'affected', source: 'deterministic', evidence: [{ kind: 'call_path', file: 'services/payments/src/index.js' }] });
    expect(byKey['CVE-2021-23337 lodash services/search/package-lock.json -> search']!.verdict).toMatchObject({ verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path' });
    expect(byKey['CVE-2022-32149 golang.org/x/text go.mod -> growth']!.verdict).toMatchObject({ verdict: 'not_affected', analyzer: 'govulncheck', confidence: 1 });
    // maven/pypi fall through to (fake) AI, labelled as such
    const log4j = byKey['CVE-2021-44228 org.apache.logging.log4j:log4j-core pom.xml -> billing']!;
    expect(log4j.verdict).toMatchObject({ verdict: 'affected', source: 'ai', analyzer: 'ai-reachability', modelId: 'fake-model-1' });
    expect(w.ai.callLog.records.map((r) => r.findingId).sort()).toEqual([log4j.id, byKey['CVE-2023-32681 requests requirements.txt -> data']!.id].sort());

    // log4j (KEV, CVSS 10, EPSS ~1) is the top priority
    const affected = results.filter((r) => r.finding.state === 'AFFECTED').sort((a, b) => b.finding.priority.score - a.finding.priority.score);
    expect(affected[0]!.finding.advisoryId).toBe('CVE-2021-44228');
    expect(affected[0]!.finding.priority).toMatchObject({ tier: 'critical', factors: { kev: true } });
    expect(affected).toHaveLength(4);
  });

  it('finds the minimal fixed versions and routes PRs through the reference auto-merge policy', async () => {
    const w = await buildFakeWorld();
    const results = await detectAndTriage(w);
    const t = w.tenantId;
    const fixes: Record<string, string | null> = {};
    for (const { finding } of results) fixes[key(finding)] = (await w.activities.checkFixAvailability(t, finding.id, FIXTURE_NOW))?.targetVersion ?? null;
    for (const r of repoFixtures()) for (const e of r.expectedFindings) expect(fixes[`${e.advisoryId} ${e.packageName} ${e.manifestPath} -> ${e.teamId}`]).toBe(e.minimalFix);

    const lodash = results.find((r) => r.finding.owner.teamId === 'checkout')!.finding;
    const fix = (await w.activities.checkFixAvailability(t, lodash.id, FIXTURE_NOW))!;
    expect(fix).toMatchObject({ bump: 'patch', withinConstraint: true, remainingAdvisories: [] });
    const risk = await w.activities.classifyReleaseRisk(t, lodash.id, fix);
    const outcome = await w.activities.proposeRemediation(t, lodash.id, { ...fix, risk });
    if (outcome.kind === 'noop') throw new Error('expected a PR, got noop');
    const pr = outcome;
    expect(w.remediation.renovate.proposals[0]!.context).toContain('CVE-2021-23337');
    const decision = await w.activities.evaluateAutoMerge(t, { ...fix, risk }, pr, { status: 'success' });
    expect(decision.merge).toBe(true);
    await w.activities.mergeRemediation(t, pr);
    expect(w.remediation.github.merges).toEqual([{ repo: 'acme/checkout-mailer', pr: 1 }]);

    const requests = results.find((r) => r.finding.owner.teamId === 'data')!.finding;
    const rfix = (await w.activities.checkFixAvailability(t, requests.id, FIXTURE_NOW))!;
    expect(rfix).toMatchObject({ targetVersion: '2.31.0', withinConstraint: false });
    const aiPr = { ...pr, aiAuthored: true };
    expect((await w.activities.evaluateAutoMerge(t, { ...fix, risk }, aiPr, { status: 'success' })).merge).toBe(false);
  });

  it('notifies each team in its own channel and edits in place on state change', async () => {
    const w = await buildFakeWorld({ repos: ['monorepo'] });
    const results = await detectAndTriage(w);
    expect(results.map((r) => r.finding.owner.teamId)).toEqual(expect.arrayContaining(['payments', 'search']));
    const ev = (finding: Finding, kind: NotificationEvent['kind']): NotificationEvent => ({ kind, finding, actions: ['not_affected', 'take_it'], aiDerived: finding.verdict?.source === 'ai', mentionOnCall: false });
    for (const { finding } of results) expect(await w.activities.notifyOwner(w.tenantId, ev(finding, 'affected'))).toEqual({ sent: true });
    expect(w.notify.slack.posts.map((p) => p.ref.channel).sort()).toEqual(['#payments-sec', '#search-sec']);
    await w.activities.notifyOwner(w.tenantId, ev(results[0]!.finding, 'state_changed'));
    expect(w.notify.slack.posts).toHaveLength(2);
    expect(w.notify.slack.updates).toHaveLength(1);
    expect(w.notify.slack.updates[0]!.ref).toEqual(w.notify.slack.posts.find((p) => p.event.finding.id === results[0]!.finding.id)!.ref);
  });

  it('routes unowned assets to the default team', async () => {
    const w = await buildFakeWorld();
    const asset = (await w.activities.latestSbom(w.tenantId, 'tgt-node-lodash'))!.components[0]!;
    await w.inventory.targets.upsert(w.ctx, { id: 'tgt-unowned', tenantId: w.tenantId, kind: 'repo', ref: 'acme/unowned', internetFacing: false, environment: 'dev' });
    expect(await w.activities.resolveOwner(w.tenantId, asset, 'tgt-unowned')).toEqual({ teamId: DEFAULT_TEAM_ID, resolvedBy: 'default', matchedRule: 'default team' });
  });

  it('second run hits the verdict cache (zero model calls) and produces byte-identical VEX', async () => {
    const w = await buildFakeWorld();
    const first = await detectAndTriage(w);
    const modelCalls = w.ai.provider.requests.length;
    expect(modelCalls).toBe(2);
    const vex = (fs: { finding: Finding }[]) => ReferenceVexBuilder.serialize(w.comply.vex.build(fs.map((f) => f.finding), { author: 'cvecatcher', timestamp: FIXTURE_NOW, docId: 'vex-1' }));

    // fresh stores, same cache/provider: simulate a re-run
    const w2 = await buildFakeWorld();
    w2.reachability = w.reachability; // analyzers bound to w's AI provider + verdict cache
    const second = await detectAndTriage(w2);
    expect(w.ai.provider.requests.length).toBe(modelCalls);
    expect(w.ai.callLog.records.filter((r) => r.cacheHit)).toHaveLength(2);
    expect(vex(second)).toBe(vex(first));
  });

  it('redacts secrets and emails before the model sees them', async () => {
    const w = await buildFakeWorld({ repos: ['java-log4j'] });
    const t = w.tenantId;
    const [c] = await w.activities.matchTarget(t, 'tgt-java-log4j', 'all');
    const id = findingId(t, c!.advisoryId, c!.asset.id, 'billing');
    await w.activities.upsertFinding(t, { id, tenantId: t, advisoryId: c!.advisoryId, aliases: [], asset: c!.asset, targetRef: 'acme/billing-service', owner: { teamId: 'billing', resolvedBy: 'codeowners', matchedRule: '*' }, state: 'NEW', priority: await w.activities.scoreCandidate(t, c!), createdAt: FIXTURE_NOW, updatedAt: FIXTURE_NOW });
    const redactor = w.ai.redactor;
    const orig = redactor.redact.bind(redactor);
    redactor.redact = (b, l) => orig({ ...b, files: [...b.files, { path: 'config.properties', content: 'aws.key=AKIAABCDEFGHIJKLMNOP\nowner=jane.doe@example.com', startLine: 1 }] }, l);
    await w.activities.analyzeReachability(t, id);
    const sent = JSON.stringify(w.ai.provider.requests[0]!.input);
    expect(sent).not.toContain('AKIAABCDEFGHIJKLMNOP');
    expect(sent).not.toContain('jane.doe@example.com');
    expect(sent).toContain('[REDACTED:secret]');
  });

  it('with ai disabled, maven/pypi findings need a human and no model is called', async () => {
    const w = await buildFakeWorld({ aiProvider: 'disabled' });
    const results = await detectAndTriage(w);
    expect(w.ai.provider.requests).toHaveLength(0);
    expect(results.filter((r) => r.finding.state === 'NEEDS_HUMAN').map((r) => r.finding.asset.ecosystem).sort()).toEqual(['maven', 'pypi']);
  });

  it('records activity calls and supports platform activities', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    await w.activities.audit(w.tenantId, 'finding.transition', { type: 'finding', id: 'f1' }, { to: 'AFFECTED' });
    expect(await w.platform.audit.verify(w.tenantId)).toEqual({ ok: true });
    const page = await w.activities.fetchAdvisoryPage('kev', null);
    expect(page).toMatchObject({ upserted: 0, enriched: 1, hasMore: false });
    const sbom = await w.activities.generateAndStoreSbom(w.tenantId, 'tgt-node-lodash');
    expect(sbom.changed).toBe(false);
    await w.activities.uploadSbomToDependencyTrack(w.tenantId, sbom.sbomId);
    expect(w.inventory.dependencyTrack.uploads).toEqual([{ target: 'tgt-node-lodash', sbomId: sbom.sbomId }]);
    const asset = (await w.activities.latestSbom(w.tenantId, 'tgt-node-lodash'))!.components[0]!;
    expect(await w.activities.assetPresent(w.tenantId, 'tgt-node-lodash', asset.id)).toEqual({ sbomId: sbom.sbomId, present: true });
    expect(w.activityCalls.map((c) => c.name)).toEqual(['audit', 'fetchAdvisoryPage', 'generateAndStoreSbom', 'uploadSbomToDependencyTrack', 'latestSbom', 'assetPresent']);
    expect((await w.activities.listAdvisoriesModifiedSince('2026-01-01', 10)).advisories.map((a) => a.id)).toEqual(['CVE-2022-32149', 'CVE-2021-44228', 'CVE-2023-32681', 'CVE-2021-23337']);
  });

  it('is deterministic across builds', async () => {
    const run = async () => JSON.stringify((await detectAndTriage(await buildFakeWorld())).map((r) => r.finding));
    expect(await run()).toBe(await run());
  });
});
