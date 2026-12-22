/** Findings fixed by the same change share one PR (dogfood D4: vite, tinypool, @vitest/mocker and vitest). */
import { describe, expect, it } from 'vitest';
import type { Advisory, Finding, FixCandidate } from '@cvecatcher/contracts';
import { ADV_LODASH, sampleAsset, sampleFinding, sampleFix } from '@cvecatcher/contracts/fakes';
import { changeKey, maxBump, naiveCompare } from '../../src/activities/fix-activities.js';
import { parseFindingMarkers } from '../../src/remediators/index.js';
import { fixture } from './helpers.js';

const adv = (id: string): Advisory => ({ ...ADV_LODASH, id, aliases: [], summary: `advisory ${id}` });
const lock = (name: string, version: string, direct: boolean, targetId = 'tgt-payments') =>
  sampleAsset(name, version, 'npm', { location: { targetId, manifestPath: 'pnpm-lock.yaml', direct } });
const parent = (targetVersion: string) => ({ name: 'vitest', currentVersion: '2.1.9', targetVersion, bump: 'major' as const });
const fix = (over: Partial<FixCandidate>): FixCandidate => sampleFix({ bump: 'major', risk: { breaking: true, areas: [], confidence: 0, source: 'none' }, ...over });

async function world() {
  const f = await fixture();
  const members: Finding[] = [
    sampleFinding(lock('vite', '5.4.21', false), adv('GHSA-vite'), { state: 'FIX_AVAILABLE', fix: fix({ currentVersion: '5.4.21', targetVersion: '6.4.2', parent: parent('4.0.0') }) }),
    sampleFinding(lock('tinypool', '1.1.1', false), adv('GHSA-tinypool'), { state: 'FIX_AVAILABLE', fix: fix({ currentVersion: '1.1.1', targetVersion: '2.1.2', parent: parent('4.0.0') }) }),
    sampleFinding(lock('@vitest/mocker', '2.1.9', false), adv('GHSA-mocker'), { state: 'FIX_AVAILABLE', fix: fix({ currentVersion: '2.1.9', targetVersion: '4.1.12', parent: parent('4.1.12') }) }),
    sampleFinding(lock('vitest', '2.1.9', true), adv('GHSA-vitest'), { state: 'FIX_AVAILABLE', fix: fix({ currentVersion: '2.1.9', targetVersion: '4.1.11' }) }),
    // Not in the group: other repo, other parent.
    sampleFinding(lock('vite', '5.4.21', false, 'tgt-other'), adv('GHSA-vite'), { state: 'FIX_AVAILABLE', fix: fix({ currentVersion: '5.4.21', targetVersion: '6.4.2', parent: parent('4.0.0') }) }),
    sampleFinding(lock('esbuild', '0.21.5', false), adv('GHSA-esbuild'), { state: 'FIX_AVAILABLE', fix: fix({ currentVersion: '0.21.5', targetVersion: '0.25.0', parent: { name: 'vite', currentVersion: '5.4.21', targetVersion: '6.0.0', bump: 'major' } }) }),
  ];
  for (const m of members) await f.findings.upsert(f.ctx, m);
  return { f, members };
}

describe('group PRs', () => {
  it('every member proposes the same change (highest target) with the same body listing all members', async () => {
    const { f, members } = await world();
    const group = members.slice(0, 4);
    for (const m of group) await f.activities.proposeRemediation(m.tenantId, m.id, m.fix!);
    const props = f.renovate.proposals;
    expect(props).toHaveLength(4);
    for (const p of props) {
      expect(p.fix.parent?.targetVersion ?? p.fix.targetVersion).toBe('4.1.12');
      expect(p.fix.parent?.bump ?? p.fix.bump).toBe('major');
    }
    // Same context whichever finding's run updates the PR, and it marks all four findings (not the other repo's).
    expect(new Set(props.map((p) => p.context)).size).toBe(1);
    expect(parseFindingMarkers(props[0]!.context)).toEqual(group.map((m) => m.id).sort());
    expect(props[0]!.context).toContain('## Upgrade `vitest` `2.1.9` → `4.1.12` (major)');
    expect(props[0]!.context).toContain('This one change fixes 4 findings');
    // The finding keeps its own fix; only the request carries the group's target.
    expect((await f.findings.get(f.ctx, group[0]!.id))?.fix?.parent?.targetVersion).toBe('4.0.0');
  });

  it('a finding alone keeps its own target and the single-finding body', async () => {
    const { f, members } = await world();
    const esbuild = members[5]!;
    await f.activities.proposeRemediation(esbuild.tenantId, esbuild.id, esbuild.fix!);
    const p = f.renovate.proposals[0]!;
    expect(p.fix.parent?.targetVersion).toBe('6.0.0');
    expect(p.context).toContain('### Security fix: GHSA-esbuild');
    expect(parseFindingMarkers(p.context)).toEqual([]);
  });

  it('auto-merge judges the parent bump (and the group), not the vulnerable package bump', async () => {
    const { f, members } = await world();
    const ref = { kind: 'pr' as const, provider: 'github' as const, id: '1', url: 'https://github.com/acme/payments/pull/1', aiAuthored: false, remediator: 'renovate' as const };
    const ok = sampleFix({ bump: 'patch' });
    expect((await f.activities.evaluateAutoMerge(f.ctx.tenantId, ok, ref, { status: 'success' })).merge).toBe(true);
    // Own package: patch; the parent the PR actually bumps: major.
    const viaParent = sampleFix({ bump: 'patch', parent: { name: 'vitest', currentVersion: '2.1.9', targetVersion: '4.1.12', bump: 'major' } });
    const d = await f.activities.evaluateAutoMerge(f.ctx.tenantId, viaParent, ref, { status: 'success' });
    expect(d.merge).toBe(false);
    expect(d.reasons.join(' ')).toContain('major');
    // Another finding shares the PR with a major parent bump: the shared PR is judged as major.
    const shared = members[0]!;
    await f.findings.transition(f.ctx, shared.id, 'PR_OPEN', { remediation: ref });
    expect((await f.activities.evaluateAutoMerge(f.ctx.tenantId, ok, ref, { status: 'success' })).merge).toBe(false);
  });

  it('helpers', () => {
    expect(maxBump(['patch', 'major', 'minor'])).toBe('major');
    expect(naiveCompare('4.1.12', '4.1.9')).toBe(1);
    expect(naiveCompare('4.1.100.Final', '4.1.99.Final')).toBe(1);
    const reloc = sampleFix({ fixedVersions: [], parent: { name: 'g:new', currentVersion: '1', targetVersion: '2', bump: 'major' } });
    expect(changeKey(sampleFinding(sampleAsset('g:old', '1', 'maven')), reloc)).toBeNull();
  });
});
