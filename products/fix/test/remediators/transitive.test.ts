/** Renovate configs for parent bumps (transitive findings), BOM bumps and relocations. */
import { describe, expect, it } from 'vitest';
import type { FixCandidate, RemediationRequest } from '@cvecatcher/contracts';
import { InMemorySecretStore, sampleAsset, sampleFinding, sampleFix, sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import {
  buildPackageConfig,
  findingMarker,
  parseFindingMarkers,
  remediationChange,
  renderPrBody,
  RenovateRemediator,
} from '../../src/remediators/index.js';
import { ADV_LODASH } from '@cvecatcher/contracts/fakes';
import { fixture, RecordingRunner, VERSION_OK } from './helpers.js';

const SELF = sampleTarget({ id: 'tgt-self', ref: 'acme/cvecatcher', defaultBranch: 'main' });

function transitiveReq(name: string, version: string, fix: Partial<FixCandidate>, context = ''): RemediationRequest {
  const asset = sampleAsset(name, version, 'npm', { location: { targetId: 'tgt-self', manifestPath: 'pnpm-lock.yaml', direct: false } });
  return {
    ctx: tenantContext(),
    finding: sampleFinding(asset),
    target: SELF,
    fix: sampleFix({ currentVersion: version, targetVersion: '6.4.5', bump: 'major', fixedVersions: ['6.4.5'], ...fix }),
    context,
  };
}

const VITEST_PARENT = { name: 'vitest', currentVersion: '2.1.9', targetVersion: '4.1.12', bump: 'major' as const };

describe('remediationChange', () => {
  it('upgrade / parent / replacement', () => {
    const direct = { finding: sampleFinding(), fix: sampleFix() };
    expect(remediationChange(direct)).toEqual({ kind: 'upgrade', name: 'lodash', version: '4.17.21' });
    expect(remediationChange(transitiveReq('vite', '5.4.21', { parent: VITEST_PARENT }))).toEqual({ kind: 'parent', name: 'vitest', version: '4.1.12', from: '2.1.9' });
    const bc = sampleFinding(sampleAsset('org.bouncycastle:bcprov-jdk15on', '1.69', 'maven', { location: { targetId: 't', manifestPath: 'pom.xml', direct: true } }));
    const reloc = sampleFix({ currentVersion: '1.69', targetVersion: '1.78', fixedVersions: [], parent: { name: 'org.bouncycastle:bcprov-jdk18on', currentVersion: '1.69', targetVersion: '1.78', bump: 'major' } });
    expect(remediationChange({ finding: bc, fix: reloc })).toEqual({ kind: 'replacement', name: 'org.bouncycastle:bcprov-jdk15on', version: '1.78', replacementName: 'org.bouncycastle:bcprov-jdk18on' });
    // A BOM bump on a direct, versionless member keeps fixedVersions -> parent, not replacement.
    expect(remediationChange({ finding: bc, fix: { ...reloc, fixedVersions: ['1.78'] } }).kind).toBe('parent');
  });
});

describe('RenovateRemediator: parent bump', () => {
  const r = new RenovateRemediator({ runner: new RecordingRunner({}), secrets: new InMemorySecretStore() });

  it('supports a transitive finding only when Watch found its parent', () => {
    expect(r.supports(transitiveReq('vite', '5.4.21', {}))).toBe(false); // D4: "unsupported"
    expect(r.supports(transitiveReq('vite', '5.4.21', { parent: VITEST_PARENT }))).toBe(true);
    expect(r.supports(transitiveReq('vite', '5.4.21', { parent: { ...VITEST_PARENT, targetVersion: '2.1.9' } }))).toBe(false);
  });

  it('bumps the parent to exactly its target, scoped to the workspace around the lockfile', () => {
    const c = buildPackageConfig(transitiveReq('vite', '5.4.21', { parent: VITEST_PARENT }));
    expect(c.packageRules).toEqual([
      { matchPackageNames: ['*'], enabled: false },
      { matchPackageNames: ['vitest'], matchManagers: ['npm'], enabled: true, allowedVersions: '/^4\\.1\\.12$/', rangeStrategy: 'bump', prBodyNotes: [expect.stringContaining('cvecatcher:finding=')] },
    ]);
    expect(c.includePaths).toBeUndefined(); // root pnpm-lock.yaml: every package.json of the workspace
    expect(c.baseBranchPatterns).toEqual(['main']);
  });

  it('findings sharing a parent get the same config (same branch) and one marker each', () => {
    const vite = transitiveReq('vite', '5.4.21', { parent: VITEST_PARENT });
    const tinypool = transitiveReq('tinypool', '1.1.1', { parent: VITEST_PARENT });
    const markers = [vite.finding.id, tinypool.finding.id].map(findingMarker).join('\n');
    const a = buildPackageConfig({ ...vite, context: `Group body\n${markers}` });
    const b = buildPackageConfig({ ...tinypool, context: `Group body\n${markers}` });
    expect(JSON.stringify(a.packageRules)).toBe(JSON.stringify(b.packageRules));
    const notes = a.packageRules[1]!.prBodyNotes!;
    expect(notes.slice(0, 2)).toEqual([vite.finding.id, tinypool.finding.id].sort().map(findingMarker));
    expect(notes[2]).toBe('Group body');
    expect(parseFindingMarkers(notes.join('\n'))).toEqual([vite.finding.id, tinypool.finding.id].sort());
  });

  it('finds the parent PR in the Renovate log', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/cvecatcher': { stdout: fixture('parent-pr-created.jsonl') } });
    const secrets = new InMemorySecretStore();
    await secrets.put(T, 'github.token', 'ghs_x');
    const rem = new RenovateRemediator({ runner, secrets });
    const out = await rem.propose(transitiveReq('vite', '5.4.21', { parent: VITEST_PARENT }));
    expect(out).toMatchObject({ kind: 'pr', id: '412', branch: 'cvecatcher/vitest-4.1.12', remediator: 'renovate', aiAuthored: false });
  });

  it('PR body names the parent change', () => {
    const req = transitiveReq('vite', '5.4.21', { parent: VITEST_PARENT });
    expect(renderPrBody(req.finding, req.fix, ADV_LODASH)).toContain('| Fixed by | `vitest` `2.1.9` → `4.1.12` (major) |');
  });
});

describe('RenovateRemediator: relocation', () => {
  const r = new RenovateRemediator({ runner: new RecordingRunner({}), secrets: new InMemorySecretStore() });
  const reloc = (manifestPath: string): RemediationRequest => ({
    ctx: tenantContext(),
    finding: sampleFinding(sampleAsset('org.bouncycastle:bcprov-jdk15on', '1.69', 'maven', { location: { targetId: 't', manifestPath, direct: true } })),
    target: sampleTarget(),
    fix: sampleFix({ currentVersion: '1.69', targetVersion: '1.78', bump: 'major', fixedVersions: [], parent: { name: 'org.bouncycastle:bcprov-jdk18on', currentVersion: '1.69', targetVersion: '1.78', bump: 'major' } }),
    context: '',
  });

  it('replaces the artifact in a POM (Renovate replacementName); Gradle cannot rename, so unsupported', () => {
    expect(r.supports(reloc('pom.xml'))).toBe(true);
    expect(r.supports(reloc('build.gradle.kts'))).toBe(false);
    const rule = buildPackageConfig(reloc('pom.xml')).packageRules[1]!;
    expect(rule).toMatchObject({ matchPackageNames: ['org.bouncycastle:bcprov-jdk15on'], replacementName: 'org.bouncycastle:bcprov-jdk18on', replacementVersion: '1.78', enabled: true });
    expect(rule.allowedVersions).toBeUndefined();
    const req = reloc('pom.xml');
    expect(renderPrBody(req.finding, req.fix, ADV_LODASH)).toContain('| Replace with | `org.bouncycastle:bcprov-jdk18on` `1.78`');
  });
});
