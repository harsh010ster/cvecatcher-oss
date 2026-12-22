/**
 * GitHub Actions advisories. Fixtures are the real OSV records (api.osv.dev, recorded 2026-11-30):
 * GHSA-mrrh-fwg8-r2c3 (tj-actions/changed-files, CVE-2025-30066, all versions before 46.0.1) and GHSA-cxww-7g56-2vh6
 * (actions/download-artifact 4.0.0 up to 4.1.3).
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { actionNameOf, actionVersionAffected, compareActionVersions, matchActionAdvisories, type ActionAssetLike, type OsvActionRecord } from '../../src/actions/index.js';

const rec = (id: string) => JSON.parse(readFileSync(new URL(`./fixtures/${id}.json`, import.meta.url), 'utf8')) as OsvActionRecord;
const TJ = rec('GHSA-mrrh-fwg8-r2c3');
const DL = rec('GHSA-cxww-7g56-2vh6');
const asset = (id: string, repo: string, ref: string, version: string, versionStatus: ActionAssetLike['versionStatus']): ActionAssetLike =>
  ({ id, name: repo, version, versionStatus, purl: `pkg:github/${repo}@${ref}` });

describe('compareActionVersions', () => {
  it('numeric, with or without v, missing parts are zero, pre-release first', () => {
    expect(compareActionVersions('v4.1.3', '4.1.3')).toBe(0);
    expect(compareActionVersions('v4.10.0', 'v4.9.9')).toBe(1);
    expect(compareActionVersions('v4', '4.0.0')).toBe(0);
    expect(compareActionVersions('4.1.0-beta.1', '4.1.0')).toBe(-1);
    expect(compareActionVersions('main', '1.0.0')).toBeNull();
  });
});

describe('actionVersionAffected', () => {
  const dl = DL.affected![0]!;
  const tj = TJ.affected![0]!;
  it('exact versions follow OSV events', () => {
    expect(actionVersionAffected('v4.1.2', 'exact', dl)).toBe('affected');
    expect(actionVersionAffected('v4.1.3', 'exact', dl)).toBe('not-affected');
    expect(actionVersionAffected('v3.0.2', 'exact', dl)).toBe('not-affected');
    expect(actionVersionAffected('v45.0.7', 'exact', tj)).toBe('affected');
  });
  it('a moving tag is affected only when its whole line is: v4 picked up 4.1.3, v45 never got a fix', () => {
    expect(actionVersionAffected('v4', 'range', dl)).toBe('not-affected');
    expect(actionVersionAffected('v45', 'range', tj)).toBe('affected');
    expect(actionVersionAffected('v46', 'range', tj)).toBe('not-affected');
    expect(actionVersionAffected('v4.0', 'range', dl)).toBe('affected'); // 4.0.x has no fix inside the line
  });
  it('unresolved refs (branch, bare SHA) are never matched', () => {
    expect(actionVersionAffected('main', 'unresolved', tj)).toBe('unknown');
  });
});

describe('matchActionAdvisories', () => {
  const assets: ActionAssetLike[] = [
    asset('a1', 'tj-actions/changed-files', '0e58ed8671d6b60d0890c21b07f8835ace038e67', 'v45.0.7', 'exact'), // SHA pin + "# v45.0.7"
    asset('a2', 'tj-actions/changed-files', 'v46.0.1', 'v46.0.1', 'exact'),
    asset('a3', 'actions/download-artifact', 'v4', 'v4', 'range'),
    asset('a4', 'actions/download-artifact', 'v4.1.0', 'v4.1.0', 'exact'),
    asset('a5', 'tj-actions/changed-files', 'main', 'main', 'unresolved'),
    { id: 'npm1', name: 'tj-actions/changed-files', version: '1.0.0', purl: 'pkg:npm/changed-files@1.0.0' }, // not an action
  ];

  it('finds affected pins with the fixed version, sorted, nothing else', () => {
    expect(matchActionAdvisories(assets, [TJ, DL])).toEqual([
      { assetId: 'a1', advisoryId: 'GHSA-mrrh-fwg8-r2c3', aliases: ['CVE-2025-30066'], action: 'tj-actions/changed-files', version: 'v45.0.7', fixedIn: '46.0.1', movingTag: false },
      { assetId: 'a4', advisoryId: 'GHSA-cxww-7g56-2vh6', aliases: [], action: 'actions/download-artifact', version: 'v4.1.0', fixedIn: '4.1.3', movingTag: false },
    ]);
  });

  it('withdrawn records and other ecosystems are ignored; input order does not matter', () => {
    expect(matchActionAdvisories(assets, [{ ...TJ, withdrawn: '2025-04-01T00:00:00Z' }])).toEqual([]);
    expect(matchActionAdvisories(assets, [{ ...DL, affected: DL.affected!.map((a) => ({ ...a, package: { ecosystem: 'npm', name: a.package!.name! } })) }])).toEqual([]);
    expect(matchActionAdvisories([...assets].reverse(), [DL, TJ])).toEqual(matchActionAdvisories(assets, [TJ, DL]));
  });

  it('sub-path actions match their repository', () => {
    const codeql: OsvActionRecord = { id: 'GHSA-test', affected: [{ package: { ecosystem: 'GitHub Actions', name: 'github/codeql-action' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.28.3' }] }] }] };
    const a = { id: 'c', name: 'github/codeql-action', version: 'v3.28.0', versionStatus: 'exact' as const, purl: 'pkg:github/github/codeql-action@v3.28.0#init' };
    expect(actionNameOf(a)).toBe('github/codeql-action');
    expect(matchActionAdvisories([a], [codeql]).map((f) => f.fixedIn)).toEqual(['3.28.3']);
  });
});
