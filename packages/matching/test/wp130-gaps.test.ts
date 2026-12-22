/**
 * WP-130 regression tests for the matcher side of the advisory-data gaps:
 *   (b) Go stdlib from a bare `go` directive: assumed toolchain, labelled;
 *   (c) OSV GIT ranges for components pinned to a commit (WP-132 produces them; faked here);
 *   confidence labels (exact / unreviewed-source / assumed-toolchain / cpe-match) and the "never critical unreviewed" cap.
 * Real ids: GO-2025-3956 / CVE-2025-47906 (dogfood differential 2026-11-29, E2 go-stdlib rows), CVE-2025-66442 (mbedtls,
 * OSV GIT record as recorded in packages/inventory/test/vendored/fixtures).
 */
import { describe, expect, it } from 'vitest';
import type { Advisory, AffectedRange, Asset, Sbom } from '@cvecatcher/contracts';
import {
  DefaultMatcher, DefaultScorer, assetGitRef, canonicalGitRepo, capPriorityForConfidence, collectCandidateAdvisories, evaluateGitRange,
  labelCandidates, type GitVersionRange, type ReviewedAffectedRange,
} from '../src/index.js';

const asset = (over: Partial<Asset> & Pick<Asset, 'id' | 'name' | 'version'>): Asset => ({
  tenantId: 't1', kind: 'package', location: { targetId: 'tg', manifestPath: 'go.mod', direct: false }, ...over,
});
const sbom = (components: Asset[]): Sbom => ({
  id: 's', tenantId: 't1', targetId: 'tg', format: 'cyclonedx-1.6', generatedAt: '2026-12-02T00:00:00Z',
  generator: { name: 'test', version: '1' }, sourceRevision: 'r', components,
});
const adv = (id: string, affected: AffectedRange[], over: Partial<Advisory> = {}): Advisory => ({
  id, aliases: [], sources: ['osv'], summary: id, published: '2025-01-01T00:00:00Z', modified: '2025-01-01T00:00:00Z',
  cvss: [], affected, references: [], ...over,
});

// ---------------------------------------------------------------- (b) Go stdlib, assumed toolchain
const GO_2025_3956 = adv('CVE-2025-47906', [{
  ecosystem: 'go', packageName: 'stdlib', purl: 'pkg:golang/stdlib', origin: 'GO-2025-3956',
  ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.23.12' }, { introduced: '1.24.0-0' }, { fixed: '1.24.6' }] }],
}], { aliases: ['GO-2025-3956'] });
/** What inventory emits for `go 1.24.0` without a toolchain line (sources.ts: versionStatus 'range'). */
const stdlibRange = (v: string) => asset({ id: `std-${v}`, name: 'stdlib', version: v, ecosystem: 'go', purl: `pkg:golang/stdlib@${v}`, versionStatus: 'range' });

describe('(b) Go stdlib with only a `go` directive', () => {
  it('before / off by default: skipped, no finding (the gap was the only output)', () => {
    expect(new DefaultMatcher().match(sbom([stdlibRange('v1.24.0')]), [GO_2025_3956])).toEqual([]);
  });

  it('assumeGoToolchain: GO-2025-3956 matches go 1.24.0 at that minimum, labelled assumed-toolchain', () => {
    const r = new DefaultMatcher({ assumeGoToolchain: true }).matchWithReport(sbom([stdlibRange('v1.24.0')]), [GO_2025_3956]);
    expect(r.candidates.map((c) => c.advisoryId)).toEqual(['CVE-2025-47906']);
    expect(r.report.confidence).toEqual([{ assetId: 'std-v1.24.0', advisoryId: 'CVE-2025-47906', confidence: 'assumed-toolchain', detail: 'go directive v1.24.0; toolchain unknown' }]);
  });

  it('a minimum at or above the fix is not affected (go 1.24.6), and a toolchain line stays exact', () => {
    const m = new DefaultMatcher({ assumeGoToolchain: true });
    expect(m.match(sbom([stdlibRange('v1.24.6')]), [GO_2025_3956])).toEqual([]);
    const exact = asset({ id: 'tc', name: 'stdlib', version: 'v1.24.4', ecosystem: 'go', purl: 'pkg:golang/stdlib@v1.24.4' });
    const r = m.matchWithReport(sbom([exact]), [GO_2025_3956]);
    expect(r.candidates).toHaveLength(1);
    expect(r.report.confidence).toBeUndefined();
  });

  it('never applies to other range-only Go modules', () => {
    const lib = asset({ id: 'x', name: 'golang.org/x/net', version: 'v0.1.0', ecosystem: 'go', purl: 'pkg:golang/golang.org/x/net@v0.1.0', versionStatus: 'range' });
    const a = adv('CVE-X', [{ ecosystem: 'go', packageName: 'golang.org/x/net', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '9.0.0' }] }] }]);
    expect(new DefaultMatcher({ assumeGoToolchain: true }).match(sbom([lib]), [a])).toEqual([]);
  });
});

// ---------------------------------------------------------------- (c) OSV GIT ranges
const LAST_AFFECTED = 'ec4044008d2d069da38288bc76b0fee34ec78646';
const OTHER = '1111111111111111111111111111111111111111';
const CVE_2025_66442 = adv('CVE-2025-66442', [{
  ranges: [
    { type: 'GIT', repo: 'https://github.com/mbed-tls/mbedtls', events: [{ introduced: '0' }, { last_affected: LAST_AFFECTED }] } as GitVersionRange,
    { type: 'GIT', repo: 'https://github.com/mbed-tls/tf-psa-crypto', events: [{ introduced: '0' }, { last_affected: '76920edddcad00ac41b248e12d937b845df7bedb' }] } as GitVersionRange,
  ],
  versions: ['v4.0.0', 'mbedtls-4.0.0', 'v2.26.0', 'mbedtls-2.26.0', 'mbedtls-2.16.0', 'v1.0.0', 'tf-psa-crypto-1.0.0'],
  origin: 'CVE-2025-66442',
}]);
/** Fake WP-132 component: a git submodule pinned to a commit (purl github, version = the gitlink commit). */
const submodule = (commit: string, extra = '') => asset({
  id: `sub-${commit.slice(0, 7)}${extra}`, name: 'mbedtls', version: commit, purl: `pkg:github/Mbed-TLS/mbedtls@${commit}${extra}`,
  versionStatus: 'unresolved', location: { targetId: 'tg', manifestPath: '.gitmodules', direct: true },
});

describe('(c) OSV GIT ranges for commit-pinned components', () => {
  it('derives the repository and commit from github purls and vcs_url qualifiers; abbreviated hashes are refused', () => {
    expect(assetGitRef({ purl: `pkg:github/Mbed-TLS/mbedtls@${LAST_AFFECTED}`, version: '' })).toEqual({ repo: 'https://github.com/mbed-tls/mbedtls', commit: LAST_AFFECTED });
    expect(assetGitRef({ purl: `pkg:generic/mbedtls@3.6.0?vcs_url=${encodeURIComponent(`git+https://github.com/Mbed-TLS/mbedtls.git@${LAST_AFFECTED}`)}`, version: '3.6.0' }))
      .toEqual({ repo: 'https://github.com/mbed-tls/mbedtls', commit: LAST_AFFECTED });
    expect(assetGitRef({ purl: 'pkg:github/mbed-tls/mbedtls@ec40440', version: 'ec40440' })).toBeNull();
    expect(canonicalGitRepo('git@github.com:Mbed-TLS/mbedtls.git')).toBe('https://github.com/mbed-tls/mbedtls');
  });

  it('before: a commit-pinned component never matched a GIT range (0 candidates); now the last affected commit matches', () => {
    const m = new DefaultMatcher();
    expect(new DefaultMatcher({ git: false }).match(sbom([submodule(LAST_AFFECTED)]), [CVE_2025_66442])).toEqual([]);
    expect(m.match(sbom([submodule(LAST_AFFECTED)]), [CVE_2025_66442]).map((c) => c.advisoryId)).toEqual(['CVE-2025-66442']);
  });

  it('an unknown commit without history is reported as undecided, not matched by default', () => {
    const r = new DefaultMatcher().matchWithReport(sbom([submodule(OTHER)]), [CVE_2025_66442]);
    expect(r.candidates).toEqual([]);
    expect(r.report.gitUndecided).toEqual([{ assetId: `sub-${OTHER.slice(0, 7)}`, advisoryId: 'CVE-2025-66442', affectedIndex: 0, repo: 'https://github.com/mbed-tls/mbedtls', matched: false }]);
    expect(new DefaultMatcher({ git: { undecided: 'match' } }).match(sbom([submodule(OTHER)]), [CVE_2025_66442])).toHaveLength(1);
  });

  it('a commit-graph oracle decides: an ancestor of last_affected is affected, a descendant is not', () => {
    const before = new DefaultMatcher({ git: { oracle: { isAncestor: (_r, a, d) => (a === OTHER && d === LAST_AFFECTED ? true : a === LAST_AFFECTED && d === OTHER ? false : undefined) } } });
    expect(before.match(sbom([submodule(OTHER)]), [CVE_2025_66442])).toHaveLength(1);
    const after = new DefaultMatcher({ git: { oracle: { isAncestor: (_r, a, d) => (a === LAST_AFFECTED && d === OTHER ? true : false) } } });
    const r = after.matchWithReport(sbom([submodule(OTHER)]), [CVE_2025_66442]);
    expect(r.candidates).toEqual([]);
    expect(r.report.gitUndecided).toBeUndefined();
  });

  it('a known tag decides by OSV\'s enumerated versions; the OSV commit query oracle is authoritative', () => {
    expect(new DefaultMatcher().match(sbom([submodule(OTHER, '?tag=mbedtls-2.26.0')]), [CVE_2025_66442])).toHaveLength(1);
    expect(new DefaultMatcher().match(sbom([submodule(OTHER, '?tag=v3.6.4')]), [CVE_2025_66442])).toEqual([]);
    const osv = new DefaultMatcher({ git: { oracle: { affectedBy: () => new Set(['CVE-2025-66442']) } } });
    expect(osv.match(sbom([submodule(OTHER)]), [CVE_2025_66442])).toHaveLength(1);
  });

  it('only the component\'s own repository counts (tf-psa-crypto ranges never match an mbedtls commit)', () => {
    expect(new DefaultMatcher().match(sbom([submodule('76920edddcad00ac41b248e12d937b845df7bedb')]), [CVE_2025_66442])).toEqual([]);
  });

  it('evaluates OSV semantics: fixed and limit close, introduced opens, Kleene unknowns', () => {
    const ref = { repo: 'https://github.com/x/y', commit: 'c'.repeat(40) };
    const r = (events: GitVersionRange['events']): GitVersionRange => ({ type: 'GIT', repo: ref.repo, events });
    expect(evaluateGitRange(ref, r([{ introduced: 'c'.repeat(40) }]))).toBe('affected');
    expect(evaluateGitRange(ref, r([{ introduced: '0' }, { fixed: 'c'.repeat(40) }]))).toBe('not-affected');
    expect(evaluateGitRange(ref, r([{ introduced: '0' }, { fixed: 'f'.repeat(40) }]))).toBe('unknown');
    expect(evaluateGitRange(ref, r([{ introduced: 'a'.repeat(40) }, { fixed: 'f'.repeat(40) }]), { isAncestor: (_x, a) => a === 'a'.repeat(40) })).toBe('affected');
  });

  it('collectCandidateAdvisories asks a git-aware store for the component repository', async () => {
    const asked: string[] = [];
    const store = { query: async () => [], queryGitRepo: async (repo: string) => { asked.push(repo); return [CVE_2025_66442]; } };
    const got = await collectCandidateAdvisories(store, [submodule(LAST_AFFECTED)]);
    expect(asked).toEqual(['https://github.com/mbed-tls/mbedtls']);
    expect(got.map((a) => a.id)).toEqual(['CVE-2025-66442']);
  });
});

// ---------------------------------------------------------------- confidence labels
describe('confidence labels', () => {
  const npm = asset({ id: 'n', name: 'lodash', version: '4.17.20', ecosystem: 'npm', purl: 'pkg:npm/lodash@4.17.20' });
  const range = (over: Partial<ReviewedAffectedRange> = {}): ReviewedAffectedRange => ({
    ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }], ...over,
  });

  it('exact for reviewed records, unreviewed-source for GitHub unreviewed ranges, cpe-match for CPE identity', () => {
    const reviewed = adv('CVE-2021-23337', [range()]);
    const unreviewed = adv('GHSA-unrev-0000-0000', [range({ reviewed: false })], { sources: ['ghsa'] });
    const zlib = asset({ id: 'z', name: 'zlib', version: '1.2.11', cpe: 'cpe:2.3:a:zlib:zlib:1.2.11:*:*:*:*:*:*:*' });
    const cpeAdv = adv('CVE-2022-37434', [{ cpe: 'cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { last_affected: '1.2.12' }] }] }]);
    const advisories = [reviewed, unreviewed, cpeAdv];
    const r = new DefaultMatcher().matchWithReport(sbom([npm, zlib]), advisories);
    expect(labelCandidates(r.candidates, advisories).map((c) => [c.advisoryId, c.confidence])).toEqual([
      ['CVE-2021-23337', 'exact'], ['GHSA-unrev-0000-0000', 'unreviewed-source'], ['CVE-2022-37434', 'cpe-match'],
    ]);
    expect(r.report.confidence?.map((l) => l.confidence)).toEqual(['unreviewed-source', 'cpe-match']);
  });

  it('an unreviewed match is never critical; KEV and malicious keep their tier; other labels are untouched', () => {
    const scorer = new DefaultScorer();
    const p = scorer.score({ cvss: 9.8, epss: 0.9, kev: false, internetFacing: true, environment: 'prod', direct: true, malicious: false });
    expect(p.tier).toBe('critical');
    expect(capPriorityForConfidence(p, 'unreviewed-source')).toMatchObject({ tier: 'high', score: 79 });
    expect(capPriorityForConfidence(p, 'exact')).toBe(p);
    const kev = scorer.score({ cvss: 9.8, kev: true, internetFacing: true, environment: 'prod', direct: true, malicious: false });
    expect(capPriorityForConfidence(kev, 'unreviewed-source').tier).toBe('critical');
  });
});

// ---------------------------------------------------------------- distro trackers added in WP-130
describe('SUSE / openSUSE / Wolfi / Chainguard OS packages', () => {
  const os = (id: string, purl: string, ecosystem: Asset['ecosystem'], name: string, version: string) =>
    asset({ id, name, version, ecosystem, purl, location: { targetId: 'tg', manifestPath: 'image', direct: false } });
  it('match the same rolling stream or SUSE service pack only (CGA-62f2-r6r7-xg99, CVE-2026-132825)', () => {
    const hugo = adv('CGA-62f2-r6r7-xg99', [{ ecosystem: 'apk', packageName: 'hugo', distro: { name: 'wolfi', version: 'rolling' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '0.171.0-r0' }] }] }]);
    const ruby = adv('CVE-2026-132825', [{ ecosystem: 'rpm', packageName: 'ruby2.5', distro: { name: 'sles', version: '15.7' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.5.9-150700.24.14.1' }] }] }]);
    const assets = [
      os('w-old', 'pkg:apk/wolfi/hugo@0.170.0-r0?distro=wolfi-20230201', 'apk', 'hugo', '0.170.0-r0'),
      os('w-new', 'pkg:apk/wolfi/hugo@0.171.0-r0?distro=wolfi-20230201', 'apk', 'hugo', '0.171.0-r0'),
      os('cg', 'pkg:apk/chainguard/hugo@0.170.0-r0?distro=chainguard-20230214', 'apk', 'hugo', '0.170.0-r0'),
      os('s157', 'pkg:rpm/sles/ruby2.5@2.5.9-150700.24.13.1?distro=sles-15.7', 'rpm', 'ruby2.5', '2.5.9-150700.24.13.1'),
      os('s156', 'pkg:rpm/sles/ruby2.5@2.5.9-150700.24.13.1?distro=sles-15.6', 'rpm', 'ruby2.5', '2.5.9-150700.24.13.1'),
    ];
    const got = new DefaultMatcher().match(sbom(assets), [hugo, ruby]).map((c) => `${c.asset.id}:${c.advisoryId}`);
    expect(got).toEqual(['s157:CVE-2026-132825', 'w-old:CGA-62f2-r6r7-xg99']);
  });
});
