/** Gap size estimates (exact counts, cached dependency counts, golden-corpus medians, nothing when unsupported). */
import { describe, expect, it } from 'vitest';
import type { CoverageGap } from '@cvecatcher/contracts';
import { estimateGap, formatGapWithEstimate, gapEcosystem, totalEstimate, withGapEstimates } from '../src/gap-estimates.js';

const pins = (n: number): CoverageGap & { packages: { name: string; version: string }[] } => ({
  kind: 'not-inventoried', path: 'requirements.txt', ecosystem: 'pypi', count: n,
  detail: `requirements.txt: PyPI requirements are not a complete lock: dependencies of these ${n} packages were not checked (a, b)`,
  packages: Array.from({ length: n }, (_, i) => ({ name: `p${i}`, version: '1.0' })),
});

describe('estimateGap', () => {
  it('indirect dependencies of 14 requirement pins: PyPI golden-corpus ratios (2.23x-2.8x per pin)', () => {
    expect(estimateGap(pins(14))).toEqual({
      min: 17, max: 25, basis: 'ecosystem-median', unit: 'indirect packages',
      text: 'may hide ~17-25 indirect packages (typically 2.2x-2.8x packages per pin for PyPI, golden-corpus median 2.5x over 7 repositories)',
    });
  });

  it('the same gap from the text line alone (classifyGapLine: count 1, no ecosystem field)', () => {
    const g: CoverageGap = { kind: 'not-inventoried', path: 'requirements.txt', count: 1, detail: pins(14).detail };
    expect(estimateGap(g)?.min).toBe(17);
    expect(estimateGap({ ...g, detail: 'r.txt: PyPI requirements are not a complete lock: dependencies of this package were not checked (a)' })).toMatchObject({ min: 1, max: 2 });
  });

  it('cached dependency counts replace the median when every pin has one (min = largest closure, max = sum)', () => {
    const counts = new Map([['p0', 40], ['p1', 3], ['p2', 10]]);
    expect(estimateGap(pins(3), { dependencyCounts: (e, n) => (e === 'pypi' ? counts.get(n) : undefined) })).toEqual({
      min: 40, max: 53, basis: 'dependency-counts', unit: 'indirect packages', text: 'may hide ~40-53 indirect packages (dependency counts of the 3 pinned packages)',
    });
    // One count missing: fall back to the median, never a partial sum presented as complete.
    expect(estimateGap(pins(3), { dependencyCounts: (_e, n) => (n === 'p2' ? undefined : 1) })?.basis).toBe('ecosystem-median');
  });

  it('exact counts: unresolved versions, packages without a registry release, pods of an unread lockfile', () => {
    expect(estimateGap({ kind: 'unresolved-version', count: 15, detail: 'docs/requirements.txt: 15 PyPI requirements are not pinned (version ranges), so ...' }))
      .toMatchObject({ min: 15, max: 15, basis: 'exact', unit: 'packages' });
    expect(estimateGap({ kind: 'not-inventoried', count: 2, detail: 'uv.lock: 2 PyPI packages from git, URLs or local paths have no registry release and were not checked (x, y)' }))
      .toMatchObject({ min: 2, max: 2, basis: 'exact' });
    expect(estimateGap({ kind: 'unread-manifest', count: 10, detail: 'mobile/ios/Podfile.lock: CocoaPods pods are not inventoried yet (10 entries)' }))
      .toMatchObject({ min: 10, max: 10, basis: 'exact' });
  });

  it('a manifest without a lockfile: declared entries times the ecosystem ratio', () => {
    expect(estimateGap({ kind: 'unread-manifest', path: 'Gemfile', count: 4, detail: 'mobile/ios/Gemfile: no Gemfile.lock pins these gems, so they were not inventoried (4 entries)' }))
      .toMatchObject({ min: 10, max: 416, basis: 'ecosystem-median', unit: 'packages' });
  });

  it('JVM builds not resolved: modules times the measured module size', () => {
    const g: CoverageGap = { kind: 'unread-manifest', count: 1, detail: 'Maven: 3 pom.xml project(s) (a/pom.xml, b/pom.xml, pom.xml): transitive resolution is off; only versions written in the pom.xml are known' };
    expect(estimateGap(g)).toMatchObject({ min: 66, max: 276, basis: 'ecosystem-median' });
  });

  it('no estimate when nothing supports one (profiles, vendored C/C++, an unknown ecosystem)', () => {
    expect(estimateGap({ kind: 'not-inventoried', count: 1, detail: 'Maven pom.xml: dependencies declared in <profiles> are not evaluated' })).toBeUndefined();
    expect(estimateGap({ kind: 'not-inventoried', count: 1, detail: 'vendored: deps/glad/ contains C/C++ code that was not identified (no known version header)' })).toBeUndefined();
    expect(estimateGap({ kind: 'not-inventoried', count: 3, detail: 'x.conan: dependencies of these 3 packages were not checked' })).toBeUndefined();
  });
});

describe('helpers', () => {
  it('gapEcosystem from the typed field, the path, or the wording', () => {
    expect(gapEcosystem({ kind: 'parse-error', count: 1, detail: 'x', ecosystem: 'npm' })).toBe('npm');
    expect(gapEcosystem({ kind: 'parse-error', count: 1, path: 'a/pom.xml', detail: 'bad' })).toBe('maven');
    expect(gapEcosystem({ kind: 'parse-error', count: 1, detail: 'Gradle build app: failed' })).toBe('maven');
    expect(gapEcosystem({ kind: 'parse-error', count: 1, detail: 'something else' })).toBeUndefined();
  });

  it('withGapEstimates keeps order and content; formatGapWithEstimate and totalEstimate', () => {
    const gaps: CoverageGap[] = [pins(14), { kind: 'not-inventoried', count: 1, detail: 'Maven pom.xml: dependencies declared in <profiles> are not evaluated' }];
    const est = withGapEstimates(gaps);
    expect(est.map((g) => g.detail)).toEqual(gaps.map((g) => g.detail));
    expect(formatGapWithEstimate(est[0]!)).toBe(`${gaps[0]!.detail} [may hide ~17-25 indirect packages (typically 2.2x-2.8x packages per pin for PyPI, golden-corpus median 2.5x over 7 repositories)]`);
    expect(formatGapWithEstimate(est[1]!)).toBe(gaps[1]!.detail);
    expect(totalEstimate(est)).toEqual({ min: 17, max: 25, estimated: 1, unknown: 1 });
  });
});
