/**
 * The medians in gap-estimates.ts are measured on the golden corpus. This test measures them again with the
 * same procedure, prints the table, and checks every constant is still close to the measured range, so a corpus that
 * drifts away from them fails here instead of shipping stale numbers. It also reports how many of the corpus's gaps
 * get an estimate.
 */
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import type { Ecosystem, Sbom } from '@cvecatcher/contracts';
import { MAVEN_MODULE_SIZE, MIN_RATIO_CASES, TRANSITIVE_RATIOS, withGapEstimates } from '../src/gap-estimates.js';
import { goldenCases, goldenSbom } from './silent-skip.golden-helper.js';

const dirs: string[] = [];
afterAll(async () => { await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))); });

/** Nearest-rank quartiles over cases (min/max below 4 cases), as documented on TRANSITIVE_RATIOS. */
function quartiles(xs: number[]) {
  const s = [...xs].sort((a, b) => a - b);
  const at = (p: number) => s[Math.floor((s.length - 1) * p)]!;
  const median = s.length % 2 ? s[(s.length - 1) / 2]! : (s[s.length / 2 - 1]! + s[s.length / 2]!) / 2;
  return s.length < 4 ? { low: s[0]!, median, high: s[s.length - 1]! } : { low: at(0.25), median: at(0.5), high: at(0.75) };
}

/** Per ecosystem: this case's total/direct ratio over manifests that list transitive packages; per-manifest sizes. */
function measure(sbom: Sbom) {
  const groups = new Map<string, { eco: Ecosystem; d: number; t: number }>();
  for (const a of sbom.components) {
    if (!a.ecosystem || !a.location.manifestPath) continue;
    const k = `${a.ecosystem}|${a.location.manifestPath}`;
    const g = groups.get(k) ?? { eco: a.ecosystem, d: 0, t: 0 };
    g.t++;
    if (a.location.direct) g.d++;
    groups.set(k, g);
  }
  const ratio = new Map<Ecosystem, { d: number; t: number }>();
  const sizes = new Map<Ecosystem, number[]>();
  for (const g of groups.values()) {
    sizes.set(g.eco, [...(sizes.get(g.eco) ?? []), g.t]);
    if (g.d > 0 && g.t > g.d) { const r = ratio.get(g.eco) ?? { d: 0, t: 0 }; r.d += g.d; r.t += g.t; ratio.set(g.eco, r); }
  }
  return { ratio, sizes };
}

describe('gap estimates: medians measured on the golden corpus', () => {
  it('re-measures TRANSITIVE_RATIOS and MAVEN_MODULE_SIZE; every constant is close to the measured range', async () => {
    const ratios = new Map<Ecosystem, number[]>();
    const mavenSizes: number[] = [];
    let gaps = 0, estimated = 0;
    for (const name of await goldenCases()) {
      const root = await mkdtemp(join(tmpdir(), `vc-estimate-${name}-`));
      dirs.push(root);
      const { sbom } = await goldenSbom(name, root);
      const m = measure(sbom);
      for (const [eco, r] of m.ratio) ratios.set(eco, [...(ratios.get(eco) ?? []), r.t / r.d]);
      const ms = m.sizes.get('maven');
      if (ms?.length) mavenSizes.push([...ms].sort((a, b) => a - b)[Math.floor((ms.length - 1) / 2)]!);
      const est = withGapEstimates(sbom.gaps ?? []);
      gaps += est.length;
      estimated += est.filter((g) => g.estimate).length;
    }
    const table = Object.fromEntries([...ratios].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([e, xs]) => {
      const q = quartiles(xs);
      return [e, { low: +q.low.toFixed(2), median: +q.median.toFixed(2), high: +q.high.toFixed(2), cases: xs.length }];
    }));
    const maven = { ...quartiles(mavenSizes), cases: mavenSizes.length };
    console.info(`measured TRANSITIVE_RATIOS ${JSON.stringify(table)}\nmeasured MAVEN_MODULE_SIZE ${JSON.stringify(maven)}\ngolden gaps with an estimate: ${estimated}/${gaps}`);
    let compared = 0;
    for (const [eco, c] of Object.entries(TRANSITIVE_RATIOS) as [Ecosystem, { low: number; median: number; high: number }][]) {
      const got = table[eco];
      // The constants were measured on 35 repositories; those under a copyleft licence are not part of this repository,
      // so an ecosystem with too few cases left is not compared, and the rest only has to be within a factor of two.
      if (!got || got.cases < MIN_RATIO_CASES) continue;
      compared++;
      expect(c.median, `${eco} median`).toBeGreaterThanOrEqual(got.low / 2);
      expect(c.median, `${eco} median`).toBeLessThanOrEqual(got.high * 2);
    }
    expect(compared).toBeGreaterThan(0);
    expect(MAVEN_MODULE_SIZE.median).toBeGreaterThanOrEqual(maven.low);
    expect(MAVEN_MODULE_SIZE.median).toBeLessThanOrEqual(maven.high);
  }, 300_000);
});
