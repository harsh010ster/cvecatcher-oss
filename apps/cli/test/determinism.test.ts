/**
 * WP-66 determinism: every golden case gives byte-identical ScanResult JSON (timings removed) and a byte-identical
 * CycloneDX SBOM (sbomOut) when it is
 *   1. scanned cold (fresh advisory database),
 *   2. scanned again in the same process on the same database (the warm path: unchanged OSV selections and KEV/EPSS
 *      are not re-imported),
 *   3. scanned cold after the checkout was re-created at the same path in reverse file-creation order, with every
 *      directory listing (fs readdir / readdirSync, as the inventory readers, census and OSV import see them) reversed.
 * Same path on purpose: absolute paths are not what this test is about, file and directory order is. The listings are
 * reversed explicitly because creation order alone changes nothing on filesystems that list in hash order (ext4).
 */
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { goldenCases, prepareCase, recopyCheckout, removeCase, scanCase, stableScanJson, type PreparedCase } from './determinism-golden.js';

/** While `reverse` is on, every directory listing comes back reversed; `calls` counts the reversed listings. */
const listing = vi.hoisted(() => ({ reverse: false, calls: 0 }));
function maybeReversed<T>(names: T): T {
  if (!listing.reverse || !Array.isArray(names)) return names;
  listing.calls++;
  return [...names].reverse() as T;
}
vi.mock('node:fs/promises', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:fs/promises')>();
  const readdir = (async (...args: Parameters<typeof real.readdir>) => maybeReversed(await real.readdir(...args))) as typeof real.readdir;
  return { ...real, readdir, default: { ...real, readdir } };
});
vi.mock('node:fs', async (importOriginal) => {
  const real = await importOriginal<typeof import('node:fs')>();
  const readdirSync = ((...args: Parameters<typeof real.readdirSync>) => maybeReversed(real.readdirSync(...args))) as typeof real.readdirSync;
  const readdir = (async (...args: Parameters<typeof real.promises.readdir>) => maybeReversed(await real.promises.readdir(...args))) as typeof real.promises.readdir;
  const promises = { ...real.promises, readdir };
  return { ...real, readdirSync, promises, default: { ...real, readdirSync, promises } };
});

const cases = await goldenCases();
const prepared: PreparedCase[] = [];
afterAll(async () => { await Promise.all(prepared.map(removeCase)); });

/** First differing line of two JSON texts, for a readable failure. */
function firstDiff(a: string, b: string): string | null {
  if (a === b) return null;
  const la = a.split('\n');
  const lb = b.split('\n');
  for (let i = 0; i < Math.max(la.length, lb.length); i++) {
    if (la[i] !== lb[i]) return `line ${i + 1}:\n  - ${la[i] ?? '<end>'}\n  + ${lb[i] ?? '<end>'}`;
  }
  return 'differs';
}

describe('CLI scan determinism on the golden corpus', () => {
  it('has cases', () => expect(cases.length).toBeGreaterThan(0));

  for (const name of cases) {
    it(`${name}: cold, warm and reverse-order checkout give byte-identical ScanResult and SBOM`, async () => {
      const c = await prepareCase(name);
      prepared.push(c);
      const sbom = (n: number) => join(c.root, `sbom-${n}.cdx.json`);

      const cold = await scanCase(c, { dbDir: join(c.root, 'advdb-1'), sbomOut: sbom(1) });
      const warm = await scanCase(c, { dbDir: join(c.root, 'advdb-1'), sbomOut: sbom(2) });
      await recopyCheckout(c, true);
      listing.reverse = true;
      listing.calls = 0;
      const reversed = await scanCase(c, { dbDir: join(c.root, 'advdb-3'), sbomOut: sbom(3) }).finally(() => { listing.reverse = false; });
      expect(listing.calls, 'directory listings were reversed during the third scan').toBeGreaterThan(0);

      const [j1, j2, j3] = [cold, warm, reversed].map(stableScanJson);
      expect(cold.findings.length, 'the case has findings to compare').toBeGreaterThan(0);
      expect(firstDiff(j1!, j2!), 'same process, warm database').toBeNull();
      expect(firstDiff(j1!, j3!), 'checkout in reverse file-creation order').toBeNull();

      const [s1, s2, s3] = await Promise.all([1, 2, 3].map((n) => readFile(sbom(n), 'utf8')));
      expect(firstDiff(s1!, s2!), 'sbomOut, same process').toBeNull();
      expect(firstDiff(s1!, s3!), 'sbomOut, reverse-order checkout').toBeNull();
    }, 300_000);
  }
});
