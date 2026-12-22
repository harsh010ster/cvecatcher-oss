/**
 * Golden image cases: real public images, pinned by digest, replayed hermetically on every CI run through
 * `scanImage` (cvecatcher scan --image).
 *
 * Each case under test/golden-images/<name>/ holds only what the scan reads: syft's JSON for the image, recorded once
 * with the pinned syft (syft.json, replayed through a scripted runner: syft never runs here), the OSV records for
 * exactly the image's packages and distro release (osv/<dump>.zip, in the dump layout) and the expected result
 * (expected.json). No network: KEV/EPSS are fixed empty catalogs and registry fix lookups are off; OS fixes come from
 * the distro advisories themselves. An intended change updates the snapshot in the same PR:
 *   GOLDEN_UPDATE=1 npx vitest run test/golden-images.test.ts
 * How to add a case: test/golden-images/build.mts (header) and test/golden-images/README.md.
 */
import { cp, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import type { CommandRunner } from '@cvecatcher/contracts';
import { syftImageArgs } from '@cvecatcher/inventory';
import { NodeCommandRunner } from '@cvecatcher/platform-core';
import { scanImage } from '../src/image.js';
import type { ScanResult } from '../src/scan.js';
import { agreement, scanKeys, type GroundTruth } from './golden-images/ground-truth.js';
import { goldenImageHttp } from './golden-images/replay.js';

const GOLDEN = new URL('./golden-images/', import.meta.url).pathname;
const UPDATE = process.env['GOLDEN_UPDATE'] === '1';
/** By hand: GOLDEN_DISAGREEMENTS=<dir> writes each case's disagreement keys there (input for NOTES.md; never committed). */
const DISAGREEMENTS = process.env['GOLDEN_DISAGREEMENTS'];

/** syft replayed from the recording (only with exactly SyftImageSource's arguments); unzip is real (OSV dumps). */
function replaySyft(caseDir: string, ref: string): CommandRunner {
  const real = new NodeCommandRunner();
  const expectedArgs = syftImageArgs(ref);
  return {
    async run(cmd) {
      if (cmd.bin === 'syft') {
        expect(cmd.args).toEqual(expectedArgs);
        return { exitCode: 0, stdout: await readFile(join(caseDir, 'syft.json'), 'utf8'), stderr: '' };
      }
      if (cmd.bin === 'unzip') return real.run(cmd);
      throw new Error(`golden image replay: unexpected command ${cmd.bin}`);
    },
  };
}

/** What the snapshot pins: inventory, coverage, gaps, one row per finding with its fix. No timings, no timestamps. */
export function imageSnapshot(r: ScanResult) {
  const fixOf = (f: ScanResult['findings'][number]) => f.fix
    ? `${f.fix.targetVersion} (${f.fix.bump}${f.fix.remainingAdvisories.length ? `; still ${f.fix.remainingAdvisories.length}` : ''})`
    : f.fixStatus === 'not-released' ? 'no fix released' : 'none';
  const rows = r.findings
    .map((f) => `${f.asset.ecosystem ?? ''} | ${f.asset.name}@${f.asset.version} | ${f.advisoryId} | ${f.priority.tier}${f.uncertain ? ' uncertain' : ''} | ${fixOf(f)}`)
    .sort();
  const count = (p: (f: ScanResult['findings'][number]) => boolean) => r.findings.filter(p).length;
  return {
    image: r.sourceRevision, components: r.components, componentsByEcosystem: r.componentsByEcosystem, unknownByPurlType: r.unknownByPurlType,
    coverage: r.coverage, coverageGaps: r.coverageGaps,
    findings: rows.length,
    fixStatus: { released: count((f) => f.fixStatus === 'released'), notReleased: count((f) => f.fixStatus === 'not-released'), unknown: count((f) => !f.fixStatus) },
    packagesAffected: new Set(r.findings.map((f) => `${f.asset.ecosystem}/${f.asset.name}@${f.asset.version}`)).size,
    rows,
  };
}

const dirs: string[] = [];
afterAll(async () => { await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))); });

const cases = existsSync(GOLDEN) ? (await readdir(GOLDEN, { withFileTypes: true })).filter((d) => d.isDirectory()).map((d) => d.name).sort() : [];

describe('golden image cases: real images replayed hermetically', () => {
  it('has the four cases the brief asks for (Debian, Alpine, rpm, language image)', () => {
    expect(cases).toEqual(expect.arrayContaining(['nginx-alpine', 'nginx-debian', 'node-slim', 'rocky-minimal']));
  });
  for (const name of cases) {
    it(name, async () => {
      const caseDir = join(GOLDEN, name);
      const ref = (await readFile(join(caseDir, 'IMAGE'), 'utf8')).trim().split(/\s+/)[0]!;
      expect(ref).toMatch(/@sha256:[0-9a-f]{64}$/); // pinned by digest
      const root = await mkdtemp(join(tmpdir(), `vc-golden-image-${name}-`));
      dirs.push(root);
      for (const z of existsSync(join(caseDir, 'osv')) ? await readdir(join(caseDir, 'osv')) : []) {
        const dump = z.replace(/\.zip$/, '');
        await mkdir(join(root, 'osv-mirror', dump), { recursive: true });
        await cp(join(caseDir, 'osv', z), join(root, 'osv-mirror', dump, 'all.zip'));
      }
      const r = await scanImage({
        image: ref, name: `golden/${name}`, dbDir: join(root, 'advdb'), internetFacing: false, environment: 'prod', checkFixes: false,
        refreshEnrichment: false, log: () => {},
        deps: { http: goldenImageHttp, runner: replaySyft(caseDir, ref), now: () => new Date('2026-11-28T12:00:00.000Z') },
      });
      // The digest the image was pinned by is what the scan reports as its revision (bug 3 of the image dogfood).
      expect(r.sourceRevision).toBe(ref.split('@')[1]);
      const got: Record<string, unknown> = imageSnapshot(r);
      // Agreement with grype and osv-scanner (image mode) on the same digest, pinned like the findings (NOTES.md).
      const gtPath = join(caseDir, 'ground-truth.json');
      if (existsSync(gtPath)) {
        const gt = JSON.parse(await readFile(gtPath, 'utf8')) as GroundTruth;
        const ours = scanKeys(r, gt.recordCves);
        const vsGrype = agreement(ours, gt.grype.keys);
        const vsOsv = agreement(ours, gt.osvScanner.keys);
        got['groundTruth'] = {
          keys: ours.length,
          grype: { version: gt.grype.version, both: vsGrype.both, onlyCvecatcher: vsGrype.onlyCvecatcher, onlyGrype: vsGrype.onlyTool },
          osvScanner: { version: gt.osvScanner.version, both: vsOsv.both, onlyCvecatcher: vsOsv.onlyCvecatcher, onlyOsvScanner: vsOsv.onlyTool },
        };
        if (DISAGREEMENTS) {
          await mkdir(DISAGREEMENTS, { recursive: true });
          await writeFile(join(DISAGREEMENTS, `${name}.json`), JSON.stringify({ ours, grype: vsGrype, osvScanner: vsOsv }, null, 1));
        }
      }
      const expectedPath = join(caseDir, 'expected.json');
      if (UPDATE || !existsSync(expectedPath)) {
        if (!UPDATE) throw new Error(`${name}: no expected.json; run with GOLDEN_UPDATE=1 and review the diff`);
        await writeFile(expectedPath, `${JSON.stringify(got, null, 2)}\n`);
        return;
      }
      expect(got).toEqual(JSON.parse(await readFile(expectedPath, 'utf8')));
    }, 120_000);
  }
});
