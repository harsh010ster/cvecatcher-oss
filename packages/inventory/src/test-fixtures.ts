/**
 * Dependency files inside test-fixture directories are not scanned by default.
 *
 * Fixtures hold other projects' lockfiles (cvecatcher's own apps/cli/test/golden: 35 real projects, ~45,000 packages),
 * so their findings are noise and their size made scans of such repositories slow. A path is a fixture path when one
 * of its DIRECTORIES is named fixtures, __fixtures__, testdata, test-data, test_data, golden, __snapshots__ or
 * snapshots (case-insensitive). `test`, `tests` and `examples` stay scanned: real projects keep requirements there.
 * The node_modules / vendor rules (DEFAULT_SKIP_DIRS) are unchanged and apply first.
 *
 * Skipped files are never silent: `fixtureSkipGap` names how many were left out (a coverage note in the report and
 * API), and `includeTestFixtures` (per repository; CLI `--include-fixtures`) scans them again.
 */
import type { CoverageGap, Sbom } from '@cvecatcher/contracts';
import { DEFAULT_SKIP_DIRS } from './reconcile.js';
import { isDependencyFile } from './dependency-files.js';
import { readdir } from 'node:fs/promises';
import { join } from 'node:path';

/** Directory names whose dependency files are test fixtures (compared lower-case). */
export const TEST_FIXTURE_DIRS: ReadonlySet<string> = new Set([
  'fixtures', '__fixtures__', 'testdata', 'test-data', 'test_data', 'golden', '__snapshots__', 'snapshots',
]);

/** Globs for tools that take exclude patterns (cdxgen --exclude). */
export const TEST_FIXTURE_GLOBS: readonly string[] = [...TEST_FIXTURE_DIRS].sort().map((d) => `**/${d}/**`);

/** True when a directory of the repo-relative path is a test-fixture directory. The file name itself never counts. */
export function isTestFixturePath(path: string): boolean {
  const dirs = path.replace(/^\.?\//, '').split('/').slice(0, -1);
  return dirs.some((d) => TEST_FIXTURE_DIRS.has(d.toLowerCase()));
}

/** Wording shared by the report, the API and the CLI. */
export function fixtureSkipGap(count: number): string {
  const n = count.toLocaleString('en-US');
  return `Skipped ${n} dependency ${count === 1 ? 'file' : 'files'} in test fixtures (${[...TEST_FIXTURE_DIRS].sort().join(', ')} directories); `
    + 'findings from other projects\' lockfiles kept as test data are noise. Turn on "include test fixtures" for this repository (in the CLI, --include-fixtures) to scan them';
}

/** The typed gap for a fixtureSkipGap line (a deliberate exclusion: 'not-inventoried', with the real file count). */
export function fixtureSkipTypedGap(count: number): CoverageGap {
  return { kind: 'not-inventoried', count, detail: fixtureSkipGap(count) };
}

/** Adds the fixture note (text and typed) to an SBOM; unchanged when nothing was skipped. */
export function withFixtureSkipGap(sbom: Sbom, count: number): Sbom {
  if (count <= 0) return sbom;
  const typed = fixtureSkipTypedGap(count);
  const coverageGaps = [...new Set([...(sbom.coverageGaps ?? []), typed.detail])].sort();
  const gaps = [...(sbom.gaps ?? []).filter((g) => g.detail !== typed.detail), typed].sort((a, b) => (a.detail < b.detail ? -1 : a.detail > b.detail ? 1 : 0));
  return { ...sbom, coverageGaps, gaps };
}

/** The number in a fixtureSkipGap line, or null when the line is not one. */
export function parseFixtureSkipGap(line: string): number | null {
  const m = /^Skipped ([\d,]+) dependency files? in test fixtures \(/.exec(line);
  return m ? Number(m[1]!.replaceAll(',', '')) : null;
}

/**
 * Predicate for the walkers (`excluded`) and checkoutFiles: leaves out fixture paths unless `include`, and collects the
 * dependency files it left out (deduplicated; the walkers call it for directories too, which are never counted).
 */
export class FixtureFilter {
  private readonly skippedFiles = new Set<string>();
  constructor(readonly include: boolean) {}

  /** For a file path: true = leave it out. Counts it when it is a dependency file. */
  skipFile(path: string): boolean {
    if (this.include || !isTestFixturePath(path)) return false;
    if (isDependencyFile(path)) this.skippedFiles.add(path.replace(/^\.?\//, ''));
    return true;
  }

  /** For any walker path (directory or file): true = leave it out. Directories are matched by their own name. */
  excluded = (rel: string): boolean => !this.include && (isTestFixturePath(rel) || isTestFixturePath(`${rel}/x`));

  get skipped(): number {
    return this.skippedFiles.size;
  }

}

/**
 * Dependency files under fixture directories of a checkout on disk (sorted). Used when the files are already on disk
 * (full checkout, CLI, uploads), where no tree listing tells us what was left out.
 */
export async function findFixtureDependencyFiles(root: string): Promise<string[]> {
  const out: string[] = [];
  const walk = async (dir: string, rel: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (!DEFAULT_SKIP_DIRS.has(e.name) && !e.name.startsWith('.cvecatcher')) await walk(join(dir, e.name), r);
      } else if (e.isFile() && isTestFixturePath(r) && isDependencyFile(r)) out.push(r);
    }
  };
  await walk(root, '');
  return out.sort();
}
