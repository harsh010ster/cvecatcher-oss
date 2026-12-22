/**
 * Every coverage gap carries a specific "How to close it". The guard runs over every gap line pinned in the
 * golden corpus (real repositories) plus the census reasons and matcher coverage gaps, so a new gap wording without a
 * hint fails here instead of shipping as a bare blind spot.
 */
import { readdirSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { CoverageGap } from '@cvecatcher/contracts';
import { CENSUS_RULES } from '../src/census.js';
import { classifyGapLine } from '../src/sources.js';
import { fixForGap, gapFixOf, gapFixSummary, withGapFixes, type GapFix } from '../src/gap-fixes.js';

const GOLDEN = new URL('../../../apps/cli/test/golden/', import.meta.url).pathname;
const goldenLines = readdirSync(GOLDEN)
  .filter((c) => existsSync(join(GOLDEN, c, 'expected.json')))
  .flatMap((c) => ((JSON.parse(readFileSync(join(GOLDEN, c, 'expected.json'), 'utf8')) as { coverageGaps?: string[] }).coverageGaps ?? []).map((l) => [c, l] as const));

/** One sentence, calm, no exclamation marks or emoji (owner's copy principles). */
function wellFormed(f: GapFix): void {
  expect(f.text).not.toMatch(/!/);
  expect(f.text).not.toMatch(/\p{Extended_Pictographic}/u);
  expect(f.text.trim()).toMatch(/\.$/);
  expect(f.text.replace(/`[^`]*`/g, '').replace(/\([^)]*\)/g, '').replace(/\b(e\.g|i\.e|etc)\./g, '').split(/\.\s+[A-Z]/)).toHaveLength(1);
  if (f.action === 'command') expect(f.command).toBeTruthy();
  if (f.action === 'commit-file' || f.action === 'edit-file') expect(f.text.length).toBeGreaterThan(20);
}

describe('fixForGap over the golden corpus', () => {
  it('has golden lines to check', () => { expect(goldenLines.length).toBeGreaterThan(50); });

  it.each(goldenLines)('%s: %s', (_case, line) => {
    const f = fixForGap(classifyGapLine(line), { imageRefs: [] });
    expect(f, line).toBeDefined();
    wellFormed(f!);
  });
});

describe('fixForGap over census reasons', () => {
  const rules = CENSUS_RULES.filter((r) => !r.handledBy);
  it.each(rules.map((r) => [r.key, r.reason] as const))('%s', (_key, reason) => {
    const f = fixForGap(classifyGapLine(`some/dir/file: ${reason} (3 entries)`));
    expect(f, reason).toBeDefined();
    wellFormed(f!);
  });
});

describe('specific hints', () => {
  const fix = (detail: string, extra: Partial<CoverageGap> = {}) => fixForGap({ kind: 'unread-manifest', count: 1, detail, ...extra }, { imageRefs: ['docker.io/library/postgres:13'] })!;

  it('lockfile commands run in the manifest directory and name the file to commit', () => {
    expect(fix('web/package.json: no lockfile pins these npm dependencies, so they were not inventoried (12 entries)')).toMatchObject({
      action: 'command', command: 'cd web && npm install --package-lock-only', file: 'web/package-lock.json', oneStep: true,
    });
    expect(fix('mobile/ios/Gemfile: no Gemfile.lock pins these gems, so they were not inventoried (4 entries)')).toMatchObject({ command: 'cd mobile/ios && bundle lock', file: 'mobile/ios/Gemfile.lock' });
  });

  it('Gradle without a lockfile says exactly which command writes it', () => {
    const f = fix('Gradle build mobile/android: no gradle.lockfile and transitive resolution is off; only versions written in the catalog/build scripts are known');
    expect(f.command).toBe('cd mobile/android && ./gradlew dependencies --write-locks');
    expect(f.text).toContain('dependencyLocking { lockAllConfigurations() }');
  });

  it('container images: "add this image as a target"', () => {
    expect(fixForGap({ kind: 'unsupported-ecosystem', ecosystem: 'oci', count: 2, detail: '2 oci components were not checked: oci advisories are not supported yet' }, { imageRefs: ['docker.io/library/postgres:13'] }))
      .toMatchObject({ action: 'add-image-target', imageRefs: ['docker.io/library/postgres:13'], oneStep: true, text: 'Add docker.io/library/postgres:13 as an image target to check the packages inside it.' });
  });

  it('end-of-life base image: edit the line', () => {
    expect(fix('Dockerfile: base image node:10 is end of life (Node.js 10, security support ended 2021-04-30); its packages get no fixes')).toMatchObject({ action: 'edit-file', file: 'Dockerfile', oneStep: true });
  });

  it('unknown wording gets no invented hint', () => {
    expect(fixForGap({ kind: 'not-inventoried', count: 1, detail: 'something entirely new happened' })).toBeUndefined();
  });
});

describe('withGapFixes and gapFixSummary', () => {
  const gaps: CoverageGap[] = [
    classifyGapLine('package.json: no lockfile pins these npm dependencies, so they were not inventoried (3 entries)'),
    classifyGapLine('48 pkg:jsr components (Deno, JSR) were not checked: no advisory source for this package type yet'),
    classifyGapLine('something entirely new happened'),
  ];

  it('attaches fixes, keeps order and existing fixes', () => {
    const out = withGapFixes(gaps);
    expect(out.map((g) => g.detail)).toEqual(gaps.map((g) => g.detail));
    expect(gapFixOf(out[0]!)?.oneStep).toBe(true);
    expect(gapFixOf(out[1]!)?.action).toBe('none-needed');
    expect(gapFixOf(out[2]!)).toBeUndefined();
    const preset = { ...gaps[2]!, fix: { action: 'edit-file' as const, text: 'Preset.', oneStep: true } };
    expect(withGapFixes([preset])[0]!.fix!.text).toBe('Preset.');
  });

  it('"N blind spots, M with a one-step fix"', () => {
    expect(gapFixSummary(gaps)).toEqual({ blindSpots: 3, oneStepFixes: 1, withFix: 2, text: '3 blind spots, 1 with a one-step fix' });
    expect(gapFixSummary([]).text).toBe('No blind spots');
    expect(gapFixSummary(gaps.slice(0, 1)).text).toBe('1 blind spot, 1 with a one-step fix');
  });
});
