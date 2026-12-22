/** A fix suggestion is a stable version whenever one exists (bootstrap 3.0.0 got 4.0.0-alpha.2 although 3.4.1 and 4.x were out). */
import { describe, expect, it } from 'vitest';
import type { Advisory, Ecosystem, PackageVersion } from '@cvecatcher/contracts';
import { createSchemeRegistry } from '@cvecatcher/matching';
import { computeMinimalSafeUpgrade } from '@cvecatcher/ecosystems';

const target = (ecosystem: Ecosystem, currentVersion: string, versions: string[], fixed: string) => computeMinimalSafeUpgrade(
  createSchemeRegistry().get(ecosystem), versions.map((version) => ({ version }) as PackageVersion),
  {
    packageName: 'x', currentVersion, otherAdvisories: [], now: '2026-01-01T00:00:00.000Z',
    advisory: { id: 'A', affected: [{ ecosystem, packageName: 'x', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }] } as unknown as Advisory,
  }, () => true)?.targetVersion;

describe('stable versions first', () => {
  it.each([
    ['npm', '3.0.0', ['4.0.0-alpha.2', '4.0.0'], '3.4.0', '4.0.0'],
    ['npm', '3.0.0', ['4.0.0-alpha.2'], '3.4.0', '4.0.0-alpha.2'],
    ['npm', '4.0.0-alpha.1', ['4.0.0-alpha.2', '4.0.0'], '4.0.0-alpha.2', '4.0.0-alpha.2'],
    ['pypi', '1.0', ['2.0rc1', '2.0.dev3', '2.0'], '1.5', '2.0'],
    ['pypi', '1.0', ['1.5.post1', '2.0'], '1.5', '1.5.post1'],
  ] as const)('%s %s with %j', (eco, from, versions, fixed, want) => {
    expect(target(eco, from, [...versions], fixed)).toBe(want);
  });
});
