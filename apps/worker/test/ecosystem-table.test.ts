import { describe, expect, it } from 'vitest';
import { ECOSYSTEM_INFO, ECOSYSTEMS, ecosystemOfOsvName, ecosystemOfPurlType, type EcosystemInfo } from '@cvecatcher/contracts';
import { ADAPTER_ECOSYSTEMS } from '@cvecatcher/ecosystems';
import { createSchemeRegistry } from '@cvecatcher/matching';
import { MANIFEST_PATTERNS, LOCKFILE_PATTERNS } from '@cvecatcher/inventory';
import { OSV_ECOSYSTEMS } from '@cvecatcher/advisory-plane';

// Wave 6 A guard: an ecosystem is wired from ONE table. These checks fail CI when an entry is only half wired
// (dogfood D8: the CLI ran without npm manifest readers for two waves because one of ~25 lists was missed).
describe('ecosystem table (contracts v0.5) is wired end to end', () => {
  const schemes = createSchemeRegistry();
  it('every ecosystem we import advisories for has a version scheme and a registry adapter', () => {
    for (const e of ECOSYSTEMS) {
      const info: EcosystemInfo = ECOSYSTEM_INFO[e];
      if (!info.osvNames.length) continue;
      expect(schemes.has(e), `${e}: version scheme`).toBe(true);
      if (info.osvBackfillDefault) expect(ADAPTER_ECOSYSTEMS as readonly string[], `${e}: adapter`).toContain(e);
      for (const n of info.osvNames) expect(ecosystemOfOsvName(`${n}:x`), `${e}: OSV name ${n}`).toBe(e);
    }
  });
  it('every manifest the table names is read by reconcile, and purl types round-trip', () => {
    for (const e of ECOSYSTEMS) {
      const info: EcosystemInfo = ECOSYSTEM_INFO[e];
      if (info.manifests) expect(MANIFEST_PATTERNS[e], `${e}: manifest pattern`).toBeDefined();
      if (info.lockfiles) expect(LOCKFILE_PATTERNS[e], `${e}: lockfile pattern`).toBeDefined();
      if (info.manifests || info.lockfiles) expect(ADAPTER_ECOSYSTEMS as readonly string[], `${e}: adapter for its manifests`).toContain(e);
      for (const t of info.purlTypes) expect(ecosystemOfPurlType(t)).toBe(e);
    }
  });
  it('the advisory-plane OSV map is the table', () => {
    expect(Object.keys(OSV_ECOSYSTEMS).sort()).toEqual(ECOSYSTEMS.flatMap((e) => [...ECOSYSTEM_INFO[e].osvNames]).sort());
  });
});
