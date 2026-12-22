/**
 * WP-130 (gap a): answers the incremental OSV feed's "is this (CVE, package, release) already covered by a per-CVE
 * Debian/Ubuntu record?" from the advisory store, so DSA/DLA/DTSA/USN notices are kept exactly where no
 * DEBIAN-CVE-* / UBUNTU-CVE-* record carries the fix (same rule as the bulk import, WP-81).
 */
import type { AdvisoryStore } from '@cvecatcher/contracts';

const PER_CVE_ORIGIN = /^(?:DEBIAN|UBUNTU)-CVE-\d{4}-\d+$/;

/** A `NoticeCoverageLookup` (feeds/osv) backed by `store.findByAlias`, one lookup per distinct CVE. */
export function storeNoticeCoverage(store: Pick<AdvisoryStore, 'findByAlias'>): (keys: readonly string[]) => Promise<ReadonlySet<string>> {
  return async (keys) => {
    const byCve = new Map<string, string[]>();
    for (const k of keys) {
      const cve = k.slice(0, k.indexOf('|'));
      if (!cve) continue;
      byCve.set(cve, [...(byCve.get(cve) ?? []), k]);
    }
    const covered = new Set<string>();
    for (const cve of [...byCve.keys()].sort()) {
      const adv = await store.findByAlias(cve);
      if (!adv) continue;
      const have = new Set(adv.affected
        .filter((r) => r.origin && PER_CVE_ORIGIN.test(r.origin) && r.packageName && r.distro)
        .map((r) => `${cve}|${r.packageName}|${r.distro!.name}:${r.distro!.version}`));
      for (const k of byCve.get(cve)!) if (have.has(k)) covered.add(k);
    }
    return covered;
  };
}
