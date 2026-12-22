/**
 * contracts v0.5: the "affected, no fix released yet" triage lane.
 *
 * 40-65% of OS-package findings in images have no fix from the distro yet (nginx 516 of 906). They are real and
 * must stay visible (VEX "affected"), but nothing can be upgraded, so they must not sit in the actionable queue
 * looking like work nobody did. A finding is in the lane when the advisory's ranges for its package contain no
 * `fixed` event at all. Pure; no version comparison needed (a fix below the installed version would not match).
 */
import type { Advisory, Asset } from './domain.js';
import { normalizeEcosystemName } from './ecosystems.js';

export type FixReleaseStatus = 'released' | 'not-released';

/** Names an advisory may use for this asset: its own, and for OS packages its source package (purl `upstream=`). */
function namesFor(asset: Asset): string[] {
  const names = [asset.name];
  const up = /[?&]upstream=([^&#]+)/.exec(asset.purl ?? '')?.[1];
  if (up) {
    const src = decodeURIComponent(up);
    const name = asset.ecosystem === 'rpm' ? (/^(.+)-[^-]+-[^-]+\.(?:no)?src\.rpm$/.exec(src)?.[1] ?? src) : src.split('@')[0]!;
    if (name && !names.includes(name)) names.push(name);
  }
  return names;
}

/**
 * 'not-released' when some range of the advisory that names this package is not closed by a fix (`introduced` only,
 * or `last_affected`): at least one affected release line has no fixed version, which is why no safe upgrade exists.
 * 'released' when every such range has a `fixed` event. Undefined when the advisory does not name the package by
 * ecosystem (CPE-only data: unknown, never claimed). Callers set it only after a fix lookup (Watch, CLI with fixes on):
 * without a version comparison, a package on a fixed release line of a branch-split advisory would look unfixed.
 */
export function fixReleaseStatus(advisory: Advisory, asset: Asset): FixReleaseStatus | undefined {
  const eco = asset.ecosystem;
  if (!eco) return undefined;
  const wanted = new Set(namesFor(asset).map((n) => normalizeEcosystemName(eco, n)));
  // OS packages: only the asset's own distro release counts (Ubuntu still open must not hide Debian 12's fix).
  const sameRelease = (d: Advisory['affected'][number]['distro']) =>
    !d || !asset.distro || (d.name.toLowerCase() === asset.distro.name.toLowerCase() && d.version === asset.distro.version);
  const entries = advisory.affected.filter((a) => a.ecosystem === eco && a.packageName && wanted.has(normalizeEcosystemName(eco, a.packageName)) && sameRelease(a.distro));
  if (!entries.length) return undefined;
  const ranges = entries.flatMap((e) => e.ranges.filter((r) => r.type !== 'GIT'));
  if (!ranges.length) return entries.some((e) => e.versions?.length) ? 'not-released' : undefined;
  return ranges.every((r) => r.events.some((ev) => 'fixed' in ev)) ? 'released' : 'not-released';
}
