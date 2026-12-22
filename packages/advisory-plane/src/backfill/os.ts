/**
 * Which OSV dumps and package keys an SBOM's OS packages (deb / apk / rpm, contracts v0.4) need.
 *
 * Distro advisories are per release and keyed by SOURCE package (Debian `glibc`, Alpine origin `openssl`, the source RPM
 * name), while an SBOM lists binary packages (`libc6`, `libcrypto3`, `openssl-libs`). syft writes the source package in
 * the purl `upstream=` qualifier; these helpers turn an asset into every name its advisories may use, so a
 * packageFilter / store lookup by binary name alone does not silently miss them. Pure functions.
 */
import type { Asset, Distro, Ecosystem } from '@cvecatcher/contracts';
import { packageKey } from './osv-bulk.js';

const OS: ReadonlySet<Ecosystem> = new Set<Ecosystem>(['deb', 'apk', 'rpm']);
/** Rolling distributions, one advisory stream each (OSV "Wolfi", "Chainguard", "openSUSE:Tumbleweed"). */
const ROLLING: ReadonlySet<string> = new Set(['wolfi', 'chainguard', 'opensuse-tumbleweed']);

/** Same normalisation as the matcher and the syft converter (release the distro's advisories are keyed by). */
export function normalizeDistroRelease(d: Distro): Distro {
  const lower = d.name.trim().toLowerCase();
  const name = ({ redhat: 'rhel', 'red hat': 'rhel', 'rocky linux': 'rocky', alma: 'almalinux' } as Record<string, string>)[lower] ?? lower;
  const v = d.version.trim().toLowerCase().replace(/^v(?=\d)/, '');
  const nums = /^\d+(?:\.\d+)*/.exec(v)?.[0]?.split('.') ?? [];
  if (['debian', 'rhel', 'rocky', 'almalinux'].includes(name) && nums.length) return { name, version: nums[0]! };
  if (['alpine', 'ubuntu'].includes(name) && nums.length >= 2) return { name, version: `${nums[0]}.${nums[1]}` };
  // SLES / openSUSE Leap are keyed by MAJOR.MINOR ("15.6"; "15" alone is 15 SP0); rolling distros by one stream.
  if (['sles', 'opensuse-leap'].includes(name) && nums.length) return { name, version: `${nums[0]}.${nums[1] ?? '0'}` };
  if (ROLLING.has(name)) return { name, version: 'rolling' };
  return { name, version: v };
}

/**
 * The OSV dump (`<base>/<name>/all.zip`) holding a distro release's advisories, or null when OSV has none:
 * debian -> "Debian", alpine -> "Alpine", ubuntu -> "Ubuntu", rhel -> "Red Hat", rocky -> "Rocky Linux",
 * almalinux -> "AlmaLinux". Always the distro-wide dump, imported with `distros` (OsvBulkImportOptions) to keep only the
 * releases in use: OSV's per-release directories ("Debian:12", "Alpine:v3.18", "Ubuntu:22.04:LTS") still serve an
 * all.zip, but it has not been updated since October 2024 and uses the old record ids (checked 2026-11-28, WP-46).
 */
export function osvDumpForDistro(distro: Distro): string | null {
  const d = normalizeDistroRelease(distro);
  if (!d.version) return null;
  switch (d.name) {
    case 'debian': return /^\d+$/.test(d.version) ? 'Debian' : null;
    case 'alpine': return /^\d+\.\d+$/.test(d.version) ? 'Alpine' : null;
    case 'ubuntu': return /^\d+\.\d+$/.test(d.version) ? 'Ubuntu' : null;
    case 'rhel': return 'Red Hat';
    case 'rocky': return 'Rocky Linux';
    case 'almalinux': return 'AlmaLinux';
    // Trackers OSV has that were not imported before.
    case 'sles': return /^\d+\.\d+$/.test(d.version) ? 'SUSE' : null;
    case 'opensuse-leap': case 'opensuse-tumbleweed': return 'openSUSE';
    case 'wolfi': return 'Wolfi';
    case 'chainguard': return 'Chainguard';
    default: return null;
  }
}

function qualifiers(purl: string | undefined): Map<string, string> {
  const out = new Map<string, string>();
  const q = purl?.indexOf('?') ?? -1;
  if (!purl || q < 0) return out;
  for (const kv of purl.slice(q + 1).split('#')[0]!.split('&')) {
    const eq = kv.indexOf('=');
    if (eq <= 0) continue;
    try { out.set(kv.slice(0, eq).toLowerCase(), decodeURIComponent(kv.slice(eq + 1))); } catch { /* ignore */ }
  }
  return out;
}

/** The asset's distro: Asset.distro, else the purl `distro=` qualifier ("debian-12.5"). */
export function assetDistro(asset: Asset): Distro | null {
  if (asset.distro) return normalizeDistroRelease(asset.distro);
  // Names may contain "-" (opensuse-leap-15.6); the lazy name stops at the first "-<digit>".
  const m = /^([a-z][a-z0-9_-]*?)-(v?\d[\w.]*)$/i.exec(qualifiers(asset.purl).get('distro') ?? '');
  return m ? normalizeDistroRelease({ name: m[1]!, version: m[2]! }) : null;
}

/**
 * Binary name first, then the source package name from the purl `upstream=` qualifier (deb, apk, rpm). Kernel headers
 * (`linux-libc-dev`, `linux-headers-*`, `kernel-headers`) keep only their own name: the matcher never matches them by
 * the kernel source package (userspace headers; the kernel is the host's), so importing ~2,000 kernel advisories per
 * Debian image would only cost time.
 */
export function osPackageNames(asset: Asset): string[] {
  const names = [asset.name];
  const up = qualifiers(asset.purl).get('upstream')?.trim();
  if (up) {
    const src = asset.ecosystem === 'rpm' ? (/^(.+)-[^-]+-[^-]+\.(?:no)?src\.rpm$/.exec(up)?.[1] ?? up) : up.split('@')[0]!;
    const kernelHeaders = /^(?:linux-libc-dev|linux(?:-[\w.+]+)?-headers(?:-[\w.+-]+)?|kernel-headers)$/.test(asset.name) && /^(?:linux|kernel)(?:-[\w.+-]+)?$/.test(src);
    if (src && !kernelHeaders && !names.includes(src)) names.push(src);
  }
  return names;
}

/** Package-filter keys for an asset: one per name its advisories may use (binary + source for OS packages). */
export function assetPackageKeys(asset: Asset): string[] {
  if (!asset.ecosystem) return [];
  if (!OS.has(asset.ecosystem)) return [packageKey(asset.ecosystem, asset.name)];
  return osPackageNames(asset).map((n) => packageKey(asset.ecosystem!, n));
}

/** AdvisoryStore.query inputs for an asset (binary + source name for OS packages). */
export function assetAdvisoryQueries(asset: Asset): { ecosystem: Ecosystem; packageName: string }[] {
  if (!asset.ecosystem) return [];
  const names = OS.has(asset.ecosystem) ? osPackageNames(asset) : [asset.name];
  return names.map((packageName) => ({ ecosystem: asset.ecosystem!, packageName }));
}

export interface OsDumpPlan {
  /** OSV dump names to import, sorted. */
  dumps: string[];
  /** Releases in use, sorted (pass as OsvBulkImportOptions.distros). */
  distros: Distro[];
  /** OS packages whose release has no OSV dump or is unknown, by "<ecosystem> <distro>" label, sorted. */
  unsupported: { label: string; count: number }[];
}

/** The OSV dumps an SBOM's OS packages need, plus what cannot be checked (for coverage gaps). */
export function osvDumpsForAssets(assets: readonly Asset[]): OsDumpPlan {
  const dumps = new Set<string>();
  const distros = new Map<string, Distro>();
  const unsupported = new Map<string, number>();
  for (const a of assets) {
    if (!a.ecosystem || !OS.has(a.ecosystem)) continue;
    const d = assetDistro(a);
    const dump = d ? osvDumpForDistro(d) : null;
    if (!d || !dump) {
      const label = `${a.ecosystem} ${d ? `${d.name} ${d.version}` : '(unknown distro)'}`;
      unsupported.set(label, (unsupported.get(label) ?? 0) + 1);
      continue;
    }
    dumps.add(dump);
    distros.set(`${d.name}\u0000${d.version}`, d);
  }
  const cmp = (x: string, y: string) => (x < y ? -1 : x > y ? 1 : 0);
  return {
    dumps: [...dumps].sort(cmp),
    distros: [...distros.entries()].sort(([x], [y]) => cmp(x, y)).map(([, d]) => d),
    unsupported: [...unsupported.entries()].sort(([x], [y]) => cmp(x, y)).map(([label, count]) => ({ label, count })),
  };
}
