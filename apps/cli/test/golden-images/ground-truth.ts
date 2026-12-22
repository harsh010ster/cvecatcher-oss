/**
 * Ground truth for the golden image cases: grype and osv-scanner (image mode) on the same digests, reduced to
 * comparable keys and compared with cvecatcher's findings.
 *
 * A key is `<ecosystem>:<package>|<vulnerability>`:
 *  - package = the SOURCE package for OS packages (Debian/Alpine/RPM advisories are filed by source package; osv-scanner
 *    groups by it, grype reports binaries with an `upstream=` purl), else the package name;
 *  - vulnerability = every CVE id among the record's id, aliases and upstream ids; a record without a CVE (GHSA-only,
 *    a DLA without CVEs) keeps its own id.
 * So "libssl3 + openssl, DSA-5532-1 + DEBIAN-CVE-2023-5363" all collapse to `deb:openssl|CVE-2023-5363`, and the
 * comparison measures matching, not naming. Pure; used by golden-images.test.ts and record-ground-truth.mts.
 */
import type { ScanResult } from '../../src/scan.js';

export interface GroundTruthTool {
  tool: string;
  version: string;
  /** Vulnerability data the tool used (grype DB build time; osv-scanner: osv.dev at the run date). */
  data: string;
  keys: string[];
}

export interface GroundTruth {
  image: string;
  recordedAt: string;
  /**
   * Errata the advisory plane keeps under their own id because they fix several CVEs (RLSA/ALSA/RHSA, see
   * derivedUpstreamIds in advisory-plane): their OSV `upstream` CVEs, from the case's osv/*.zip, so they compare by CVE.
   */
  recordCves: Record<string, string[]>;
  grype: GroundTruthTool;
  osvScanner: GroundTruthTool;
}

const ECO: Record<string, string> = { deb: 'deb', apk: 'apk', rpm: 'rpm', npm: 'npm', golang: 'go', pypi: 'pypi', maven: 'maven', gem: 'gem' };

function qualifier(purl: string, key: string): string | undefined {
  const q = purl.indexOf('?');
  if (q < 0) return undefined;
  for (const kv of purl.slice(q + 1).split('#')[0]!.split('&')) {
    const eq = kv.indexOf('=');
    if (eq > 0 && kv.slice(0, eq) === key) {
      try { return decodeURIComponent(kv.slice(eq + 1)); } catch { return undefined; }
    }
  }
  return undefined;
}

/** `<eco>:<source or package name>` from a purl (binary name when no upstream qualifier). */
export function packageIdentity(purl: string, fallbackName: string): string {
  const type = /^pkg:([^/]+)\//.exec(purl)?.[1]?.toLowerCase() ?? 'unknown';
  const eco = ECO[type] ?? type;
  let name = fallbackName;
  const up = qualifier(purl, 'upstream');
  if (up && (eco === 'deb' || eco === 'apk')) name = up.split('@')[0]!.split(' ')[0]!;
  if (up && eco === 'rpm') name = /^(.+)-[^-]+-[^-]+\.(?:no)?src\.rpm$/.exec(up)?.[1] ?? up;
  if (eco === 'npm') name = name.toLowerCase();
  return `${eco}:${name}`;
}

/** The vulnerability ids a record counts as: its CVEs, else its own id. */
export function vulnIds(id: string, aliases: readonly string[] = [], upstream: readonly string[] = []): string[] {
  const cves = [...new Set([id, ...aliases, ...upstream].filter((x) => /^CVE-\d{4}-\d+$/.test(x)))].sort();
  return cves.length ? cves : [id];
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** cvecatcher's findings as keys (sorted, unique). */
export function scanKeys(r: ScanResult, recordCves: Readonly<Record<string, string[]>> = {}): string[] {
  const out = new Set<string>();
  for (const f of r.findings) {
    const pkg = packageIdentity(f.asset.purl ?? `pkg:${f.asset.ecosystem ?? 'unknown'}/${f.asset.name}`, f.asset.name);
    for (const v of vulnIds(f.advisoryId, f.aliases, recordCves[f.advisoryId] ?? [])) out.add(`${pkg}|${v}`);
  }
  return [...out].sort(cmp);
}

export interface Agreement { both: number; onlyCvecatcher: number; onlyTool: number }

export function agreement(ours: readonly string[], tool: readonly string[]): Agreement & { onlyCvecatcherKeys: string[]; onlyToolKeys: string[] } {
  const a = new Set(ours);
  const b = new Set(tool);
  const onlyCvecatcherKeys = [...a].filter((k) => !b.has(k)).sort(cmp);
  const onlyToolKeys = [...b].filter((k) => !a.has(k)).sort(cmp);
  return { both: [...a].filter((k) => b.has(k)).length, onlyCvecatcher: onlyCvecatcherKeys.length, onlyTool: onlyToolKeys.length, onlyCvecatcherKeys, onlyToolKeys };
}

// ---------------------------------------------------------------- tool output -> keys (record-ground-truth.mts)

interface GrypeJson {
  matches: { vulnerability: { id: string }; relatedVulnerabilities?: { id: string }[]; artifact: { name: string; purl?: string } }[];
  descriptor: { version: string; db?: { status?: { built?: string } } };
}

export function grypeKeys(doc: GrypeJson): string[] {
  const out = new Set<string>();
  for (const m of doc.matches) {
    const pkg = packageIdentity(m.artifact.purl ?? `pkg:unknown/${m.artifact.name}`, m.artifact.name);
    for (const v of vulnIds(m.vulnerability.id, (m.relatedVulnerabilities ?? []).map((r) => r.id))) out.add(`${pkg}|${v}`);
  }
  return [...out].sort(cmp);
}

interface OsvScannerJson {
  results?: { packages?: { package: { name: string; ecosystem: string; purl?: string }; vulnerabilities?: { id: string; aliases?: string[]; upstream?: string[] }[] }[] }[];
}

const OSV_ECO = (e: string): string => {
  const base = e.split(':')[0]!;
  return ({ Debian: 'deb', Ubuntu: 'deb', Alpine: 'apk', 'Rocky Linux': 'rpm', 'Red Hat': 'rpm', AlmaLinux: 'rpm', npm: 'npm', Go: 'go', PyPI: 'pypi', Maven: 'maven', RubyGems: 'gem' } as Record<string, string>)[base] ?? base;
};

/** osv-scanner reports deb/apk by source package (`package.name`) and rpm by binary: the purl `sourcerpm=` names the source. */
export function osvScannerKeys(doc: OsvScannerJson): string[] {
  const out = new Set<string>();
  for (const r of doc.results ?? []) {
    for (const p of r.packages ?? []) {
      const eco = OSV_ECO(p.package.ecosystem);
      const srpm = eco === 'rpm' && p.package.purl ? qualifier(p.package.purl, 'sourcerpm') : undefined;
      const name = srpm ? (/^(.+)-[^-]+-[^-]+\.(?:no)?src\.rpm$/.exec(srpm)?.[1] ?? p.package.name) : p.package.name;
      const pkg = `${eco}:${eco === 'npm' ? name.toLowerCase() : name}`;
      for (const v of p.vulnerabilities ?? []) for (const id of vulnIds(v.id, v.aliases, v.upstream)) out.add(`${pkg}|${id}`);
    }
  }
  return [...out].sort(cmp);
}
