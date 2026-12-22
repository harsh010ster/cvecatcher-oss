/**
 * Pure mapping from one CSAF 2.0 document to contract Advisories (one per vulnerability).
 * Deterministic: identical input gives byte-identical output (everything is sorted before emitting).
 */
import type { Advisory, AffectedRange, CvssScore, VersionRange } from '@cvecatcher/contracts';
import { cpeAnyVersion, cpeVersion, synthesizeCpe, toCpe23 } from '../../store/cpe.js';
import { parsePurl, parseVers, purlEcosystemPackage } from './identifiers.js';
import type { CsafBranch, CsafDocument, CsafFullProductName, CsafNote, CsafReference, CsafVulnerability } from './types.js';

export interface CsafMapOptions {
  /** URL the document was fetched from; recorded as an ADVISORY reference. */
  url?: string;
  /**
   * Opt-in: for products without a CPE/purl helper, derive "cpe:2.3:a:<vendor>:<product>:*" from the
   * vendor and product_name branches. Heuristic (CPE dictionary names often differ); off by default.
   */
  synthesizeCpe?: boolean;
}

export interface CsafMapResult {
  advisories: Advisory[];
  /** Product ids referenced in product_status that could not be mapped to a CPE or purl. */
  unmappedProducts: number;
}

/** TLP labels that mark a document as public (advisory plane holds public data only). */
const PUBLIC_TLP = new Set(['WHITE', 'CLEAR']);

export class CsafDocumentError extends Error {
  constructor(reason: string) {
    super(`invalid CSAF document: ${reason}`);
    this.name = 'CsafDocumentError';
  }
}

interface ProductInfo {
  cpe?: string;
  purl?: string;
  /** product_version branch name */
  version?: string;
  /** product_version_range branch name (vers or free text) */
  versionRange?: string;
  vendor?: string;
  productName?: string;
}

function helperOf(p: CsafFullProductName | undefined): Pick<ProductInfo, 'cpe' | 'purl'> {
  const h = p?.product_identification_helper;
  const out: Pick<ProductInfo, 'cpe' | 'purl'> = {};
  if (typeof h?.cpe === 'string' && h.cpe) out.cpe = h.cpe;
  if (typeof h?.purl === 'string' && h.purl) out.purl = h.purl;
  return out;
}

function collectProducts(doc: CsafDocument): Map<string, ProductInfo> {
  const out = new Map<string, ProductInfo>();
  const walk = (branches: CsafBranch[] | undefined, ctx: ProductInfo, depth: number) => {
    if (!Array.isArray(branches) || depth > 30) return;
    for (const b of branches) {
      const next: ProductInfo = { ...ctx };
      const name = typeof b.name === 'string' ? b.name : undefined;
      if (name) {
        if (b.category === 'vendor') next.vendor = name;
        else if (b.category === 'product_name') next.productName = name;
        else if (b.category === 'product_version') next.version = name;
        else if (b.category === 'product_version_range') next.versionRange = name;
      }
      if (b.product?.product_id) out.set(b.product.product_id, { ...next, ...helperOf(b.product) });
      walk(b.branches, next, depth + 1);
    }
  };
  const tree = doc.product_tree ?? {};
  walk(tree.branches, {}, 0);
  for (const p of tree.full_product_names ?? []) if (p.product_id) out.set(p.product_id, { ...out.get(p.product_id), ...helperOf(p) });
  // Relationships ("component X installed on platform Y"): the vulnerable thing is the component.
  for (const r of tree.relationships ?? []) {
    const id = r.full_product_name?.product_id;
    if (!id) continue;
    const component = r.product_reference ? out.get(r.product_reference) : undefined;
    out.set(id, { ...component, ...helperOf(r.full_product_name) });
  }
  return out;
}

interface Group {
  base: Omit<AffectedRange, 'ranges' | 'versions'>;
  ranges: VersionRange[];
  versions: Set<string>;
  fixed: Set<string>;
  allVersions: boolean;
}

type Resolved = { key: string; base: Group['base']; version?: string; versionRange?: string };

function resolveProduct(info: ProductInfo, opts: CsafMapOptions): Resolved | null {
  const range = info.versionRange;
  if (info.purl) {
    const p = parsePurl(info.purl);
    if (p) {
      const eco = purlEcosystemPackage(p);
      // A purl states its own version; a version-less purl means "no specific version" (branch names such as
      // Red Hat's product_version "libexample" are component names, not versions).
      const version = p.version;
      return {
        key: `purl\u0000${p.base}`,
        base: { purl: p.base, ...(eco ? { ecosystem: eco.ecosystem, packageName: eco.packageName } : {}) },
        ...(version ? { version } : {}), ...(range ? { versionRange: range } : {}),
      };
    }
  }
  let cpe = info.cpe ? toCpe23(info.cpe) : null;
  if (!cpe && opts.synthesizeCpe && info.vendor && info.productName) cpe = synthesizeCpe(info.vendor, info.productName);
  if (cpe) {
    const any = cpeAnyVersion(cpe);
    if (!any) return null;
    const version = cpeVersion(cpe) ?? info.version;
    return { key: `cpe\u0000${any}`, base: { cpe: any }, ...(version ? { version } : {}), ...(range ? { versionRange: range } : {}) };
  }
  return null;
}

function buildAffected(vuln: CsafVulnerability, products: Map<string, ProductInfo>, opts: CsafMapOptions): { affected: AffectedRange[]; unmapped: number } {
  const st = vuln.product_status ?? {};
  const list = (x: unknown): string[] => (Array.isArray(x) ? x.filter((v): v is string => typeof v === 'string') : []);
  const affectedIds = [...new Set([...list(st.known_affected), ...list(st.first_affected), ...list(st.last_affected)])].sort();
  const fixedIds = [...new Set([...list(st.fixed), ...list(st.first_fixed)])].sort();
  const groups = new Map<string, Group>();
  let unmapped = 0;
  const group = (r: Resolved): Group => {
    let g = groups.get(r.key);
    if (!g) { g = { base: r.base, ranges: [], versions: new Set(), fixed: new Set(), allVersions: false }; groups.set(r.key, g); }
    return g;
  };
  for (const id of affectedIds) {
    const info = products.get(id);
    const r = info ? resolveProduct(info, opts) : null;
    if (!r) { unmapped++; continue; }
    const g = group(r);
    const vers = r.versionRange ? parseVers(r.versionRange) : null;
    if (vers) { g.ranges.push(...vers.ranges); vers.versions.forEach((v) => g.versions.add(v)); }
    else if (r.version) g.versions.add(r.version);
    else g.allVersions = true;
  }
  for (const id of fixedIds) {
    const info = products.get(id);
    const r = info ? resolveProduct(info, opts) : null;
    if (!r) { unmapped++; continue; }
    const vers = r.versionRange ? parseVers(r.versionRange) : null;
    // A fixed range is only usable when it is a plain lower bound (">=x" means x is the fix).
    const lower = vers && vers.versions.length === 0 && vers.ranges[0]?.events.length === 1 ? vers.ranges[0].events[0] : undefined;
    const fixedVersion = lower && 'introduced' in lower && lower.introduced !== '0' ? lower.introduced : vers ? undefined : r.version;
    // Content digests (OCI "sha256:...") have no order, so "fixed in digest X" cannot become a range.
    if (fixedVersion && !/^sha\d+:/i.test(fixedVersion)) group(r).fixed.add(fixedVersion);
  }
  const affected: AffectedRange[] = [];
  for (const key of [...groups.keys()].sort()) {
    const g = groups.get(key)!;
    const ranges: VersionRange[] = [...g.ranges];
    // Vendor semantics: "fixed in X" means every earlier version of that product stream is affected. Skipped when
    // product_version_range already states the affected range precisely.
    if (!g.ranges.length) for (const f of [...g.fixed].sort()) ranges.push({ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: f }] });
    // "Affected, no version given" wins over fixes of the same package elsewhere (e.g. fixed on RHEL 9, still
    // affected on RHEL 8): AffectedRange cannot carry the platform, so we over-match rather than miss.
    if (g.allVersions) ranges.push({ type: 'ECOSYSTEM', events: [{ introduced: '0' }] });
    const versions = [...g.versions].sort();
    if (!ranges.length && !versions.length) continue;
    affected.push({ ...g.base, ranges, ...(versions.length ? { versions } : {}) });
  }
  return { affected, unmapped };
}

function isoOr(value: string | undefined, fallback: string): string {
  if (!value) return fallback;
  const t = Date.parse(value);
  return Number.isNaN(t) ? fallback : new Date(t).toISOString();
}

function noteText(notes: CsafNote[] | undefined, categories: string[]): string | undefined {
  for (const c of categories) {
    const n = notes?.find((x) => x.category === c && typeof x.text === 'string' && x.text.trim());
    if (n) return n.text!.trim();
  }
  return undefined;
}

function cvssOf(vuln: CsafVulnerability): CvssScore[] {
  const out = new Map<string, CvssScore>();
  for (const s of vuln.scores ?? []) {
    const c = s.cvss_v3;
    if (!c || typeof c.baseScore !== 'number' || typeof c.vectorString !== 'string') continue;
    if (c.version !== '3.1' && c.version !== '3.0') continue;
    out.set(c.vectorString, { version: c.version, score: c.baseScore, vector: c.vectorString });
  }
  return [...out.values()].sort((a, b) => (b.score ?? 0) - (a.score ?? 0) || (a.vector < b.vector ? -1 : a.vector > b.vector ? 1 : 0));
}

function referencesOf(docUrl: string | undefined, ...lists: (CsafReference[] | undefined)[]): Advisory['references'] {
  const out = new Map<string, string>();
  if (docUrl) out.set(docUrl, 'ADVISORY');
  for (const list of lists) for (const r of list ?? []) {
    if (typeof r.url !== 'string' || !/^https?:\/\//i.test(r.url) || out.has(r.url)) continue;
    out.set(r.url, r.category === 'self' ? 'ADVISORY' : 'WEB');
  }
  return [...out.entries()].map(([url, type]) => ({ type, url })).sort((a, b) => (a.type + a.url < b.type + b.url ? -1 : 1));
}

const ALIAS_ID = /^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$/i;

/**
 * Maps a CSAF document to one Advisory per vulnerability. The canonical id is the CVE (or a GHSA from
 * `ids`); vulnerabilities without either get "<tracking id>" (single vulnerability) or "<tracking id>#<n>".
 * The document's tracking id (e.g. RHSA-2026:1234) is NOT an alias: one document covers many CVEs and
 * aliasing it would make the store collapse them; it is kept as a reference instead.
 */
export function mapCsafDocument(doc: CsafDocument, opts: CsafMapOptions = {}): CsafMapResult {
  const d = doc?.document;
  if (!d || typeof d !== 'object') throw new CsafDocumentError('missing "document"');
  if (typeof d.csaf_version !== 'string' || !d.csaf_version.startsWith('2.')) throw new CsafDocumentError(`unsupported csaf_version ${String(d.csaf_version)}`);
  const trackingId = d.tracking?.id;
  if (typeof trackingId !== 'string' || !trackingId) throw new CsafDocumentError('missing document.tracking.id');
  const tlp = d.distribution?.tlp?.label?.toUpperCase();
  if (tlp && !PUBLIC_TLP.has(tlp)) return { advisories: [], unmappedProducts: 0 };

  const modified = isoOr(d.tracking?.current_release_date, isoOr(d.tracking?.initial_release_date, '1970-01-01T00:00:00.000Z'));
  const docPublished = isoOr(d.tracking?.initial_release_date, modified);
  const docSummary = noteText(d.notes, ['summary', 'description', 'general']);
  const vulns = Array.isArray(doc.vulnerabilities) ? doc.vulnerabilities : [];
  const products = collectProducts(doc);
  const unnamed = vulns.filter((v) => !v.cve).length;
  const advisories: Advisory[] = [];
  let unmappedProducts = 0;

  vulns.forEach((v, i) => {
    const idsFromSystem = (v.ids ?? []).map((x) => (typeof x.text === 'string' ? x.text.trim() : '')).filter((x) => ALIAS_ID.test(x)).map((x) => x.toUpperCase().startsWith('CVE-') ? x.toUpperCase() : x);
    const cve = typeof v.cve === 'string' && /^CVE-\d{4}-\d{4,}$/i.test(v.cve.trim()) ? v.cve.trim().toUpperCase() : undefined;
    const candidates = [...new Set([...(cve ? [cve] : []), ...idsFromSystem])];
    const id = candidates.find((x) => x.startsWith('CVE-')) ?? candidates[0] ?? (unnamed === 1 ? trackingId : `${trackingId}#${i + 1}`);
    const built = buildAffected(v, products, opts);
    const affected = built.affected.map((r) => ({ ...r, ...(trackingId ? { origin: `CSAF:${trackingId}` } : {}) }));
    const unmapped = built.unmapped;
    unmappedProducts += unmapped;
    const details = noteText(v.notes, ['description', 'summary', 'details', 'general']) ?? docSummary;
    advisories.push({
      id,
      aliases: candidates.filter((x) => x !== id).sort(),
      sources: ['vendor-csaf'],
      // Some vendors (e.g. Siemens) use the CVE id as the vulnerability title; prefer the document title then.
      summary: (typeof v.title === 'string' && v.title.trim() && v.title.trim().toUpperCase() !== id.toUpperCase() ? v.title.trim() : '') || (typeof d.title === 'string' && d.title.trim()) || id,
      ...(details ? { details } : {}),
      published: isoOr(v.release_date, docPublished),
      modified,
      cvss: cvssOf(v),
      affected,
      references: referencesOf(opts.url, d.references, v.references),
    });
  });
  return { advisories, unmappedProducts };
}
