import type { CpeMatcher } from '@cvecatcher/contracts';

/**
 * CPE 2.3 (NISTIR 7695 naming, NISTIR 7696 name matching).
 *
 * A formatted string has 11 attributes after "cpe:2.3:":
 *   part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
 * Attribute values: "*" = ANY, "-" = NA (not applicable), otherwise a string in which "\" quotes the next character and
 * unquoted "*" (zero or more chars) / "?" (exactly one char) are wildcards. Comparison is case-insensitive.
 *
 * `matches(assetCpe, pattern)` is true iff, for every attribute, the pattern (source) is a SUPERSET of or EQUAL to the
 * asset (target), per the NISTIR 7696 attribute comparison table:
 *   pattern ANY            -> matches anything (ANY, NA, value)
 *   pattern NA             -> matches only NA
 *   pattern value/wildcard -> matches a concrete asset value it describes; never the asset's ANY or NA
 * Malformed input never matches. A CPE 2.2 URI ("cpe:/a:vendor:product:1.0") is accepted and converted first.
 */
export type CpeValue = { kind: 'any' } | { kind: 'na' } | { kind: 'value'; raw: string };

export const CPE_ATTRIBUTES = [
  'part', 'vendor', 'product', 'version', 'update', 'edition', 'language', 'sw_edition', 'target_sw', 'target_hw', 'other',
] as const;
export type CpeAttribute = (typeof CPE_ATTRIBUTES)[number];
export type ParsedCpe = Record<CpeAttribute, CpeValue>;

function splitUnescaped(s: string, sep: string): string[] {
  const out: string[] = [];
  let cur = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]!;
    if (ch === '\\' && i + 1 < s.length) { cur += ch + s[i + 1]!; i++; continue; }
    if (ch === sep) { out.push(cur); cur = ''; continue; }
    cur += ch;
  }
  out.push(cur);
  return out;
}

function toValue(raw: string): CpeValue | null {
  if (raw === '*') return { kind: 'any' };
  if (raw === '-') return { kind: 'na' };
  if (raw === '' || /\s/.test(raw) || raw.endsWith('\\') && !raw.endsWith('\\\\')) return null;
  return { kind: 'value', raw };
}

/** CPE 2.2 URI -> 2.3 formatted string (unpacked editions only; missing components are ANY). */
function uriToFormatted(uri: string): string | null {
  const body = uri.slice('cpe:/'.length);
  const comps = body.split(':');
  if (comps.length > 7) return null;
  const vals: string[] = [];
  for (let i = 0; i < 11; i++) {
    const c = comps[i];
    if (c === undefined || c === '') { vals.push('*'); continue; }
    if (c === '-') { vals.push('-'); continue; }
    let d: string;
    try { d = decodeURIComponent(c); } catch { return null; }
    if (i === 5 && d.startsWith('~')) return null; // packed edition not supported
    // re-quote characters that are special in the formatted binding
    vals.push(quoteCpeValue(d));
  }
  return `cpe:2.3:${vals.join(':')}`;
}

export function parseCpe(input: string): ParsedCpe | null {
  let s = input.trim();
  if (/^cpe:\//i.test(s)) {
    const f = uriToFormatted(s);
    if (!f) return null;
    s = f;
  }
  const parts = splitUnescaped(s, ':');
  if (parts.length !== 13 || parts[0]!.toLowerCase() !== 'cpe' || parts[1] !== '2.3') return null;
  const out = {} as ParsedCpe;
  for (let i = 0; i < CPE_ATTRIBUTES.length; i++) {
    const v = toValue(parts[i + 2]!);
    if (!v) return null;
    out[CPE_ATTRIBUTES[i]!] = v;
  }
  if (out.part.kind === 'value' && !/^[aoh]$/i.test(out.part.raw)) return null;
  return out;
}

/** Unquotes an asset value: every character is literal. */
function literal(raw: string): string {
  return raw.replace(/\\(.)/g, '$1').toLowerCase();
}

type Tok = { w: '*' } | { w: '?' } | { c: string };

function patternTokens(raw: string): Tok[] {
  const out: Tok[] = [];
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (ch === '\\' && i + 1 < raw.length) { out.push({ c: raw[i + 1]!.toLowerCase() }); i++; }
    else if (ch === '*') out.push({ w: '*' });
    else if (ch === '?') out.push({ w: '?' });
    else out.push({ c: ch.toLowerCase() });
  }
  return out;
}

/** Glob match with "*" and "?" (linear-time two-pointer algorithm, no regex backtracking). */
function globMatch(tokens: Tok[], text: string): boolean {
  let ti = 0, pi = 0, star = -1, mark = 0;
  while (ti < text.length) {
    const t = tokens[pi];
    if (t && 'c' in t && t.c === text[ti]) { ti++; pi++; }
    else if (t && 'w' in t && t.w === '?') { ti++; pi++; }
    else if (t && 'w' in t && t.w === '*') { star = pi++; mark = ti; }
    else if (star >= 0) { pi = star + 1; ti = ++mark; }
    else return false;
  }
  while (pi < tokens.length) {
    const t = tokens[pi]!;
    if ('w' in t && t.w === '*') pi++;
    else return false;
  }
  return true;
}

export function attributeMatches(pattern: CpeValue, asset: CpeValue): boolean {
  if (pattern.kind === 'any') return true;
  if (pattern.kind === 'na') return asset.kind === 'na';
  if (asset.kind !== 'value') return false;
  return globMatch(patternTokens(pattern.raw), literal(asset.raw));
}

/**
 * Vendor/product pairs that name the same software in NVD. NVD renames vendors (arm -> trustedfirmware for Mbed TLS)
 * and sometimes lists a product under two vendors (c-ares / c-ares_project), so one asset CPE cannot match every
 * record by itself (a test scan of nodejs, bug 5: 6 of 7 Mbed TLS CVEs are filed under the new vendor).
 * Each group is a set of equivalent "vendor:product" pairs (lowercase, unquoted). Public data, no tenant scope.
 */
export type CpeAliasGroup = readonly string[];

export const DEFAULT_CPE_ALIASES: readonly CpeAliasGroup[] = [
  ['arm:mbed_tls', 'trustedfirmware:mbed_tls', 'arm:mbedtls', 'mbed:mbedtls'],
  ['c-ares:c-ares', 'c-ares_project:c-ares'],
  ['icu-project:international_components_for_unicode', 'unicode:international_components_for_unicode'],
  // the curl source tree is libcurl plus the CLI; NVD files library bugs under libcurl and CLI bugs under curl
  ['haxx:curl', 'haxx:libcurl'],
  ['libuv:libuv', 'libuv_project:libuv'],
  ['libexpat_project:libexpat', 'libexpat:libexpat'],
  ['xmlsoft:libxml2', 'gnome:libxml2'],
  ['tukaani:xz', 'tukaani:xz_utils'],
];

/** Index: "vendor:product" -> the other pairs of its group (sorted, deterministic). */
function aliasIndex(groups: readonly CpeAliasGroup[]): Map<string, string[]> {
  const idx = new Map<string, string[]>();
  for (const g of groups) {
    const members = [...new Set(g.map((m) => m.toLowerCase()))].sort();
    for (const m of members) {
      const others = new Set(idx.get(m) ?? []);
      for (const o of members) if (o !== m) others.add(o);
      idx.set(m, [...others].sort());
    }
  }
  return idx;
}

/**
 * The asset CPE plus one variant per alias of its vendor:product (other attributes unchanged), first entry = the input.
 * Malformed input -> []. Assets with a wildcard/ANY vendor or product get no variants.
 */
export function cpeAliasVariants(cpe: string, groups: readonly CpeAliasGroup[] = DEFAULT_CPE_ALIASES): string[] {
  const p = parseCpe(cpe);
  if (!p) return [];
  const vendor = cpeAttributeValue(p, 'vendor'), product = cpeAttributeValue(p, 'product');
  const out = [formatCpe(p)];
  if (vendor === null || product === null) return out;
  for (const alias of aliasIndex(groups).get(`${vendor}:${product}`) ?? []) {
    const [v, pr] = alias.split(':') as [string, string];
    out.push(formatCpe({ ...p, vendor: { kind: 'value', raw: quoteCpeValue(v) }, product: { kind: 'value', raw: quoteCpeValue(pr) } }));
  }
  return out;
}

export interface DefaultCpeMatcherOptions {
  /** Vendor/product alias groups. Default DEFAULT_CPE_ALIASES; [] = strict NISTIR 7696 only. */
  aliases?: readonly CpeAliasGroup[];
}

export class DefaultCpeMatcher implements CpeMatcher {
  private readonly aliases: Map<string, string[]>;
  constructor(opts: DefaultCpeMatcherOptions = {}) {
    this.aliases = aliasIndex(opts.aliases ?? DEFAULT_CPE_ALIASES);
  }

  /**
   * Strict NISTIR 7696 comparison of the asset CPE against the pattern; if that fails, the same comparison with the
   * asset's vendor:product replaced by each alias (the pattern's vendor/product must still match exactly or by
   * wildcard, so aliases never widen a pattern). ANY/NA rules are unchanged; asset CPEs are canonicalized by
   * canonicalAssetCpe() before they get here (update ANY -> NA for plain release versions).
   */
  matches(assetCpe: string, pattern: string): boolean {
    const a = parseCpe(assetCpe), p = parseCpe(pattern);
    if (!a || !p) return false;
    if (CPE_ATTRIBUTES.every((k) => attributeMatches(p[k], a[k]))) return true;
    const vendor = cpeAttributeValue(a, 'vendor'), product = cpeAttributeValue(a, 'product');
    if (vendor === null || product === null) return false;
    for (const alias of this.aliases.get(`${vendor}:${product}`) ?? []) {
      const [v, pr] = alias.split(':') as [string, string];
      const variant: ParsedCpe = { ...a, vendor: { kind: 'value', raw: quoteCpeValue(v) }, product: { kind: 'value', raw: quoteCpeValue(pr) } };
      if (CPE_ATTRIBUTES.every((k) => attributeMatches(p[k], variant[k]))) return true;
    }
    return false;
  }
}

/** Concrete (unquoted, lowercased) value of an attribute, or null for ANY / NA. */
export function cpeAttributeValue(cpe: ParsedCpe, attr: CpeAttribute): string | null {
  const v = cpe[attr];
  return v.kind === 'value' ? literal(v.raw) : null;
}

/** Quotes a literal string for use as a formatted-string attribute value. */
export function quoteCpeValue(s: string): string {
  return s.replace(/[^A-Za-z0-9_.-]/g, (ch) => `\\${ch}`);
}

/** True for a plain release version ("4.1.0", "1.4", "1.0.2k", "79.1"); false for pre-releases ("4.1.0-beta2", "2.0rc1"). */
export function isPlainReleaseVersion(version: string): boolean {
  return /^\d+(\.\d+)*[a-z]?$/i.test(version.trim());
}

/**
 * Canonical form of an ASSET CPE for matching (a test scan of nodejs, bug 4):
 *  - version ANY takes `version` (a CMDB row "cpe:2.3:a:acme:widget:*:..." with a separate version column);
 *  - update ANY becomes NA when the (resulting) version is a plain release. An asset that IS "openssl 4.0.0" has no
 *    update; NVD writes version-specific criteria as "...:openssl:openssl:4.0.0:-:..." (update NA), which under the
 *    strict NISTIR 7696 rule (pattern NA matches only NA) never matched an asset written "...:4.0.0:*:...". 18 of 44
 *    NVD CVEs for OpenSSL 4.0.0 were lost this way. Patterns with update ANY still match (ANY matches NA); patterns
 *    naming an update ("beta1") still do not.
 * Pre-release versions and concrete or NA updates are kept as they are. Returns null for malformed input.
 */
export function canonicalAssetCpe(cpe: string, version?: string): string | null {
  const p = parseCpe(cpe);
  if (!p) return null;
  const v = version?.trim() ?? '';
  if (p.version.kind === 'any' && v !== '' && v !== '*') p.version = { kind: 'value', raw: quoteCpeValue(v) };
  const effective = cpeAttributeValue(p, 'version');
  if (p.update.kind === 'any' && effective !== null && isPlainReleaseVersion(effective)) p.update = { kind: 'na' };
  return formatCpe(p);
}

/**
 * Asset CPE as used by DefaultMatcher: canonicalAssetCpe(cpe, version). Kept under its historical name because the
 * matcher calls it; besides filling an ANY version it now also sets update NA for plain release versions.
 * Returns null for malformed input.
 */
export function withVersionIfAny(cpe: string, version: string): string | null {
  return canonicalAssetCpe(cpe, version);
}

export function formatCpe(p: ParsedCpe): string {
  return `cpe:2.3:${CPE_ATTRIBUTES.map((k) => { const v = p[k]; return v.kind === 'any' ? '*' : v.kind === 'na' ? '-' : v.raw; }).join(':')}`;
}
