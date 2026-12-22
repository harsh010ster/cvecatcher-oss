/**
 * Minimal CPE helpers shared by the store (affected_index) and the CSAF feed.
 * Everything is normalised to the CPE 2.3 formatted-string binding:
 *   cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other
 */

const FS_FIELDS = 11; // components after "cpe:2.3:"

/** Splits a CPE 2.3 formatted string on unescaped colons. Returns the 11 components, or null if malformed. */
export function splitCpe23(cpe: string): string[] | null {
  if (!cpe.startsWith('cpe:2.3:')) return null;
  const parts: string[] = [];
  let cur = '';
  const body = cpe.slice('cpe:2.3:'.length);
  for (let i = 0; i < body.length; i++) {
    const ch = body[i]!;
    if (ch === '\\' && i + 1 < body.length) { cur += ch + body[i + 1]!; i++; continue; }
    if (ch === ':') { parts.push(cur); cur = ''; continue; }
    cur += ch;
  }
  parts.push(cur);
  if (parts.length > FS_FIELDS || parts.length < 4) return null;
  while (parts.length < FS_FIELDS) parts.push('*');
  return parts.map((p) => (p === '' ? '*' : p));
}

/** Quotes a decoded URI component for the formatted-string binding. */
function quoteFs(value: string): string {
  let out = '';
  for (const ch of value) out += /[A-Za-z0-9_.\-]/.test(ch) ? ch : `\\${ch}`;
  return out;
}

function decodeUriComponentSafe(v: string): string {
  try { return decodeURIComponent(v); } catch { return v; }
}

/**
 * Converts a CPE 2.2 URI ("cpe:/a:redhat:enterprise_linux:9::appstream") or a CPE 2.3 formatted
 * string to a normalised CPE 2.3 formatted string (lower-case, 11 components). Returns null if
 * the input is not a CPE.
 */
export function toCpe23(cpe: string): string | null {
  const raw = cpe.trim();
  if (raw.startsWith('cpe:2.3:')) {
    const parts = splitCpe23(raw);
    return parts ? `cpe:2.3:${parts.join(':').toLowerCase()}` : null;
  }
  if (!raw.toLowerCase().startsWith('cpe:/')) return null;
  const comps = raw.slice('cpe:/'.length).split(':');
  if (comps.length < 2 || comps.length > 7) return null;
  const [part = '', vendor = '', product = '', version = '', update = '', edition = '', language = ''] = comps;
  if (!/^[aho]?$/i.test(part)) return null;
  let ed = edition, swEdition = '', targetSw = '', targetHw = '', other = '';
  if (edition.startsWith('~')) {
    // packed edition: ~edition~sw_edition~target_sw~target_hw~other
    [, ed = '', swEdition = '', targetSw = '', targetHw = '', other = ''] = edition.split('~');
  }
  const fs = [part, vendor, product, version, update, ed, language, swEdition, targetSw, targetHw, other].map((c) => {
    if (c === '') return '*';
    if (c === '-') return '-';
    return quoteFs(decodeUriComponentSafe(c));
  });
  return `cpe:2.3:${fs.join(':').toLowerCase()}`;
}

/** Vendor and product of a CPE (2.2 or 2.3), or null. */
export function cpeVendorProduct(cpe: string): { vendor: string; product: string } | null {
  const fs = toCpe23(cpe);
  const parts = fs ? splitCpe23(fs) : null;
  if (!parts) return null;
  const vendor = parts[1]!, product = parts[2]!;
  if (vendor === '*' || product === '*') return null;
  return { vendor, product };
}

/** Version component of a CPE, or null when it is ANY ("*") or NA ("-"). */
export function cpeVersion(cpe: string): string | null {
  const fs = toCpe23(cpe);
  const parts = fs ? splitCpe23(fs) : null;
  const v = parts?.[3];
  if (!v || v === '*' || v === '-') return null;
  return v.replace(/\\(.)/g, '$1');
}

/** Returns the CPE with its version (and update) component replaced by ANY. */
export function cpeAnyVersion(cpe: string): string | null {
  const fs = toCpe23(cpe);
  const parts = fs ? splitCpe23(fs) : null;
  if (!parts) return null;
  parts[3] = '*';
  parts[4] = '*';
  return `cpe:2.3:${parts.join(':')}`;
}

/** Builds a CPE 2.3 application string from free-text vendor/product names (lower-case, spaces -> "_"). */
export function synthesizeCpe(vendor: string, product: string): string | null {
  const norm = (s: string) => quoteFs(s.normalize('NFKC').replace(/ /g, ' ').trim().toLowerCase().replace(/\s+/g, '_'));
  const v = norm(vendor), p = norm(product);
  if (!v || !p) return null;
  return `cpe:2.3:a:${v}:${p}:*:*:*:*:*:*:*:*`;
}
