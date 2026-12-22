/** purl and vers parsing for CSAF product identification helpers and product_version_range branches. */
import type { Ecosystem, RangeEvent, VersionRange } from '@cvecatcher/contracts';

export interface ParsedPurl {
  type: string;
  namespace?: string;
  name: string;
  version?: string;
  /** "pkg:type/namespace/name" without version, qualifiers or subpath. */
  base: string;
}

function dec(s: string): string {
  try { return decodeURIComponent(s); } catch { return s; }
}

/** Parses a package URL (https://github.com/package-url/purl-spec). Returns null if malformed. */
export function parsePurl(purl: string): ParsedPurl | null {
  const m = /^pkg:\/*([A-Za-z.+-][A-Za-z0-9.+-]*)\/(.+)$/.exec(purl.trim());
  if (!m) return null;
  const type = m[1]!.toLowerCase();
  let rest = m[2]!;
  rest = rest.split('#')[0]!.split('?')[0]!;
  let version: string | undefined;
  const at = rest.lastIndexOf('@');
  if (at > 0) { version = dec(rest.slice(at + 1)); rest = rest.slice(0, at); }
  const segs = rest.split('/').filter(Boolean);
  if (!segs.length) return null;
  const name = dec(segs.pop()!);
  const namespace = segs.length ? segs.map(dec).join('/') : undefined;
  const base = `pkg:${type}/${rest.replace(/^\/+|\/+$/g, '')}`;
  return { type, name, base, ...(namespace ? { namespace } : {}), ...(version ? { version } : {}) };
}

const PURL_ECOSYSTEM: Record<string, Ecosystem> = {
  npm: 'npm', pypi: 'pypi', maven: 'maven', golang: 'go', oci: 'oci', cargo: 'cargo', nuget: 'nuget', gem: 'rubygems',
};

/** Maps a purl to the contract's ecosystem + package name convention (maven "group:artifact", npm "@scope/name"). */
export function purlEcosystemPackage(p: ParsedPurl): { ecosystem: Ecosystem; packageName: string } | null {
  const ecosystem = PURL_ECOSYSTEM[p.type];
  if (!ecosystem) return null;
  let packageName: string;
  switch (ecosystem) {
    case 'maven': packageName = p.namespace ? `${p.namespace}:${p.name}` : p.name; break;
    case 'pypi': packageName = p.name.toLowerCase().replace(/[-_.]+/g, '-'); break;
    case 'oci': packageName = p.name; break;
    default: packageName = p.namespace ? `${p.namespace}/${p.name}` : p.name;
  }
  return { ecosystem, packageName };
}

/**
 * Converts a vers string ("vers:intdot/>=1.0|<1.24.3", "vers:all/*") into OSV-style events and an explicit
 * versions list. Approximations, documented in README: ">" is treated as introduced (inclusive) and "!="
 * is ignored, both of which can only over-match (fail safe). Returns null if the string is not vers.
 */
export function parseVers(vers: string): { ranges: VersionRange[]; versions: string[] } | null {
  const m = /^vers:([^/]+)\/(.*)$/i.exec(vers.trim());
  if (!m) return null;
  const body = m[2]!.trim();
  if (body === '*' ) return { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }], versions: [] };
  const events: RangeEvent[] = [];
  const versions: string[] = [];
  let open = false;
  for (const raw of body.split('|')) {
    const c = raw.trim();
    if (!c) continue;
    const cm = /^(>=|<=|!=|<|>|=)?\s*(.+)$/.exec(c);
    if (!cm) continue;
    const op = cm[1] ?? '=', v = dec(cm[2]!.trim());
    if (op === '=') { versions.push(v); continue; }
    if (op === '!=') continue;
    if (op === '>=' || op === '>') {
      if (!open) { events.push({ introduced: v }); open = true; }
      continue;
    }
    if (!open) events.push({ introduced: '0' });
    events.push(op === '<' ? { fixed: v } : { last_affected: v });
    open = false;
  }
  return { ranges: events.length ? [{ type: 'ECOSYSTEM', events }] : [], versions };
}
