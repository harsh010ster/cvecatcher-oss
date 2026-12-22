import { ecosystemOfPurlType, normalizeEcosystemName, type Ecosystem } from '@cvecatcher/contracts';
import { normalizeSwiftPackageName } from './schemes/swift.js';

/** The identity part of a package URL (no version, qualifiers or subpath), normalized per type. */
export interface PurlIdentity {
  type: string;
  namespace: string | null;
  name: string;
  version: string | null;
}


function decode(s: string): string | null {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}

/** PEP 503 normalized name. */
export function normalizePypiName(name: string): string {
  return name.toLowerCase().replace(/[-_.]+/g, '-');
}

/**
 * Parses "pkg:type/namespace/name@version?qualifiers#subpath" (purl-spec). Returns null if malformed.
 * Type-specific normalization: type is lowercased; pypi names are PEP 503-normalized; npm, github and bitbucket names and
 * namespaces are lowercased. Everything else (maven, golang, ...) keeps its case.
 */
export function parsePurl(purl: string): PurlIdentity | null {
  let s = purl.trim();
  if (!/^pkg:/i.test(s)) return null;
  s = s.slice(4).replace(/^\/+/, '');
  const hash = s.indexOf('#');
  if (hash >= 0) s = s.slice(0, hash);
  const q = s.indexOf('?');
  if (q >= 0) s = s.slice(0, q);
  let version: string | null = null;
  const at = s.lastIndexOf('@');
  if (at > s.lastIndexOf('/')) {
    version = decode(s.slice(at + 1));
    if (version === null) return null;
    s = s.slice(0, at);
  }
  const segs = s.split('/').filter((x) => x.length > 0);
  if (segs.length < 2) return null;
  const type = segs[0]!.toLowerCase();
  const decoded = segs.slice(1).map(decode);
  if (decoded.some((x) => x === null)) return null;
  let name = decoded[decoded.length - 1]!;
  let namespace: string | null = decoded.length > 1 ? decoded.slice(0, -1).join('/') : null;
  if (type === 'pypi') name = normalizePypiName(name);
  if (type === 'nuget') name = name.toLowerCase();
  if (type === 'npm' || type === 'github' || type === 'bitbucket' || type === 'composer') {
    // npm names are lowercase by registry rule; scope "@Scope" is case-insensitive too
    name = name.toLowerCase();
    if (namespace) namespace = namespace.toLowerCase();
  }
  return { type, namespace, name, version };
}

export function purlEcosystem(p: PurlIdentity): Ecosystem | undefined {
  // Purl types come from the ecosystem table (contracts v0.5).
  return ecosystemOfPurlType(p.type);
}

export function samePackage(a: PurlIdentity, b: PurlIdentity): boolean {
  return a.type === b.type && a.namespace === b.namespace && a.name === b.name;
}

/** Normalizes a package name for name+ecosystem comparison. */
export function normalizePackageName(ecosystem: Ecosystem, name: string): string {
  switch (ecosystem) {
    // SwiftPM packages are identified by repository URL: host and path forms of one repo compare equal.
    case 'swift': return normalizeSwiftPackageName(name);
    default: return normalizeEcosystemName(ecosystem, name);
  }
}
