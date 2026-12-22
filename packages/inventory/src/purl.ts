/**
 * Package URL (purl) parsing, per https://github.com/package-url/purl-spec.
 * Pure and deterministic. Only what inventory needs: type, namespace, name, version, qualifiers, subpath.
 */
import { ecosystemOfPurlType, type Ecosystem } from '@cvecatcher/contracts';

export interface Purl {
  type: string;
  namespace?: string;
  name: string;
  version?: string;
  qualifiers: Record<string, string>;
  subpath?: string;
}

function decode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** Returns null for anything that is not a syntactically valid purl. */
export function parsePurl(input: string): Purl | null {
  if (typeof input !== 'string' || !input.startsWith('pkg:')) return null;
  let rest = input.slice(4).replace(/^\/+/, '');

  let subpath: string | undefined;
  const hash = rest.indexOf('#');
  if (hash >= 0) {
    subpath = rest.slice(hash + 1).split('/').filter((s) => s && s !== '.' && s !== '..').map(decode).join('/') || undefined;
    rest = rest.slice(0, hash);
  }

  const qualifiers: Record<string, string> = {};
  const q = rest.indexOf('?');
  if (q >= 0) {
    for (const pair of rest.slice(q + 1).split('&')) {
      const eq = pair.indexOf('=');
      if (eq <= 0) continue;
      const v = decode(pair.slice(eq + 1));
      if (v) qualifiers[pair.slice(0, eq).toLowerCase()] = v;
    }
    rest = rest.slice(0, q);
  }

  const slash = rest.indexOf('/');
  if (slash <= 0) return null;
  const type = rest.slice(0, slash).toLowerCase();
  if (!/^[a-z.+-][a-z0-9.+-]*$/.test(type)) return null;
  rest = rest.slice(slash + 1).replace(/\/+$/, '');

  // The version separator is the last '@' (npm scopes are percent-encoded as %40, but tolerate a raw '@scope').
  let version: string | undefined;
  const at = rest.lastIndexOf('@');
  if (at > 0) {
    version = decode(rest.slice(at + 1)) || undefined;
    rest = rest.slice(0, at);
  }

  const segments = rest.split('/').filter(Boolean).map(decode);
  const name = segments.pop();
  if (!name) return null;
  const namespace = segments.length ? segments.join('/') : undefined;

  const out: Purl = { type, name, qualifiers };
  if (namespace !== undefined) out.namespace = namespace;
  if (version !== undefined) out.version = version;
  if (subpath !== undefined) out.subpath = subpath;
  return out;
}

export function ecosystemFromPurlType(type: string): Ecosystem | undefined {
  return ecosystemOfPurlType(type);
}

/**
 * The package name as each ecosystem's advisories spell it:
 * npm "@scope/name", maven "group:artifact", go "github.com/org/mod", others "namespace/name" or "name".
 */
export function packageNameFromPurl(p: Purl): string {
  if (!p.namespace) return p.name;
  switch (p.type) {
    case 'maven':
      return `${p.namespace}:${p.name}`;
    // OS packages: the namespace is the distro ("alpine", "debian"), not part of the package name.
    case 'apk':
    case 'deb':
    case 'rpm':
    case 'alpm':
      return p.name;
    // Packagist names are case-insensitive and stored lower-case (OSV/GHSA spell them lower-case too).
    case 'composer':
      return `${p.namespace}/${p.name}`.toLowerCase();
    default:
      return `${p.namespace}/${p.name}`;
  }
}
