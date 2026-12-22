/**
 * SwiftPM package identity and tag reading, as plain functions for the adapter.
 *
 * These mirror `swiftPackageIdentity` / `normalizeSwiftPackageName` / `parseSwiftVersion` in
 * `packages/matching/src/schemes/swift.ts` (the same work package): `@cvecatcher/ecosystems` does not depend on
 * `@cvecatcher/matching`, so the few lines are duplicated and a test asserts that both agree on every case.
 */

/** OSV SwiftURL names that are not URLs, mapped to their repositories (keys lower-case). Same table as matching. */
export const SWIFT_URL_ALIASES: Readonly<Record<string, string>> = Object.freeze({
  'swift-crypto': 'github.com/apple/swift-crypto',
  'swift-nio-http2': 'github.com/apple/swift-nio-http2',
  cocoamqtt: 'github.com/emqx/cocoamqtt',
});

/**
 * Repository URL -> "host/path" identity with the case kept ("https://github.com/scinfu/SwiftSoup.git" ->
 * "github.com/scinfu/SwiftSoup"). Scheme, credentials, default ports, "www.", query, fragment, ".git" and trailing
 * slashes are removed, so a token in a URL never reaches a declaration, a log line or a request.
 */
export function swiftPackageIdentity(url: string): string {
  let s = url.trim();
  s = s.replace(/^git\+/i, '');
  const scp = /^[^/@\s:]+@([^/:\s]+):(?!\d+(?:\/|$))(.+)$/.exec(s);
  if (scp) s = `${scp[1]}/${scp[2]}`;
  else s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
  s = s.replace(/[?#].*$/, '');
  const slash = s.indexOf('/');
  let host = slash >= 0 ? s.slice(0, slash) : s;
  const path = slash >= 0 ? s.slice(slash) : '';
  host = host.slice(host.lastIndexOf('@') + 1).replace(/:(?:443|80|22)$/, '').replace(/^www\./i, '');
  return `${host}${path}`.replace(/\/+$/, '').replace(/\.git$/i, '').replace(/\/+$/, '');
}

/** Comparison key: identity, lower-cased, aliases resolved. */
export function normalizeSwiftPackageName(name: string): string {
  const id = swiftPackageIdentity(name).toLowerCase();
  return SWIFT_URL_ALIASES[id] ?? id;
}

export function sameSwiftPackage(a: string, b: string): boolean {
  return normalizeSwiftPackageName(a) === normalizeSwiftPackageName(b);
}

/** A git object id (SHA-1 or SHA-256). */
export function isGitRevision(s: string): boolean {
  return /^[0-9a-f]{40}$/i.test(s) || /^[0-9a-f]{64}$/i.test(s);
}

const NUM = '0|[1-9]\\d*';
const PRE_ID = `(?:${NUM}|\\d*[A-Za-z-][0-9A-Za-z-]*)`;
const BUILD_ID = '[0-9A-Za-z-]+';
const TAG_RE = new RegExp(
  `^[vV]?(\\d{1,18})(?:\\.(\\d{1,18}))?(?:\\.(\\d{1,18}))?(-${PRE_ID}(?:\\.${PRE_ID})*)?(\\+${BUILD_ID}(?:\\.${BUILD_ID})*)?$`,
);
const stripZeros = (n: string) => n.replace(/^0+(?=\d)/, '');

/**
 * SwiftPM `Version(tag:)` (lenient parsing): "v1.2" -> "1.2.0", "5" -> "5.0.0", "1.0.0-beta.1" kept. Returns the
 * canonical spelling SwiftPM writes into Package.resolved, or null when the tag is not a version (git revisions,
 * "release-1.0", "1.2.3.4", "@swift-5" version-specific tags are filtered by the caller).
 */
export function swiftTagVersion(tag: string): string | null {
  const t = tag.trim();
  if (t === '' || isGitRevision(t)) return null;
  const m = TAG_RE.exec(t);
  if (!m) return null;
  return `${stripZeros(m[1]!)}.${stripZeros(m[2] ?? '0')}.${stripZeros(m[3] ?? '0')}${m[4] ?? ''}${m[5] ?? ''}`;
}

/** Host and path segments safe to put into a request URL (no traversal, no user info, no odd characters). */
export function isFetchableIdentity(identity: string): boolean {
  const [host, ...path] = identity.split('/');
  if (!host || !/^[A-Za-z0-9.-]+(?::\d{1,5})?$/.test(host) || !host.includes('.') || host.startsWith('.') || host.startsWith('-')) return false;
  if (path.length === 0) return false;
  return path.every((p) => /^[A-Za-z0-9_.~-]+$/.test(p) && p !== '.' && p !== '..');
}
