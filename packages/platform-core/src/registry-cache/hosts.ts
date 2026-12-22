/**
 * Allow-list of PUBLIC registry hosts whose GET responses may be shared across tenants, with per-host TTLs.
 * Anything not listed (private registries, GitHub Enterprise, internal mirrors) is never shared-cached.
 */

export interface RegistryHostRule {
  /** Exact host name (lower case, no port). */
  host: string;
  /** Freshness after a fetch or a 304 revalidation. */
  ttlSec: number;
  /** TTL for 404 / 410 answers. Default: the cache's `negativeTtlSec`. */
  negativeTtlSec?: number;
  /** Only these paths are cacheable on this host (for hosts that also serve private data, e.g. api.github.com). */
  paths?: RegExp;
}

const H = 3600;

export const DEFAULT_REGISTRY_HOSTS: readonly RegistryHostRule[] = [
  { host: 'registry.npmjs.org', ttlSec: 1 * H },
  { host: 'pypi.org', ttlSec: 1 * H, paths: /^\/(pypi|simple)\// },
  { host: 'repo1.maven.org', ttlSec: 1 * H },
  { host: 'repo.maven.apache.org', ttlSec: 1 * H },
  { host: 'central.sonatype.com', ttlSec: 1 * H, paths: /^\/(api|solrsearch|repository\/maven-snapshots)\// },
  { host: 'repo.clojars.org', ttlSec: 1 * H },
  { host: 'index.crates.io', ttlSec: 1 * H },
  { host: 'crates.io', ttlSec: 1 * H, paths: /^\/api\/v1\/crates\// },
  { host: 'rubygems.org', ttlSec: 1 * H, paths: /^\/(api\/v1\/(versions|gems)|info|versions)\b/ },
  { host: 'repo.packagist.org', ttlSec: 1 * H },
  { host: 'api.nuget.org', ttlSec: 1 * H },
  { host: 'hex.pm', ttlSec: 1 * H, paths: /^\/api\/packages\// },
  { host: 'repo.hex.pm', ttlSec: 1 * H },
  { host: 'proxy.golang.org', ttlSec: 1 * H },
  { host: 'pub.dev', ttlSec: 1 * H, paths: /^\/api\/packages\// },
  { host: 'crandb.r-pkg.org', ttlSec: 6 * H },
  { host: 'hackage.haskell.org', ttlSec: 6 * H },
  { host: 'swiftpackageindex.com', ttlSec: 6 * H, paths: /^\/api\// },
  // Swift packages are GitHub repositories: only the public tag / release listing, and only without credentials.
  { host: 'api.github.com', ttlSec: 1 * H, paths: /^\/repos\/[^/]+\/[^/]+\/(tags|releases)\/?$/ },
  { host: 'api.deps.dev', ttlSec: 6 * H },
  { host: 'api.osv.dev', ttlSec: 1 * H, paths: /^\/v1\/vulns\// },
];

/** The rule for a URL, or null when it must not be shared-cached (unlisted host, non-https, port, userinfo, path). */
export function registryRuleFor(url: string, rules: readonly RegistryHostRule[] = DEFAULT_REGISTRY_HOSTS): RegistryHostRule | null {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' || u.port !== '' || u.username !== '' || u.password !== '') return null;
  const host = u.hostname.toLowerCase();
  const rule = rules.find((r) => r.host === host);
  if (!rule) return null;
  if (rule.paths && !rule.paths.test(u.pathname)) return null;
  return rule;
}
