/**
 * npm registry metadata for parent-bump selection: versions and declared ranges, from one packument per package
 * (cached for the lifetime of the object, i.e. one activity call). Only public package names leave the process.
 */
import type { HttpClient, PackageVersion } from '@cvecatcher/contracts';
import type { DependencyRanges, ParentMetadata } from './parent-bump.js';

interface Packument {
  versions?: Record<
    string,
    {
      dependencies?: Record<string, string>;
      optionalDependencies?: Record<string, string>;
      peerDependencies?: Record<string, string>;
      peerDependenciesMeta?: Record<string, { optional?: boolean }>;
      deprecated?: string;
    }
  >;
  time?: Record<string, string>;
}

export interface NpmMetadataOptions {
  registryUrl?: string;
  /** e.g. an authorization header for a private mirror; never logged. */
  headers?: Record<string, string>;
  timeoutMs?: number;
}

export class RegistryMetadataError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'RegistryMetadataError';
  }
}

export function npmPackumentUrl(registryUrl: string, name: string): string {
  const base = registryUrl.replace(/\/+$/, '');
  return `${base}/${name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name)}`;
}

export function createNpmParentMetadata(http: HttpClient, opts: NpmMetadataOptions = {}): ParentMetadata {
  const registry = opts.registryUrl ?? 'https://registry.npmjs.org';
  const cache = new Map<string, Promise<Packument | null>>();

  const packument = (name: string): Promise<Packument | null> => {
    let p = cache.get(name);
    if (!p) {
      p = (async () => {
        const res = await http.request({
          method: 'GET',
          url: npmPackumentUrl(registry, name),
          headers: { accept: 'application/json', ...(opts.headers ?? {}) },
          timeoutMs: opts.timeoutMs ?? 30_000,
        });
        if (res.status === 404) return null;
        if (res.status < 200 || res.status >= 300) throw new RegistryMetadataError(`npm registry returned HTTP ${res.status}`);
        try {
          return JSON.parse(new TextDecoder().decode(res.body)) as Packument;
        } catch {
          throw new RegistryMetadataError('npm registry returned invalid JSON');
        }
      })();
      cache.set(name, p);
      p.catch(() => cache.delete(name)); // do not cache failures
    }
    return p;
  };

  return {
    async versions(name: string): Promise<PackageVersion[]> {
      const doc = await packument(name);
      return Object.entries(doc?.versions ?? {}).map(([version, meta]) => ({
        version,
        ...(doc?.time?.[version] ? { publishedAt: doc.time[version] } : {}),
        ...(meta.deprecated ? { deprecated: true } : {}),
      }));
    },
    async requiredPeers(name: string, version: string): Promise<DependencyRanges | null> {
      const meta = (await packument(name))?.versions?.[version];
      if (!meta) return null;
      const out: DependencyRanges = {};
      for (const [peer, range] of Object.entries(meta.peerDependencies ?? {})) {
        if (!meta.peerDependenciesMeta?.[peer]?.optional) out[peer] = range;
      }
      return out;
    },
    async dependencies(name: string, version: string): Promise<DependencyRanges | null> {
      const meta = (await packument(name))?.versions?.[version];
      if (!meta) return null;
      // peer < optional < regular: a package listed twice resolves like the package manager installs it.
      return { ...(meta.peerDependencies ?? {}), ...(meta.optionalDependencies ?? {}), ...(meta.dependencies ?? {}) };
    },
  };
}
