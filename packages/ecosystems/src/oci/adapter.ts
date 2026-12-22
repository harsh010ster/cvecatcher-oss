import type {
  EcosystemAdapter, FixCandidate, HttpClient, Logger, ManifestDeclaration, PackageVersion, VersionScheme,
} from '@cvecatcher/contracts';
import { bodyText, RegistryResponseError, selectMinimalSafeUpgrade, type MinimalSafeUpgradeInput } from '../maven/upgrade.js';
import { parseDockerfile } from './dockerfile.js';
import { familiarName, parseImageReference, registryApiHost, tagFamily, tagVariant } from './reference.js';

/** True if two image references name the same repository ("node" == "docker.io/library/node"). */
export function sameImage(a: string, b: string): boolean {
  try { return familiarName(parseImageReference(a)) === familiarName(parseImageReference(b)); } catch { return a === b; }
}

export interface RegistryCredentials { username: string; password: string }

export interface OciAdapterOptions {
  http: HttpClient;
  /** Compares the numeric part of tags ("20.11" for "20.11-alpine"). */
  scheme: VersionScheme;
  logger?: Logger;
  /** Optional credentials for private registries, used only against the registry's token endpoint. Never logged. */
  credentials?: (registry: string) => Promise<RegistryCredentials | null>;
  /** Build args applied to Dockerfile ARG defaults when parsing manifests. */
  buildArgs?: Record<string, string>;
  /** Safety cap on followed pagination links. */
  maxPages?: number;
  timeoutMs?: number;
}

function header(h: Record<string, string>, name: string): string | undefined {
  const k = Object.keys(h).find((x) => x.toLowerCase() === name);
  return k === undefined ? undefined : h[k];
}

/** Parse `Bearer realm="...",service="...",scope="..."`. */
export function parseBearerChallenge(v: string): { realm: string; params: Record<string, string> } | null {
  const m = /^\s*Bearer\s+(.*)$/i.exec(v);
  if (!m) return null;
  const params: Record<string, string> = {};
  const re = /([A-Za-z_]+)\s*=\s*(?:"([^"]*)"|([^,\s]*))/g;
  let p: RegExpExecArray | null;
  while ((p = re.exec(m[1]!))) params[p[1]!.toLowerCase()] = p[2] ?? p[3] ?? '';
  const realm = params.realm;
  if (!realm) return null;
  delete params.realm;
  return { realm, params };
}

/** `<url>; rel="next"` from an RFC 5988 Link header, resolved against `base`. */
export function nextLink(link: string | undefined, base: string): string | null {
  if (!link) return null;
  for (const part of link.split(',')) {
    const m = /<([^>]+)>\s*;\s*rel="?next"?/i.exec(part);
    if (m) return new URL(m[1]!, base).toString();
  }
  return null;
}

/** Container base images (Dockerfile FROM) against a Docker Registry v2 API. Versions are tags. */
export class OciAdapter implements EcosystemAdapter {
  readonly key = 'oci' as const;
  /** Bearer tokens per registry+repository, in memory only. */
  private readonly tokens = new Map<string, string>();
  constructor(private readonly opts: OciAdapterOptions) {}

  parseManifest(manifestPath: string, content: string, _lockfile?: { path: string; content: string }): ManifestDeclaration[] {
    return parseDockerfile(manifestPath, content, this.opts.buildArgs);
  }

  private async fetchToken(registry: string, challenge: string): Promise<string> {
    const c = parseBearerChallenge(challenge);
    if (!c) throw new RegistryResponseError('oci', 401, `${registry} (unsupported auth challenge)`);
    const url = new URL(c.realm);
    for (const k of Object.keys(c.params).sort()) url.searchParams.set(k, c.params[k]!);
    const headers: Record<string, string> = {};
    const creds = await this.opts.credentials?.(registry);
    if (creds) headers.authorization = `Basic ${Buffer.from(`${creds.username}:${creds.password}`).toString('base64')}`;
    const res = await this.opts.http.request({ method: 'GET', url: url.toString(), headers, timeoutMs: this.opts.timeoutMs ?? 30_000 });
    if (res.status !== 200) throw new RegistryResponseError('oci', res.status, `${url.origin}${url.pathname}`);
    const j = JSON.parse(bodyText(res.body)) as { token?: unknown; access_token?: unknown };
    const token = typeof j.token === 'string' ? j.token : typeof j.access_token === 'string' ? j.access_token : undefined;
    if (!token) throw new Error(`oci: token endpoint for ${registry} returned no token`);
    return token;
  }

  /** All tags of an image repository, following Link pagination and anonymous/credentialed bearer auth. */
  async listTags(image: string): Promise<string[]> {
    const ref = parseImageReference(image);
    const host = registryApiHost(ref.registry);
    const cacheKey = `${host}/${ref.repository}`;
    const tags: string[] = [];
    let url: string | null = `https://${host}/v2/${ref.repository}/tags/list`;
    const maxPages = this.opts.maxPages ?? 100;
    for (let page = 0; url && page < maxPages; page++) {
      const send = (token?: string) => this.opts.http.request({
        method: 'GET', url: url!, timeoutMs: this.opts.timeoutMs ?? 30_000,
        headers: token ? { accept: 'application/json', authorization: `Bearer ${token}` } : { accept: 'application/json' },
      });
      let res = await send(this.tokens.get(cacheKey));
      if (res.status === 401) {
        const challenge = header(res.headers, 'www-authenticate');
        if (!challenge) throw new RegistryResponseError('oci', 401, url);
        const token = await this.fetchToken(ref.registry, challenge);
        this.tokens.set(cacheKey, token);
        res = await send(token);
      }
      if (res.status === 404) {
        this.opts.logger?.debug('oci: repository not found', { image: cacheKey });
        return [];
      }
      if (res.status !== 200) throw new RegistryResponseError('oci', res.status, url);
      const j = JSON.parse(bodyText(res.body)) as { tags?: unknown };
      if (Array.isArray(j.tags)) for (const t of j.tags) if (typeof t === 'string') tags.push(t);
      url = nextLink(header(res.headers, 'link'), url);
    }
    if (url) this.opts.logger?.warn('oci: tag listing truncated at page cap', { image: cacheKey, maxPages });
    return [...new Set(tags)];
  }

  /** Tags as versions. The tags endpoint carries no dates, so publishedAt is omitted. */
  async listVersions(image: string): Promise<PackageVersion[]> {
    return (await this.listTags(image)).map((version) => ({ version }));
  }

  /** Registries publish no release notes for tags; returns "" (allowed by the contract). */
  async releaseNotes(_image: string, _from: string, _to: string): Promise<string> {
    return '';
  }

  /**
   * Lowest safe tag, searched in three widening tiers that never leave the tag's variant:
   *  1. the SAME family (same "v" prefix, same number of numeric components, identical suffix): node:20.11-alpine
   *     may become node:20.12-alpine but not node:20.12-bookworm or node:20.12.1-alpine;
   *  2. only if tier 1 has no safe tag: the same shape at any precision, for upstreams that changed their tag scheme
   *     (couchdb-exporter v28 -> v30.17.0, dogfood helm-charts);
   *  3. only if tier 2 has none either: the same variant, which lets the Alpine release move (-alpine3.19 ->
   *     -alpine3.21 or -alpine). "-slim", "-distroless", Debian codenames and every other suffix stay exactly as written.
   * Commit-hash suffixes are build metadata, so dated builds (20230617_a144551) can move to a newer date.
   * Advisory ranges are evaluated against the numeric part; an OSV `versions` list may also name full tags.
   */
  async minimalSafeUpgrade(input: MinimalSafeUpgradeInput): Promise<FixCandidate | null> {
    const cur = tagVariant(input.currentVersion);
    const fam = tagFamily(input.currentVersion);
    if (!cur || !fam) {
      this.opts.logger?.debug('oci: current tag has no numeric version; no upgrade proposed', { image: input.packageName });
      return null;
    }
    const versions = await this.listVersions(input.packageName);
    const tiers: { name: string; accept: (tag: string) => boolean }[] = [
      { name: 'family', accept: (t) => tagFamily(t)?.family === fam.family },
      { name: 'shape', accept: (t) => tagVariant(t)?.shape === cur.shape },
      { name: 'variant', accept: (t) => tagVariant(t)?.variant === cur.variant },
    ];
    // The first tier with a clean target wins; otherwise the narrowest tier's (still partly affected) target.
    let fallback: FixCandidate | null = null;
    for (const tier of tiers) {
      const fix = selectMinimalSafeUpgrade({
        ecosystem: 'oci',
        scheme: this.opts.scheme,
        toScheme: (tag) => (tier.accept(tag) ? tagFamily(tag)!.version : null),
        explicitlyAffected: (tag, r) => r.versions?.includes(tag) ?? false,
        samePackage: sameImage,
      }, versions, input);
      if (!fix) continue;
      if (fix.remainingAdvisories.length === 0) {
        if (tier.name !== 'family') this.opts.logger?.info('oci: upgrade leaves the tag family', { image: input.packageName, tier: tier.name });
        return fix;
      }
      fallback ??= fix;
    }
    return fallback;
  }
}
