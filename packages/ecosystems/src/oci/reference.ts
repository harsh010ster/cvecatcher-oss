/** OCI image reference parsing, normalisation and tag families (pure). */

export interface ImageReference {
  /** Registry host as written or implied ("docker.io" for Docker Hub). */
  registry: string;
  /** Repository path on the registry ("library/node" for Docker Hub official images). */
  repository: string;
  tag?: string;
  digest?: string;
}

const DOCKER_HUB = 'docker.io';

/** Parse "[registry/]repo[:tag][@digest]". Throws on an empty or malformed reference. */
export function parseImageReference(ref: string): ImageReference {
  let rest = ref.trim();
  if (!rest || /\s/.test(rest)) throw new Error(`oci: invalid image reference "${ref}"`);
  let digest: string | undefined;
  const at = rest.indexOf('@');
  if (at >= 0) { digest = rest.slice(at + 1); rest = rest.slice(0, at); }
  let tag: string | undefined;
  const lastSlash = rest.lastIndexOf('/');
  const colon = rest.lastIndexOf(':');
  if (colon > lastSlash) { tag = rest.slice(colon + 1); rest = rest.slice(0, colon); }
  const parts = rest.split('/');
  let registry = DOCKER_HUB;
  const first = parts[0]!;
  if (parts.length > 1 && (first.includes('.') || first.includes(':') || first === 'localhost')) {
    registry = first;
    parts.shift();
  }
  if (registry === 'index.docker.io' || registry === 'registry-1.docker.io') registry = DOCKER_HUB;
  if (registry === DOCKER_HUB && parts.length === 1) parts.unshift('library');
  const repository = parts.join('/');
  if (!repository || !/^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$/.test(repository)) {
    throw new Error(`oci: invalid repository in "${ref}"`);
  }
  if (tag !== undefined && !/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(tag)) throw new Error(`oci: invalid tag in "${ref}"`);
  const out: ImageReference = { registry, repository };
  if (tag !== undefined) out.tag = tag;
  if (digest !== undefined) out.digest = digest;
  return out;
}

/** Docker's "familiar" name: drops docker.io/ and library/ ("docker.io/library/node" -> "node"). */
export function familiarName(r: Pick<ImageReference, 'registry' | 'repository'>): string {
  if (r.registry !== DOCKER_HUB) return `${r.registry}/${r.repository}`;
  return r.repository.startsWith('library/') && r.repository.split('/').length === 2 ? r.repository.slice(8) : r.repository;
}

/** Host serving the Registry v2 API for a registry name. */
export function registryApiHost(registry: string): string {
  return registry === DOCKER_HUB ? 'registry-1.docker.io' : registry;
}

/** A suffix that is only build metadata: a commit hash after a date or version ("20230617_a144551", "1.2-g3f2a9c1"). */
const BUILD_SUFFIX_RE = /^[_+-]g?(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{6,40}$/;

/**
 * A tag split into its version and its family: "20.11-alpine" -> { version: "20.11", family: "|2|-alpine" }.
 * Two tags are in the same family iff they share the optional "v" prefix, the number of numeric components
 * and the exact suffix (so "-alpine" never becomes "-bookworm", and "-alpine3.19" never becomes "-alpine3.20").
 * A commit-hash suffix is build metadata, not a family: "20230617_a144551" is in family "|1|+build" with every other
 * dated build (WP-47, dogfood helm-charts: the modbus exporter's date tags could never move).
 * Returns null for tags without a leading numeric version ("latest", "lts-alpine").
 */
export function tagFamily(tag: string): { version: string; family: string } | null {
  const m = /^(v?)(\d+(?:\.\d+)*)(.*)$/.exec(tag);
  if (!m) return null;
  const version = m[2]!, suffix = BUILD_SUFFIX_RE.test(m[3]!) ? '+build' : m[3]!;
  return { version, family: `${m[1]!}|${version.split('.').length}|${suffix}` };
}

/**
 * The variant a tag belongs to, looser than its family. Upgrades never leave the variant:
 *  - `shape`: prefix + suffix, any precision ("v28" and "v30.17.0" are both "v|"): an upstream that changed its tag scheme;
 *  - `variant`: like shape, with the Alpine release dropped ("-alpine3.19" and "-alpine3.21" are both "-alpine").
 * Debian/Ubuntu codenames, "-slim", "-distroless" and every other suffix must match exactly.
 */
export function tagVariant(tag: string): { version: string; shape: string; variant: string } | null {
  const f = tagFamily(tag);
  if (!f) return null;
  const [prefix, , suffix] = f.family.split('|') as [string, string, string];
  return { version: f.version, shape: `${prefix}|${suffix}`, variant: `${prefix}|${suffix.replace(/alpine\d+(?:\.\d+)*/g, 'alpine')}` };
}
