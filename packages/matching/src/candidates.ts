// Wave 6 B: ONE way to find the advisories that may affect an inventory, for the CLI and the worker.
// Before, the CLI queried (ecosystem, name) only and the worker added CPE queries, and neither asked for an OS
// package's source-package name (Debian advisories are filed by source package: WP-46). Deterministic: queries are
// deduplicated and run in sorted order, and the result is sorted by advisory id.
import { canonicalJson, type Advisory, type AdvisoryStore, type Asset, type Ecosystem } from '@cvecatcher/contracts';
import { cpeAttributeValue, parseCpe } from './cpe.js';
import { isKernelHeaders, isOsEcosystem, osSourcePackage, purlQualifiers } from './matcher.js';
import { assetGitRef } from './git-ranges.js';

/**
 * WP-130 (c): a store that can also look advisories up by OSV GIT repository (PgAdvisoryStore.queryGitRepo). Duck-typed
 * until `AdvisoryStore.query({ gitRepo })` is in contracts.
 */
export type GitAwareAdvisoryStore = Pick<AdvisoryStore, 'query'> & { queryGitRepo?(repo: string): Promise<Advisory[]> };

export type AdvisoryQuery = Parameters<AdvisoryStore['query']>[0];

/** Every store query that can return an advisory for this asset. */
export function advisoryQueries(asset: Asset): AdvisoryQuery[] {
  const out: AdvisoryQuery[] = [];
  if (asset.ecosystem) {
    out.push({ ecosystem: asset.ecosystem as Ecosystem, packageName: asset.name });
    // OS packages: advisories use the source package (purl `upstream=`), e.g. libssl3 -> openssl. Kernel headers keep
    // only their own name (linux-libc-dev must not match every kernel CVE; WP-46).
    if (isOsEcosystem(asset.ecosystem) && asset.purl) {
      const q = purlQualifiers(asset.purl);
      const src = osSourcePackage(asset.ecosystem, q.get('upstream') ?? '', q.get('epoch'));
      if (src && src.name !== asset.name && !isKernelHeaders(asset.name, src.name)) out.push({ ecosystem: asset.ecosystem, packageName: src.name });
    }
  }
  if (asset.cpe) {
    const p = parseCpe(asset.cpe); // null = unparseable; the matcher skips it as well
    const vendor = p && cpeAttributeValue(p, 'vendor');
    const product = p && cpeAttributeValue(p, 'product');
    if (vendor && product) out.push({ cpeVendor: vendor, cpeProduct: product });
  } else if (asset.vendor && asset.product) {
    out.push({ cpeVendor: asset.vendor, cpeProduct: asset.product });
  }
  return out;
}

/**
 * The advisories the store holds for these components. `skip(query)` lets a caller avoid queries it knows are empty
 * (the CLI skips packages no imported advisory names).
 */
export async function collectCandidateAdvisories(
  store: GitAwareAdvisoryStore,
  components: readonly Asset[],
  opts: { skip?: (q: AdvisoryQuery) => boolean } = {},
): Promise<Advisory[]> {
  const queries = new Map<string, AdvisoryQuery>();
  for (const a of components) for (const q of advisoryQueries(a)) if (!opts.skip?.(q)) queries.set(canonicalJson(q), q);
  const byId = new Map<string, Advisory>();
  for (const key of [...queries.keys()].sort()) for (const adv of await store.query(queries.get(key)!)) byId.set(adv.id, adv);
  if (store.queryGitRepo) {
    const repos = new Set<string>();
    for (const a of components) { const ref = assetGitRef(a); if (ref) repos.add(ref.repo); }
    for (const repo of [...repos].sort()) for (const adv of await store.queryGitRepo(repo)) byId.set(adv.id, adv);
  }
  return [...byId.values()].sort((x, y) => (x.id < y.id ? -1 : x.id > y.id ? 1 : 0));
}
