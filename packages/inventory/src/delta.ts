/**
 * contracts v0.6 (incremental inventory): what one inventory run changed
 * for a target. Pure and deterministic: identical SBOMs in give a byte-identical InventoryDelta out.
 */
import { canonicalJson, normalizeEcosystemName, normalizeEcosystemVersion, sha256Hex } from '@cvecatcher/contracts';
import type { Asset, InventoryDelta, Sbom } from '@cvecatcher/contracts';

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** Comparison key of an asset: (manifestPath, ecosystem, normalised name). CPE-only assets fall back to the CPE/name. */
export function deltaKey(a: Asset): string {
  const name = a.ecosystem ? normalizeEcosystemName(a.ecosystem, a.name) : (a.name || a.cpe || a.purl || a.id);
  return canonicalJson([a.location?.manifestPath ?? '', a.ecosystem ?? '', name]);
}

function versionOf(a: Asset): string {
  return a.ecosystem ? normalizeEcosystemVersion(a.ecosystem, a.version) : a.version;
}

/** Sort order of delta entries: (manifestPath, ecosystem, name, version), then id as a final tie-breaker. */
export function compareDeltaAssets(a: Asset, b: Asset): number {
  return (
    cmp(a.location?.manifestPath ?? '', b.location?.manifestPath ?? '') ||
    cmp(a.ecosystem ?? '', b.ecosystem ?? '') ||
    cmp(a.name, b.name) ||
    cmp(a.version, b.version) ||
    cmp(a.id, b.id)
  );
}

/** InventoryDelta id: sha256Hex(canonicalJson([targetId, fromSbomId, toSbomId])). */
export function inventoryDeltaId(targetId: string, fromSbomId: string | null, toSbomId: string): string {
  return sha256Hex(canonicalJson([targetId, fromSbomId, toSbomId]));
}

function group(assets: readonly Asset[]): Map<string, Asset[]> {
  const m = new Map<string, Asset[]>();
  for (const a of assets) {
    const k = deltaKey(a);
    const list = m.get(k);
    if (list) list.push(a);
    else m.set(k, [a]);
  }
  return m;
}

/** Removes from `from` every asset whose version also appears in `other` (multiset difference by version). */
function versionsMissingIn(from: readonly Asset[], other: readonly Asset[]): Asset[] {
  const remaining = new Map<string, number>();
  for (const a of other) remaining.set(versionOf(a), (remaining.get(versionOf(a)) ?? 0) + 1);
  const out: Asset[] = [];
  for (const a of [...from].sort(compareDeltaAssets)) {
    const n = remaining.get(versionOf(a)) ?? 0;
    if (n > 0) remaining.set(versionOf(a), n - 1);
    else out.push(a);
  }
  return out;
}

/**
 * Compares two SBOMs of one target. Assets are keyed by (manifestPath, ecosystem, normalised name):
 *   - one asset on each side with different versions -> `changed` ({ before, after });
 *   - one asset on each side with the same version -> unchanged (not in the delta);
 *   - any other shape (several versions of one package, or only one side) -> versions present on one side only are
 *     `removed` / `added`; versions on both sides are unchanged.
 * `prev === null` (first inventory) yields every component as `added`. createdAt is the new SBOM's generatedAt, so
 * the delta depends on its inputs only.
 */
export function diffInventory(prev: Sbom | null, next: Sbom): InventoryDelta {
  if (prev && (prev.tenantId !== next.tenantId || prev.targetId !== next.targetId)) {
    throw new Error('diffInventory: SBOMs belong to different targets');
  }
  const before = group(prev?.components ?? []);
  const after = group(next.components);
  const added: Asset[] = [];
  const removed: Asset[] = [];
  const changed: { before: Asset; after: Asset }[] = [];

  for (const k of [...new Set([...before.keys(), ...after.keys()])].sort(cmp)) {
    const b = before.get(k) ?? [];
    const a = after.get(k) ?? [];
    if (b.length === 1 && a.length === 1) {
      if (versionOf(b[0]!) !== versionOf(a[0]!)) changed.push({ before: b[0]!, after: a[0]! });
      continue;
    }
    removed.push(...versionsMissingIn(b, a));
    added.push(...versionsMissingIn(a, b));
  }

  added.sort(compareDeltaAssets);
  removed.sort(compareDeltaAssets);
  changed.sort((x, y) => compareDeltaAssets(x.after, y.after) || compareDeltaAssets(x.before, y.before));

  const fromSbomId = prev?.id ?? null;
  return {
    id: inventoryDeltaId(next.targetId, fromSbomId, next.id),
    tenantId: next.tenantId,
    targetId: next.targetId,
    fromSbomId,
    toSbomId: next.id,
    fromRevision: prev?.sourceRevision ?? null,
    toRevision: next.sourceRevision,
    createdAt: next.generatedAt,
    added,
    removed,
    changed,
  };
}

/** True when the delta records no package change at all (the SBOM differed only in metadata). */
export function isEmptyDelta(d: Pick<InventoryDelta, 'added' | 'removed' | 'changed'>): boolean {
  return d.added.length === 0 && d.removed.length === 0 && d.changed.length === 0;
}
