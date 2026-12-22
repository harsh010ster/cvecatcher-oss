/**
 * WP-122 (contracts v0.11 AssetLocation.introducedBy): the dependency chains that bring a transitive package in.
 *
 * Input is a lockfile's resolved graph (nodes with children, importers with their direct dependencies). A layered
 * breadth-first search from every direct dependency of every importer finds, per node, up to `maxChains` shortest
 * chains, shortest first:
 *   - cycle safe: a chain never visits a node twice;
 *   - bounded: a node accepts at most `maxChains` chains, so each node is expanded at most that many times, and the
 *     whole search stops after `maxWork` edge visits (chains found until then are still valid and shortest-first);
 *   - deterministic: roots and children are visited in sorted order; equal chains (two lockfile nodes with the same
 *     name@version, e.g. npm nested copies or pnpm peer variants) are collapsed.
 * A chain runs from the direct dependency down to, but not including, the package: ["express@4.17.1", "body-parser@1.19.0"].
 * Packages only reachable as direct dependencies get no entry. Never guesses: a package the graph does not reach is absent.
 */

export interface ChainGraphNode {
  name: string;
  version: string;
  children: ReadonlySet<string> | readonly string[];
}
export interface ChainGraph {
  nodes: ReadonlyMap<string, ChainGraphNode>;
  /** Direct dependencies (node ids) of every importer (root project, workspace members). */
  importers: readonly { deps: readonly { node: string }[] }[];
}

/** One transitive package of a lockfile and the chains that bring it in. */
export interface PackageChains {
  name: string;
  version: string;
  chains: string[][];
}

export interface ChainOptions {
  /** Chains kept per package (contract: at most 5). */
  maxChains?: number;
  /** Edge visits before the search stops. */
  maxWork?: number;
}

export const MAX_CHAINS = 5;
export const DEFAULT_CHAIN_WORK = 2_000_000;

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const label = (n: ChainGraphNode) => `${n.name}@${n.version}`;

export function chainsFromGraph(graph: ChainGraph, opts: ChainOptions = {}): PackageChains[] {
  const maxChains = Math.max(1, Math.min(MAX_CHAINS, opts.maxChains ?? MAX_CHAINS));
  const maxWork = opts.maxWork ?? DEFAULT_CHAIN_WORK;
  // Per package label: rendered chains (dedupe across lockfile nodes with the same name@version).
  const byLabel = new Map<string, { node: ChainGraphNode; chains: string[][]; seen: Set<string> }>();
  // Paths accepted per node id (bounds the expansion).
  const accepted = new Map<string, number>();
  // (node id, rendered chain) pairs already expanded.
  const expanded = new Set<string>();
  const sortedChildren = new Map<string, string[]>();
  const childrenOf = (id: string): string[] => {
    let c = sortedChildren.get(id);
    if (!c) {
      const n = graph.nodes.get(id);
      c = n ? [...n.children].filter((k) => graph.nodes.has(k)).sort(cmp) : [];
      sortedChildren.set(id, c);
    }
    return c;
  };

  const roots = [...new Set(graph.importers.flatMap((i) => i.deps.map((d) => d.node)))].filter((k) => graph.nodes.has(k)).sort(cmp);
  // A path is a list of node ids from a root down to the node itself.
  let frontier: string[][] = [];
  for (const r of roots) {
    accepted.set(r, 1);
    frontier.push([r]);
  }
  let work = 0;
  outer: while (frontier.length) {
    const next: string[][] = [];
    for (const path of frontier) {
      const tail = path[path.length - 1]!;
      for (const child of childrenOf(tail)) {
        if (++work > maxWork) break outer;
        if (path.includes(child)) continue; // cycle
        const count = accepted.get(child) ?? 0;
        if (count >= maxChains) continue;
        const node = graph.nodes.get(child)!;
        const chain = path.map((id) => label(graph.nodes.get(id)!));
        const key = chain.join('\0');
        let entry = byLabel.get(label(node));
        if (!entry) { entry = { node, chains: [], seen: new Set() }; byLabel.set(label(node), entry); }
        // Equal chains collapse per package label, but every lockfile node is still expanded on its own: two nodes
        // with the same name@version can have different children (pnpm peer variants, per-framework NuGet nodes).
        const nodeKey = `${child}\0${key}`;
        if (expanded.has(nodeKey)) continue;
        expanded.add(nodeKey);
        accepted.set(child, count + 1);
        if (!entry.seen.has(key)) {
          entry.seen.add(key);
          if (entry.chains.length < maxChains) entry.chains.push(chain);
        }
        next.push([...path, child]);
      }
    }
    frontier = next;
  }
  return [...byLabel.values()]
    .map((e) => ({ name: e.node.name, version: e.node.version, chains: e.chains }))
    .sort((a, b) => cmp(a.name, b.name) || cmp(a.version, b.version));
}

/** Chains by "name@version" for lookups. */
export function chainIndex(chains: readonly PackageChains[]): Map<string, string[][]> {
  return new Map(chains.map((c) => [`${c.name}@${c.version}`, c.chains]));
}
