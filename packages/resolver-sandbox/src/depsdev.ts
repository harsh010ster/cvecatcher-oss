/**
 * WP-131 cheap tier: deps.dev dependency graphs for PINNED direct dependencies (PyPI `==`, Maven literal versions).
 * Runs no repository code and sends only public package coordinates to api.deps.dev, through the injected HttpClient
 * (pass the shared registry cache, platform-core createRegistryCache, so every tenant shares the answers). Results are
 * labelled 'estimated': deps.dev resolves each dependency on its own, not the whole build together.
 */
import type { HttpClient, TenantContext } from '@cvecatcher/contracts';
import { introducedByChains, normalisePypiName, purlOf } from './output.js';
import { isDevelopmentUnit } from './plan.js';
import { selectInputs } from './inputs.js';
import type { DependencyEstimator, DependencyFile, ResolutionUnit, ResolvedPackage, UnitOutcome } from './types.js';

export interface DepsDevEstimatorOptions {
  http: HttpClient;
  /** Default https://api.deps.dev/v3 */
  base?: string;
  /** At most this many pinned direct dependencies are looked up per unit. Default 300. */
  maxDirect?: number;
  concurrency?: number;
  timeoutMs?: number;
}

interface Pin {
  name: string;
  version: string;
  manifestPath: string;
}

// ------------------------------------------------------------------ pins

const PIP_PIN = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9._+!-]*)\s*(?:;.*)?$/;

/** `name==version` lines of a requirements file, following `-r` includes inside the given files (depth 5). */
export function pipPins(manifest: string, files: ReadonlyMap<string, string>, depth = 0, seen = new Set<string>()): Pin[] {
  if (depth > 5 || seen.has(manifest)) return [];
  seen.add(manifest);
  const content = files.get(manifest);
  if (content === undefined) return [];
  if (manifest.endsWith('pyproject.toml')) return pyprojectPins(manifest, content);
  const dir = manifest.includes('/') ? manifest.slice(0, manifest.lastIndexOf('/') + 1) : '';
  const out: Pin[] = [];
  for (const raw of content.replace(/\\\r?\n/g, ' ').split(/\r?\n/)) {
    const line = raw.replace(/(^|\s)#.*$/, '').replace(/\s--hash=\S+/g, '').trim();
    if (!line) continue;
    const inc = /^(?:-r|--requirement)\s*=?\s*(\S+)$/.exec(line);
    if (inc) {
      out.push(...pipPins(normalisePath(dir + (inc[1] ?? '')), files, depth + 1, seen));
      continue;
    }
    if (line.startsWith('-')) continue;
    const m = PIP_PIN.exec(line);
    if (m) out.push({ name: normalisePypiName(m[1] ?? ''), version: m[2] ?? '', manifestPath: manifest });
  }
  return out;
}

function normalisePath(p: string): string {
  const parts: string[] = [];
  for (const s of p.split('/')) {
    if (s === '..') parts.pop();
    else if (s && s !== '.') parts.push(s);
  }
  return parts.join('/');
}

/** Exact pins in `[project] dependencies = [...]` (PEP 621). */
export function pyprojectPins(manifest: string, content: string): Pin[] {
  const m = /^\s*dependencies\s*=\s*\[([\s\S]*?)\]/m.exec(content);
  if (!m) return [];
  const out: Pin[] = [];
  for (const q of (m[1] ?? '').matchAll(/["']([^"']+)["']/g)) {
    const p = PIP_PIN.exec((q[1] ?? '').trim());
    if (p) out.push({ name: normalisePypiName(p[1] ?? ''), version: p[2] ?? '', manifestPath: manifest });
  }
  return out;
}

const tag = (xml: string, name: string) => new RegExp(`<${name}>\\s*([^<]*?)\\s*</${name}>`).exec(xml)?.[1];

/** Direct dependencies with literal (or same-POM property) versions, outside dependencyManagement/build; no test scope. */
export function mavenPins(path: string, pom: string): Pin[] {
  const props = new Map<string, string>();
  const propsBlock = /<properties>([\s\S]*?)<\/properties>/.exec(pom)?.[1] ?? '';
  for (const m of propsBlock.matchAll(/<([A-Za-z0-9_.-]+)>\s*([^<]*?)\s*<\/\1>/g)) props.set(m[1] ?? '', m[2] ?? '');
  const body = pom
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g, '')
    .replace(/<build>[\s\S]*?<\/build>/g, '')
    .replace(/<profiles>[\s\S]*?<\/profiles>/g, '')
    .replace(/<parent>[\s\S]*?<\/parent>/g, '');
  const out: Pin[] = [];
  for (const d of body.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const x = d[1] ?? '';
    const g = tag(x, 'groupId');
    const a = tag(x, 'artifactId');
    let v = tag(x, 'version');
    const scope = tag(x, 'scope');
    if (!g || !a || !v || scope === 'test' || scope === 'import') continue;
    v = v.replace(/^\$\{([^}]+)\}$/, (all, k: string) => props.get(k) ?? all);
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(v) || /[${}]/.test(g + a)) continue;
    out.push({ name: `${g}:${a}`, version: v, manifestPath: path });
  }
  return out;
}

/** Numeric-aware version order ("highest wins" when two direct graphs disagree). */
export function compareVersions(a: string, b: string): number {
  const pa = a.split(/[.+-]/);
  const pb = b.split(/[.+-]/);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? '';
    const y = pb[i] ?? '';
    const nx = /^\d+$/.test(x) ? Number(x) : NaN;
    const ny = /^\d+$/.test(y) ? Number(y) : NaN;
    if (!Number.isNaN(nx) && !Number.isNaN(ny)) {
      if (nx !== ny) return nx - ny;
    } else if (x !== y) return x === '' ? -1 : y === '' ? 1 : x < y ? -1 : 1;
  }
  return 0;
}

// ------------------------------------------------------------------ estimator

interface DepsDevGraph {
  nodes?: { versionKey?: { system?: string; name?: string; version?: string }; relation?: string }[];
  edges?: { fromNode?: number; toNode?: number }[];
}

export class DepsDevEstimator implements DependencyEstimator {
  readonly key = 'deps.dev';
  constructor(private readonly o: DepsDevEstimatorOptions) {}

  async estimate(ctx: TenantContext, unit: ResolutionUnit, files: readonly DependencyFile[]): Promise<UnitOutcome> {
    const fail = (reason: 'no-pinned-direct' | 'estimate-failed' | 'disabled' | 'input-too-large', detail: string): UnitOutcome => ({ unit, status: 'failed', reason, detail });
    if (unit.tool === 'gradle') return fail('disabled', 'no estimate for Gradle builds (the static Gradle resolver covers them)');
    const sel = selectInputs(unit, files);
    if (!sel.ok) return fail('input-too-large', sel.detail);
    const byPath = new Map(sel.files.map((f) => [f.path, f.content]));
    const pins = unit.tool === 'pip' ? pipPins(unit.manifest, byPath) : sel.files.filter((f) => f.path.endsWith('pom.xml')).flatMap((f) => mavenPins(f.path, f.content));
    const unique = [...new Map(pins.map((p) => [`${p.name}@${p.version}`, p])).values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : compareVersions(a.version, b.version)));
    if (unique.length === 0) return fail('no-pinned-direct', 'no direct dependency has an exact version, so there is nothing to estimate from');
    const limited = unique.slice(0, this.o.maxDirect ?? 300);
    const ecosystem: 'pypi' | 'maven' = unit.tool === 'pip' ? 'pypi' : 'maven';
    const system = ecosystem === 'pypi' ? 'pypi' : 'maven';
    const base = (this.o.base ?? 'https://api.deps.dev/v3').replace(/\/+$/, '');

    const graphs: { pin: Pin; graph: DepsDevGraph | null }[] = [];
    let next = 0;
    const worker = async () => {
      while (next < limited.length) {
        const pin = limited[next++] as Pin;
        const url = `${base}/systems/${system}/packages/${encodeURIComponent(pin.name)}/versions/${encodeURIComponent(pin.version)}:dependencies`;
        try {
          const res = await this.o.http.request({ method: 'GET', url, timeoutMs: this.o.timeoutMs ?? 20_000 });
          graphs.push({ pin, graph: res.status === 200 ? (JSON.parse(Buffer.from(res.body).toString('utf8')) as DepsDevGraph) : null });
        } catch {
          graphs.push({ pin, graph: null });
        }
      }
    };
    await Promise.all(Array.from({ length: Math.min(this.o.concurrency ?? 8, limited.length) }, worker));
    graphs.sort((a, b) => (a.pin.name < b.pin.name ? -1 : a.pin.name > b.pin.name ? 1 : compareVersions(a.pin.version, b.pin.version)));

    const dev = isDevelopmentUnit(unit);
    // name -> chosen version (highest across graphs; a direct pin always wins over a transitive one)
    const chosen = new Map<string, { version: string; direct: boolean; manifestPath: string }>();
    const nameEdges: [string, string][] = [];
    let missing = 0;
    for (const { pin, graph } of graphs) {
      const direct = chosen.get(pin.name);
      if (!direct?.direct || compareVersions(pin.version, direct.version) > 0) chosen.set(pin.name, { version: pin.version, direct: true, manifestPath: pin.manifestPath });
      if (!graph?.nodes) {
        missing++;
        continue;
      }
      const names = graph.nodes.map((n) => (ecosystem === 'pypi' ? normalisePypiName(n.versionKey?.name ?? '') : n.versionKey?.name ?? ''));
      graph.nodes.forEach((n, i) => {
        const name = names[i] ?? '';
        const version = n.versionKey?.version ?? '';
        if (!name || !version || n.relation === 'SELF') return;
        const prev = chosen.get(name);
        if (!prev || (!prev.direct && compareVersions(version, prev.version) > 0)) chosen.set(name, { version, direct: false, manifestPath: pin.manifestPath });
      });
      for (const e of graph.edges ?? []) {
        const from = names[e.fromNode ?? -1];
        const to = names[e.toNode ?? -1];
        if (from && to && from !== to) nameEdges.push([from, to]);
      }
    }
    if (missing === graphs.length) return fail('estimate-failed', `deps.dev returned no dependency graph for any of ${graphs.length} pinned dependencies`);

    const nodes = new Map<string, { pkg: ResolvedPackage }>();
    const purlByName = new Map<string, string>();
    for (const [name, c] of chosen) {
      const purl = purlOf(ecosystem, name, c.version);
      purlByName.set(name, purl);
      nodes.set(purl, { pkg: { ecosystem, name, version: c.version, purl, direct: c.direct, scope: dev ? 'development' : 'runtime', manifestPath: c.manifestPath } });
    }
    const edges = new Map<string, Set<string>>();
    for (const [f, t] of nameEdges) {
      const fp = purlByName.get(f);
      const tp = purlByName.get(t);
      if (!fp || !tp) continue;
      let s = edges.get(fp);
      if (!s) edges.set(fp, (s = new Set()));
      s.add(tp);
    }
    const chains = introducedByChains(nodes, edges);
    const packages = [...nodes.values()]
      .map(({ pkg }) => {
        const ch = chains.get(pkg.purl);
        return !pkg.direct && ch?.length ? { ...pkg, introducedBy: ch } : pkg;
      })
      .sort((a, b) => (a.purl < b.purl ? -1 : a.purl > b.purl ? 1 : 0));
    const notes: string[] = [];
    if (missing) notes.push(`deps.dev had no graph for ${missing} of ${graphs.length} pinned dependencies`);
    if (unique.length > limited.length) notes.push(`only the first ${limited.length} of ${unique.length} pinned dependencies were looked up`);
    ctx.logger.child({ component: 'resolver-estimate', tool: unit.tool }).info('estimated dependency graph', { direct: limited.length, packages: packages.length, missing });
    return { unit, status: 'resolved', label: 'estimated', tool: 'deps.dev v3', packages, notes };
  }
}
