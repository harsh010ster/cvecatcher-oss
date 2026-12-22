import type { HttpClient, Logger } from '@cvecatcher/contracts';
import { isMavenPlaceholder, MAVEN_CENTRAL } from './adapter.js';
import { bodyText } from './upgrade.js';
import { child, children, parseXml, textAt, type XmlElement } from './xml.js';

/**
 * Effective POM WITHOUT running Maven. Reproduces the parts of Maven's model building that decide which
 * versions a project uses:
 *   1. the parent chain (local `relativePath` first, then the repository), inherited <properties>, <dependencyManagement>
 *      and <dependencies>, the child winning on every key;
 *   2. ${...} interpolation with the CHILD's effective properties (dogfood WebGoat: the Spring Boot parent manages
 *      commons-lang3 as ${commons-lang3.version} and the project overrides that property to 3.14.0);
 *   3. <scope>import</scope> BOMs, in declaration order, each interpolated in its OWN context; entries already managed win.
 * Profiles, plugins and settings.xml mirrors are not evaluated (gaps are reported by the caller).
 *
 * Only public coordinates are sent to the repository. POMs are untrusted data: parsed, never executed.
 */

export type Exclusion = [string, string | undefined];

export interface PomDependency {
  /** groupId:artifactId (interpolated). */
  name: string;
  version?: string;
  scope?: string;
  type?: string;
  classifier?: string;
  optional: boolean;
  exclusions: Exclusion[];
}

export interface EffectivePom {
  /** groupId:artifactId */
  name: string;
  version: string | undefined;
  packaging: string;
  properties: Map<string, string>;
  /** dependencyManagement after inheritance and BOM imports, keyed by groupId:artifactId. */
  managed: Map<string, PomDependency>;
  /** Declared + inherited dependencies with versions/scopes/exclusions completed from `managed`. */
  dependencies: PomDependency[];
  /** Parent chain as g:a:v, nearest first. */
  parents: string[];
  /** Imported BOMs as g:a:v, in import order. */
  boms: string[];
  /** <modules> entries (aggregator POMs). */
  modules: string[];
  /** True when a <profile> declares dependencies or dependencyManagement (not evaluated). */
  profileDependencies: boolean;
  gaps: string[];
}

export interface RawDependency {
  groupId: string;
  artifactId: string;
  version?: string;
  scope?: string;
  type?: string;
  classifier?: string;
  optional?: string;
  exclusions: Exclusion[];
}

export interface RawPom {
  groupId?: string;
  artifactId?: string;
  version?: string;
  packaging?: string;
  parent?: { groupId: string; artifactId: string; version: string; relativePath?: string };
  properties: [string, string][];
  managed: RawDependency[];
  dependencies: RawDependency[];
  modules: string[];
  profileDependencies: boolean;
  /** `<repositories><repository><url>` as written (not `<distributionManagement>` / plugin repositories). */
  repositories?: string[];
}

function rawDeps(container: XmlElement | undefined): RawDependency[] {
  return children(child(container, 'dependencies'), 'dependency').flatMap((d) => {
    const groupId = textAt(d, 'groupId'), artifactId = textAt(d, 'artifactId');
    if (!groupId || !artifactId) return [];
    const exclusions = children(child(d, 'exclusions'), 'exclusion')
      .map((e): Exclusion => [textAt(e, 'groupId') ?? '*', ((a) => (a === undefined || a === '*' ? undefined : a))(textAt(e, 'artifactId'))]);
    const out: RawDependency = { groupId, artifactId, exclusions };
    for (const k of ['version', 'scope', 'type', 'classifier', 'optional'] as const) {
      const v = textAt(d, k);
      if (v !== undefined) out[k] = v;
    }
    return [out];
  });
}

/** Parses pom.xml text. Throws on XML without a <project> root. */
export function readRawPom(content: string, label = 'pom.xml'): RawPom {
  const project = child(parseXml(content), 'project');
  if (!project) throw new Error(`maven: ${label} has no <project> root`);
  const p = child(project, 'parent');
  const parent = p && textAt(p, 'groupId') && textAt(p, 'artifactId') && textAt(p, 'version')
    ? { groupId: textAt(p, 'groupId')!, artifactId: textAt(p, 'artifactId')!, version: textAt(p, 'version')!, ...(child(p, 'relativePath') ? { relativePath: child(p, 'relativePath')!.text.trim() } : {}) }
    : undefined;
  const out: RawPom = {
    properties: (child(project, 'properties')?.children ?? []).map((e) => [e.name, e.text.trim()]),
    managed: rawDeps(child(project, 'dependencyManagement')),
    dependencies: rawDeps(project),
    modules: children(child(project, 'modules'), 'module').map((m) => m.text.trim()).filter(Boolean),
    profileDependencies: children(child(project, 'profiles'), 'profile').some((pr) => !!child(pr, 'dependencies') || !!child(pr, 'dependencyManagement')),
  };
  const repositories = children(child(project, 'repositories'), 'repository').map((r) => textAt(r, 'url')?.trim() ?? '').filter(Boolean);
  if (repositories.length) out.repositories = repositories;
  for (const k of ['groupId', 'artifactId', 'version', 'packaging'] as const) {
    const v = textAt(project, k);
    if (v !== undefined) out[k] = v;
  }
  if (parent) out.parent = parent;
  return out;
}

export function interpolate(value: string, props: Map<string, string>): string {
  let out = value;
  for (let depth = 0; depth < 10 && out.includes('${'); depth++) {
    const next = out.replace(/\$\{([^}]+)\}/g, (m, k: string) => props.get(k) ?? m);
    if (next === out) break;
    out = next;
  }
  return out;
}

/** Fetches POMs by coordinates. `undefined` = not found (404). Throws on other failures. */
export interface PomSource {
  fetch(groupId: string, artifactId: string, version: string): Promise<string | undefined>;
}

export interface RepositoryPomSourceOptions {
  http: HttpClient;
  repositoryUrl?: string;
  logger?: Logger;
  timeoutMs?: number;
  /** Retries on 429/5xx/network errors (Maven Central rate-limits; dogfood WebGoat: osv-scanner got a 429). Default 3. */
  retries?: number;
  /** Injected so tests do not wait. */
  sleep?: (ms: number) => Promise<void>;
}

const COORD = /^[A-Za-z0-9_.\-]+$/;

/** Maven repository layout over HttpClient, with an in-memory cache per run (parents and BOMs are shared widely). */
export function repositoryPomSource(o: RepositoryPomSourceOptions): PomSource {
  const repo = (o.repositoryUrl ?? MAVEN_CENTRAL).replace(/\/+$/, '');
  const sleep = o.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const cache = new Map<string, Promise<string | undefined>>();
  return {
    fetch(g, a, v) {
      if (![g, a, v].every((x) => COORD.test(x))) return Promise.reject(new Error(`invalid coordinates ${g}:${a}:${v}`));
      const key = `${g}:${a}:${v}`;
      let p = cache.get(key);
      if (!p) {
        p = (async () => {
          const url = `${repo}/${g.replace(/\./g, '/')}/${a}/${v}/${a}-${v}.pom`;
          const retries = o.retries ?? 3;
          for (let attempt = 0; ; attempt++) {
            let status: number;
            try {
              const res = await o.http.request({ method: 'GET', url, headers: { accept: 'application/xml' }, timeoutMs: o.timeoutMs ?? 30_000 });
              status = res.status;
              if (status === 200) return bodyText(res.body);
              if (status === 404 || status === 410) return undefined;
            } catch (e) {
              if (attempt >= retries) throw e;
              status = 0;
            }
            if ((status !== 429 && status < 500 && status !== 0) || attempt >= retries) throw new Error(`HTTP ${status} for ${key}`);
            o.logger?.debug('maven: retrying POM fetch', { status, attempt });
            await sleep(1000 * 2 ** attempt);
          }
        })();
        cache.set(key, p);
      }
      return p;
    },
  };
}

export interface EffectivePomContext {
  source: PomSource;
  /** Local POMs by repo-relative path (for parent relativePath). */
  local?: Map<string, RawPom>;
  /** Max parent/import depth (cycles and runaway chains). Default 16. */
  maxDepth?: number;
}

const depKey = (name: string) => name;

/** POSIX-normalises a repo-relative path ("a/b/../pom.xml" -> "a/pom.xml"); undefined if it leaves the repo. */
function normalizeRel(p: string): string | undefined {
  const out: string[] = [];
  for (const seg of p.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') { if (!out.length) return undefined; out.pop(); } else out.push(seg);
  }
  return out.join('/');
}

function dirOf(rel: string): string {
  const i = rel.lastIndexOf('/');
  return i < 0 ? '' : rel.slice(0, i);
}

/** Raw groupId:artifactId of a POM (groupId inherited from the parent when absent). */
function rawName(raw: RawPom): string | undefined {
  const g = raw.groupId ?? raw.parent?.groupId;
  return g && raw.artifactId ? `${g}:${raw.artifactId}` : undefined;
}

export class EffectivePomBuilder {
  private readonly remote = new Map<string, Promise<EffectivePom>>();
  private readonly locals = new Map<string, Promise<EffectivePom>>();
  /** Local models being built (a reactor BOM that imports itself, directly or through another module, is a cycle). */
  private readonly building = new Set<string>();
  /** WP-79 (B3): local POMs by raw groupId:artifactId, for reactor parents and BOM imports. */
  private readonly byName = new Map<string, string[]>();
  constructor(private readonly ctx: EffectivePomContext) {
    for (const [rel, raw] of [...(ctx.local ?? new Map<string, RawPom>())].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))) {
      const n = rawName(raw);
      if (n) this.byName.set(n, [...(this.byName.get(n) ?? []), rel]);
    }
  }

  /**
   * WP-79 (B3): the module of this checkout with these coordinates, if any. A reactor module is never looked up in the
   * repository: it is usually an unpublished `${revision}` / SNAPSHOT (CI-friendly versions, flatten-maven-plugin), as
   * apache/dubbo's dubbo-dependencies-bom. Matches on groupId:artifactId; the version must equal the module's effective
   * version, unless either side is still an unresolved `${...}` (then the checkout's module is the one the build uses).
   * A concrete version that differs (a released BOM of an older line) is fetched from the repository as before.
   */
  private async localModule(g: string, a: string, v: string, depth: number): Promise<{ relPath: string; raw: RawPom } | undefined> {
    if (depth >= (this.ctx.maxDepth ?? 16)) return undefined;
    for (const rel of this.byName.get(`${g}:${a}`) ?? []) {
      const raw = this.ctx.local!.get(rel)!;
      if (this.building.has(rel)) continue;
      if (v.includes('${')) return { relPath: rel, raw };
      const own = (await this.localModel(rel, raw, depth + 1)).version;
      if (own === undefined || own === v || own.includes('${')) return { relPath: rel, raw };
    }
    return undefined;
  }

  private localModel(relPath: string, raw: RawPom, depth: number): Promise<EffectivePom> {
    let p = this.locals.get(relPath);
    if (!p) {
      this.building.add(relPath);
      p = this.build(raw, relPath, depth).finally(() => this.building.delete(relPath));
      this.locals.set(relPath, p);
    }
    return p;
  }

  /** Effective model of a POM fetched from the repository (cached by coordinates). */
  forCoordinates(g: string, a: string, v: string, depth = 0): Promise<EffectivePom> {
    const key = `${g}:${a}:${v}`;
    let p = this.remote.get(key);
    if (!p) {
      p = (async () => {
        const text = await this.ctx.source.fetch(g, a, v);
        if (text === undefined) throw new Error(`${key} not found in the repository`);
        return this.build(readRawPom(text, key), undefined, depth);
      })();
      this.remote.set(key, p);
    }
    return p;
  }

  /** Effective model of a local POM (repo-relative path, for relativePath parent lookups). */
  forLocal(relPath: string, raw: RawPom): Promise<EffectivePom> {
    return this.ctx.local?.get(relPath) === raw ? this.localModel(relPath, raw, 0) : this.build(raw, relPath, 0);
  }

  private async parentOf(raw: RawPom, relPath: string | undefined, depth: number, gaps: string[]): Promise<{ raw: RawPom; relPath?: string } | undefined> {
    const p = raw.parent;
    if (!p) return undefined;
    if (relPath !== undefined && this.ctx.local) {
      const rp = p.relativePath === undefined ? '../pom.xml' : p.relativePath;
      if (rp !== '') {
        const target = normalizeRel(`${dirOf(relPath)}/${rp.endsWith('.xml') ? rp : `${rp}/pom.xml`}`);
        const local = target !== undefined ? this.ctx.local.get(target) : undefined;
        if (local && (local.groupId ?? local.parent?.groupId) === p.groupId && local.artifactId === p.artifactId) return { raw: local, relPath: target! };
      }
    }
    if (depth >= (this.ctx.maxDepth ?? 16)) { gaps.push(`parent chain too deep at ${p.groupId}:${p.artifactId}:${p.version}`); return undefined; }
    // B3: a parent that is a module of this checkout but not at relativePath (e.g. relativePath "" or a moved module).
    const reactor = this.ctx.local ? await this.localModule(p.groupId, p.artifactId, p.version, depth) : undefined;
    if (reactor) return reactor;
    if (isMavenPlaceholder(p.version)) { gaps.push(`parent ${p.groupId}:${p.artifactId} has an unresolvable version ${p.version}`); return undefined; }
    try {
      const text = await this.ctx.source.fetch(p.groupId, p.artifactId, p.version);
      if (text === undefined) { gaps.push(`parent POM ${p.groupId}:${p.artifactId}:${p.version} not found`); return undefined; }
      return { raw: readRawPom(text, `${p.groupId}:${p.artifactId}:${p.version}`) };
    } catch (e) {
      gaps.push(`parent POM ${p.groupId}:${p.artifactId}:${p.version} could not be read (${e instanceof Error ? e.message : 'error'})`);
      return undefined;
    }
  }

  private async build(leaf: RawPom, relPath: string | undefined, depth: number): Promise<EffectivePom> {
    const gaps: string[] = [];
    // 1. Parent chain, nearest first.
    const chain: RawPom[] = [leaf];
    const parents: string[] = [];
    let cur: { raw: RawPom; relPath?: string } = { raw: leaf, ...(relPath !== undefined ? { relPath } : {}) };
    for (let d = depth; ; d++) {
      const next = await this.parentOf(cur.raw, cur.relPath, d + 1, gaps);
      if (!next) break;
      const p = cur.raw.parent!;
      parents.push(`${p.groupId}:${p.artifactId}:${p.version}`);
      if (chain.includes(next.raw) || parents.length > (this.ctx.maxDepth ?? 16)) { gaps.push('cyclic parent chain'); break; }
      chain.push(next.raw);
      cur = next;
    }

    // 2. Properties: root-most first, child overrides; then the project.* model values of the leaf.
    const props = new Map<string, string>();
    for (const r of [...chain].reverse()) for (const [k, v] of r.properties) props.set(k, v);
    const groupId = leaf.groupId ?? leaf.parent?.groupId;
    const version = leaf.version ?? leaf.parent?.version;
    const builtins: [string, string | undefined][] = [
      ['project.groupId', groupId], ['project.artifactId', leaf.artifactId], ['project.version', version],
      ['project.parent.groupId', leaf.parent?.groupId], ['project.parent.artifactId', leaf.parent?.artifactId], ['project.parent.version', leaf.parent?.version],
      ['project.packaging', leaf.packaging ?? 'jar'],
    ];
    for (const [k, v] of builtins) if (v !== undefined) { props.set(k, v); props.set(k.replace(/^project\./, 'pom.'), v); }
    for (const k of ['groupId', 'artifactId', 'version'] as const) { const v = props.get(`project.${k}`); if (v !== undefined && !props.has(k)) props.set(k, v); }

    const resolve = (d: RawDependency): PomDependency => {
      const out: PomDependency = {
        name: `${interpolate(d.groupId, props)}:${interpolate(d.artifactId, props)}`,
        optional: interpolate(d.optional ?? 'false', props).trim() === 'true',
        exclusions: d.exclusions.map(([g, a]) => [interpolate(g, props), a === undefined ? undefined : interpolate(a, props)]),
      };
      if (d.version !== undefined) out.version = interpolate(d.version, props);
      if (d.scope !== undefined) out.scope = interpolate(d.scope, props);
      if (d.type !== undefined) out.type = interpolate(d.type, props);
      if (d.classifier !== undefined) out.classifier = interpolate(d.classifier, props);
      return out;
    };

    // 3. dependencyManagement and dependencies: child first, first key wins.
    const managed = new Map<string, PomDependency>();
    const imports: PomDependency[] = [];
    for (const r of chain) {
      for (const m of r.managed.map(resolve)) {
        if (m.scope === 'import') { if (!imports.some((i) => i.name === m.name)) imports.push(m); continue; }
        if (!managed.has(depKey(m.name))) managed.set(depKey(m.name), m);
      }
    }
    const boms: string[] = [];
    for (const imp of imports) {
      const [g, a] = imp.name.split(':') as [string, string];
      if (depth >= (this.ctx.maxDepth ?? 16)) { gaps.push(`BOM import chain too deep at ${imp.name}`); continue; }
      // B3: a BOM that is a module of this checkout is read from the checkout, never from the repository.
      const reactor = this.ctx.local && imp.version !== undefined ? await this.localModule(g, a, imp.version, depth + 1) : undefined;
      if (!reactor && (!imp.version || isMavenPlaceholder(imp.version) || /^[[(]/.test(imp.version))) { gaps.push(`BOM ${imp.name} has no resolvable version (${imp.version ?? 'none'})`); continue; }
      try {
        const bom = reactor ? await this.localModel(reactor.relPath, reactor.raw, depth + 1) : await this.forCoordinates(g, a, imp.version!, depth + 1);
        boms.push(`${imp.name}:${imp.version}`, ...bom.boms);
        gaps.push(...bom.gaps.map((x) => `via BOM ${imp.name}:${imp.version}: ${x}`));
        for (const [k, m] of bom.managed) if (!managed.has(k)) managed.set(k, m);
      } catch (e) {
        gaps.push(`BOM ${imp.name}:${imp.version} could not be read (${e instanceof Error ? e.message : 'error'})`);
      }
    }

    const deps: PomDependency[] = [];
    const seen = new Set<string>();
    for (const r of chain) {
      for (const d of r.dependencies.map(resolve)) {
        const k = `${d.name}:${d.type ?? 'jar'}:${d.classifier ?? ''}`;
        if (seen.has(k)) continue;
        seen.add(k);
        const m = managed.get(depKey(d.name));
        if (m) {
          if (d.version === undefined && m.version !== undefined) d.version = m.version;
          if (d.scope === undefined && m.scope !== undefined) d.scope = m.scope;
          for (const x of m.exclusions) if (!d.exclusions.some((y) => y[0] === x[0] && y[1] === x[1])) d.exclusions.push(x);
        }
        deps.push(d);
      }
    }
    return {
      name: `${groupId ?? '?'}:${leaf.artifactId ?? '?'}`,
      version,
      packaging: leaf.packaging ?? 'jar',
      properties: props,
      managed,
      dependencies: deps,
      parents,
      boms,
      modules: leaf.modules,
      profileDependencies: leaf.profileDependencies,
      gaps,
    };
  }
}
