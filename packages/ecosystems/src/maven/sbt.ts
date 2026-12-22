import type { HttpClient, Logger } from '@cvecatcher/contracts';
import { MAVEN_CENTRAL } from './adapter.js';
import type { GradleDependency } from './gradle-build.js';
import { EffectivePomBuilder, repositoryPomSource, type PomSource } from './pom-model.js';
import { resolveMavenGraph, type MavenGraphDeps, type MavenGraphResult, type ResolvedMavenPackage } from './resolve.js';

/**
 * Static sbt inventory. sbt build definitions (build.sbt, project/*.scala, project/*.sbt) are Scala code, and
 * running sbt compiles and executes them, so we never do. Instead a tolerant tokenizer plus a tiny evaluator for the
 * expression shapes builds use to declare dependencies:
 *
 *   "g" % "a" % "v"   "g" %% "a" % "v" % Test   ("g" % s"a-$x" % v).classifier(...).exclude("g", "a")
 *   val x = "1.2.3"   object chess { val version = "..."; val core = org %% "scalachess" % version }
 *   Seq(a, b) ++ x.bundle   a :: List("x", "y").map(e => "g" % s"p-$e" % v)
 *   libraryDependencies ++= ...   dependencyOverrides += ...   resolvers += "name".at("url")
 *
 * Anything that would need evaluation (if/else on the OS, sys.props, BuildInfo constants of plugins) becomes a gap
 * naming the symbol, never a guess (one labelled heuristic: see `pluginVersionHeuristic`). Every declared coordinate is
 * reported as reachable (lila references every declared value); declared-but-unused values are an over-approximation.
 *
 * Resolution reuses resolveMavenGraph (coursier, which sbt uses, is highest-wins like Gradle). `dependencyOverrides`
 * force a version (also lower) and sbt forces the Scala library to `scalaVersion`; both are applied on top.
 * Artifacts deps.dev does not know (jitpack, Clojars, other declared PUBLIC resolvers) are read from their POMs
 * through `withRepositoryFallback`.
 */

// ---------------------------------------------------------------- repositories (shared with deps-edn.ts)

/** Public Maven repositories that coordinates may be sent to. Anything else (S3, internal Nexus, credentials) is a gap. */
export const PUBLIC_REPOSITORY_HOSTS: readonly string[] = [
  'repo1.maven.org', 'repo.maven.apache.org', 'maven-central.storage-download.googleapis.com',
  'repo.clojars.org', 'clojars.org', 'jitpack.io', 'raw.githubusercontent.com', 'repo.scala-sbt.org', 'oss.sonatype.org',
  's01.oss.sonatype.org', 'central.sonatype.com', 'build.shibboleth.net', 'repo.typesafe.com', 'packages.confluent.io',
  'maven.google.com', 'dl.google.com', 'repository.apache.org',
];

export const CLOJARS = 'https://repo.clojars.org';

/** Normalised https URL of a public repository, or undefined (not https, credentials, private/unknown host). */
export function publicRepositoryUrl(url: string, extraHosts: readonly string[] = []): string | undefined {
  let u: URL;
  try { u = new URL(url); } catch { return undefined; }
  if (u.protocol !== 'https:' || u.username || u.password || u.search || u.hash) return undefined;
  const host = u.hostname.toLowerCase();
  if (![...PUBLIC_REPOSITORY_HOSTS, ...extraHosts].includes(host)) return undefined;
  return `${u.origin}${u.pathname}`.replace(/\/+$/, '');
}

/** Tries each repository in order; the first that has the POM wins. Records where each artifact was found. */
export function multiRepositoryPomSource(o: { http: HttpClient; repositories: string[]; logger?: Logger; timeoutMs?: number; sleep?: (ms: number) => Promise<void> }): PomSource & { originOf(g: string, a: string, v: string): string | undefined } {
  const sources = o.repositories.map((r) => ({
    url: r,
    src: repositoryPomSource({ http: o.http, repositoryUrl: r, ...(o.logger ? { logger: o.logger } : {}), ...(o.timeoutMs ? { timeoutMs: o.timeoutMs } : {}), ...(o.sleep ? { sleep: o.sleep } : {}), retries: 2 }),
  }));
  const origin = new Map<string, string>();
  return {
    async fetch(g, a, v) {
      let lastError: unknown;
      for (const s of sources) {
        try {
          const text = await s.src.fetch(g, a, v);
          if (text !== undefined) { origin.set(`${g}:${a}:${v}`, s.url); return text; }
        } catch (e) { lastError = e; }
      }
      if (lastError) throw lastError instanceof Error ? lastError : new Error('repository error');
      return undefined;
    },
    originOf: (g, a, v) => origin.get(`${g}:${a}:${v}`),
  };
}

export interface RepositoryFallback {
  /** HttpClient to hand to resolveMavenGraph: deps.dev, with POM-derived answers where deps.dev has no data. */
  http: HttpClient;
  /** Repository an artifact was read from when it was NOT served by deps.dev (e.g. https://repo.clojars.org). */
  originOf(name: string, version: string): string | undefined;
}

const REQUIREMENTS = /\/systems\/maven\/packages\/([^/]+)\/versions\/([^/:]+):(requirements|dependencies)$/;

/**
 * Wraps the HttpClient used by resolveMavenGraph. deps.dev knows Maven Central only (no Clojars, jitpack, ...). When it
 * answers 404 for an artifact's `:requirements`, the effective POM is read from the repositories instead (Central first,
 * then the build's declared public repositories) and returned in deps.dev's response shape, so resolve.ts is reused
 * unchanged. `:dependencies` 404s pass through (resolveMavenGraph then walks requirements). GETs are cached per run.
 */
export function withRepositoryFallback(o: {
  http: HttpClient; repositories: string[]; depsDevBase?: string; logger?: Logger; timeoutMs?: number; sleep?: (ms: number) => Promise<void>;
  /** Default true: never use deps.dev's `:dependencies` graph (it keeps provided edges); walk `:requirements` instead. */
  requirementsOnly?: boolean;
}): RepositoryFallback {
  const depsDev = (o.depsDevBase ?? 'https://api.deps.dev/v3').replace(/\/+$/, '');
  const poms = multiRepositoryPomSource(o);
  const builder = new EffectivePomBuilder({ source: poms });
  const cache = new Map<string, ReturnType<HttpClient['request']>>();
  const fromPom = new Set<string>();
  const json = (status: number, body: unknown) => ({ status, headers: { 'content-type': 'application/json' }, body: new TextEncoder().encode(JSON.stringify(body)) });
  const http: HttpClient = {
    request(req) {
      if (req.method !== 'GET') return o.http.request(req);
      let p = cache.get(req.url);
      if (!p) {
        p = (async () => {
          // deps.dev's resolved graph keeps `provided` edges (dogfood lila: play-json_3 -> scala3-compiler_3 -> jline, not on
          // sbt's classpath). Answering 404 makes resolveMavenGraph walk per-version `:requirements`, which drop
          // test/provided/optional dependencies the way Maven/coursier do.
          if (o.requirementsOnly !== false && req.url.startsWith(depsDev) && req.url.endsWith(':dependencies')) return json(404, { error: 'graph not used' });
          const res = await o.http.request(req);
          const m = req.url.startsWith(depsDev) ? REQUIREMENTS.exec(req.url.slice(depsDev.length)) : null;
          if (!m || m[3] !== 'requirements' || res.status !== 404) return res;
          const name = decodeURIComponent(m[1]!), version = decodeURIComponent(m[2]!);
          const [g, a] = name.split(':') as [string, string];
          let model;
          try { model = await builder.forCoordinates(g, a, version); } catch { return res; }
          fromPom.add(`${name}@${version}`);
          const dependencies = model.dependencies.map((d) => {
            const ok = d.version !== undefined && !d.version.includes('${') && !/^[[(]/.test(d.version);
            return {
              name: d.name, resolvedName: d.name, ...(ok ? { resolvedVersion: d.version } : {}),
              scope: d.scope ?? 'compile', optional: d.optional ? 'true' : 'false', type: d.type ?? 'jar',
              exclusions: d.exclusions.map(([eg, ea]) => `${eg}:${ea ?? '*'}`),
            };
          });
          return json(200, { maven: { dependencies } });
        })();
        cache.set(req.url, p);
      }
      return p;
    },
  };
  return {
    http,
    originOf(name, version) {
      // Only artifacts deps.dev had no data for were read from a repository; Central is the purl default.
      if (!fromPom.has(`${name}@${version}`)) return undefined;
      const [g, a] = name.split(':') as [string, string];
      const where = poms.originOf(g, a, version);
      return where === undefined || where === o.repositories[0] ? undefined : where;
    },
  };
}

/** Forces versions after highest-wins resolution (sbt dependencyOverrides, tools.deps top-level pins / :override-deps). */
export function applyForcedVersions(res: MavenGraphResult, forced: ReadonlyMap<string, string>): MavenGraphResult {
  const packages: ResolvedMavenPackage[] = res.packages.map((p) => {
    const v = forced.get(p.name);
    return v !== undefined && v !== p.version ? { ...p, version: v } : p;
  });
  return { packages, gaps: res.gaps };
}

// ---------------------------------------------------------------- tokenizer

type TokKind = 'str' | 'istr' | 'id' | 'num' | 'op' | 'punct';
interface Tok { k: TokKind; v: string; line: number; col: number; first: boolean }

const OP_CHARS = new Set('+-*/%<>=!&|^~:?#@\\');

function tokenize(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0, line = 1, lineStart = 0, lastLine = 0;
  const push = (k: TokKind, v: string, start: number) => {
    out.push({ k, v, line, col: start - lineStart, first: line !== lastLine });
    lastLine = line;
  };
  const n = src.length;
  while (i < n) {
    const c = src[i]!;
    if (c === '\n') { line++; i++; lineStart = i; continue; }
    if (c === ' ' || c === '\t' || c === '\r') { i++; continue; }
    if (c === '/' && src[i + 1] === '/') { while (i < n && src[i] !== '\n') i++; continue; }
    if (c === '/' && src[i + 1] === '*') {
      let depth = 1; i += 2;
      while (i < n && depth > 0) {
        if (src[i] === '\n') { line++; lineStart = i + 1; }
        if (src[i] === '/' && src[i + 1] === '*') { depth++; i += 2; } else if (src[i] === '*' && src[i + 1] === '/') { depth--; i += 2; } else i++;
      }
      continue;
    }
    const start = i;
    // interpolated / plain strings (incl. triple-quoted)
    const interp = /[A-Za-z]/.test(c) && /^(s|f|raw)"/.test(src.slice(i, i + 4));
    if (c === '"' || interp) {
      const prefixLen = interp ? src.indexOf('"', i) - i : 0;
      i += prefixLen;
      const triple = src.startsWith('"""', i);
      i += triple ? 3 : 1;
      let s = '';
      while (i < n) {
        if (triple ? src.startsWith('"""', i) : src[i] === '"') break;
        if (!triple && src[i] === '\\' && i + 1 < n) { const e = src[i + 1]!; s += e === 'n' ? '\n' : e === 't' ? '\t' : e; i += 2; continue; }
        if (src[i] === '\n') { if (!triple) break; line++; lineStart = i + 1; }
        s += src[i]; i++;
      }
      i += triple ? 3 : 1;
      push(interp ? 'istr' : 'str', s, start);
      continue;
    }
    if (c === '\'') {
      // char literal 'x' / '\n'; anything else (old Scala symbols) is skipped as one token
      const m = /^'(\\.|[^'\\\n])'/.exec(src.slice(i, i + 4));
      i += m ? m[0].length : 1;
      continue;
    }
    if (c === '`') { const j = src.indexOf('`', i + 1); const end = j < 0 ? n : j; push('id', src.slice(i + 1, end), start); i = end + 1; continue; }
    if (/[A-Za-z_$]/.test(c)) { let j = i + 1; while (j < n && /[\w$]/.test(src[j]!)) j++; push('id', src.slice(i, j), start); i = j; continue; }
    if (/[0-9]/.test(c)) { let j = i + 1; while (j < n && /[\w.]/.test(src[j]!) && !(src[j] === '.' && !/[0-9]/.test(src[j + 1] ?? ''))) j++; push('num', src.slice(i, j), start); i = j; continue; }
    if ('(){}[],;.'.includes(c)) { push('punct', c, start); i++; continue; }
    if (OP_CHARS.has(c)) { let j = i + 1; while (j < n && OP_CHARS.has(src[j]!)) j++; push('op', src.slice(i, j), start); i = j; continue; }
    i++;
  }
  return out;
}

// ---------------------------------------------------------------- values

type Cross = 'none' | 'binary' | 'full' | 'platform' | 'for3Use2_13' | 'for2_13Use3';
interface ModV {
  k: 'mod'; org: V; name: V; cross: Cross; version?: V; config?: string; classifier?: boolean;
  /** File the coordinate is written in (attribution: where an upgrade is edited). */
  src?: string;
  excludes: [string, string | undefined][];
}
type V =
  | { k: 'str'; v: string }
  | ModV
  | { k: 'list'; items: V[] }
  | { k: 'config'; name: string }
  | { k: 'crossv'; mode: Cross }
  | { k: 'resolver'; url: string }
  | { k: 'unknown'; why: string; param?: boolean; buildInfo?: string };

const unknown = (why: string, extra: { param?: boolean; buildInfo?: string } = {}): V => ({ k: 'unknown', why, ...extra });

const CONFIGS: Record<string, string> = { Test: 'test', Compile: 'compile', Runtime: 'runtime', Provided: 'provided', IntegrationTest: 'it', Optional: 'optional', CompileInternal: 'compile', TestInternal: 'test' };
const CROSS: Record<string, Cross> = { binary: 'binary', full: 'full', disabled: 'none', for3Use2_13: 'for3Use2_13', for2_13Use3: 'for2_13Use3', constant: 'none', patch: 'full' };
const WELL_KNOWN_RESOLVERS: Record<string, string> = {
  mavenCentral: MAVEN_CENTRAL, DefaultMavenRepository: MAVEN_CENTRAL, jcenterRepo: 'https://jcenter.bintray.com',
  sonatypeOssReleases: 'https://oss.sonatype.org/content/repositories/releases',
  sonatypeCentralSnapshots: 'https://central.sonatype.com/repository/maven-snapshots',
  sonatypeOssSnapshots: 'https://oss.sonatype.org/content/repositories/snapshots',
  typesafeReleases: 'https://repo.typesafe.com/typesafe/releases',
};

// Scala operator precedence by first character (higher binds tighter); identifiers (`at`) are lowest.
function precOf(op: string): number {
  const c = op[0]!;
  if (/[A-Za-z]/.test(c)) return 1;
  if (op.endsWith('=') && !['<=', '>=', '!=', '=='].includes(op)) return 0; // assignment-like (:=, +=, ++=)
  if (c === '|') return 2;
  if (c === '^') return 3;
  if (c === '&') return 4;
  if (c === '=' || c === '!') return 5;
  if (c === '<' || c === '>') return 6;
  if (c === ':') return 7;
  if (c === '+' || c === '-') return 8;
  if (c === '*' || c === '/' || c === '%') return 9;
  return 10;
}

// ---------------------------------------------------------------- scopes and definitions

interface Def { qname: string; file: number; scope: string[]; params?: string[]; rhs: number; nameTok: number }
interface FileToks { relPath: string; toks: Tok[]; scopeAt: string[][]; imports: Map<string, string> }

function scopesOf(toks: Tok[]): string[][] {
  const path: string[][] = toks.map(() => []);
  const stack: { name: string; end: (i: number) => boolean }[] = [];
  let depth = 0;
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i]!;
    while (stack.length && stack[stack.length - 1]!.end(i)) stack.pop();
    if (t.k === 'punct' && (t.v === '{' || t.v === '(' || t.v === '[')) depth++;
    if (t.k === 'punct' && (t.v === '}' || t.v === ')' || t.v === ']')) depth--;
    path[i] = stack.map((s) => s.name);
    if (t.k === 'id' && t.v === 'object' && toks[i + 1]?.k === 'id') {
      const name = toks[i + 1]!.v;
      const objCol = toks.slice(0, i + 1).reverse().find((x) => x.first && x.line === t.line)?.col ?? t.col;
      // find the body opener: `{` or `:` before the end of the header (skip `extends X with Y`)
      let j = i + 2;
      while (j < toks.length && !(toks[j]!.k === 'punct' && toks[j]!.v === '{') && !(toks[j]!.k === 'op' && toks[j]!.v === ':') && toks[j]!.line === t.line) j++;
      const opener = toks[j];
      if (opener?.k === 'punct' && opener.v === '{') {
        let d = depth; let endIdx = toks.length;
        for (let x = j; x < toks.length; x++) {
          const y = toks[x]!;
          if (y.k === 'punct' && (y.v === '{' || y.v === '(' || y.v === '[')) d++;
          if (y.k === 'punct' && (y.v === '}' || y.v === ')' || y.v === ']')) { d--; if (d === depth) { endIdx = x; break; } }
        }
        stack.push({ name, end: (k) => k > endIdx });
      } else if (opener?.k === 'op' && opener.v === ':') {
        const startLine = opener.line;
        stack.push({ name, end: (k) => { const y = toks[k]!; return y.first && y.line > startLine && y.col <= objCol; } });
      }
    }
  }
  return path;
}

function importsOf(toks: Tok[]): Map<string, string> {
  const out = new Map<string, string>();
  for (let i = 0; i < toks.length; i++) {
    if (!(toks[i]!.k === 'id' && toks[i]!.v === 'import' && toks[i]!.first)) continue;
    const parts: string[] = [];
    let j = i + 1;
    for (; j < toks.length && toks[j]!.line === toks[i]!.line; j++) {
      const t = toks[j]!;
      if (t.k === 'id' && t.v !== 'as') parts.push(t.v);
      else if (t.k === 'id' && t.v === 'as' && toks[j + 1]?.k === 'id') { out.set(toks[j + 1]!.v, parts.join('.')); break; }
      else if (t.k === 'punct' && t.v === '{') {
        // Scala 2: import a.b.{x => y, z}
        const m = /^\{\s*(\w+)\s*=>\s*(\w+)/.exec(toks.slice(j, j + 5).map((x) => x.v).join(' '));
        if (m) out.set(m[2]!, [...parts, m[1]!].join('.'));
        break;
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------- evaluator

interface Ctx { file: FileToks; scope: string[]; locals: Map<string, V>[] }

class SbtEvaluator {
  private readonly defs = new Map<string, Def[]>(); // by simple name
  private readonly cache = new Map<Def, V>();
  private readonly busy = new Set<Def>();
  readonly consumed: Set<string> = new Set(); // `${file}:${tokenIndex}` of evaluated tokens
  scalaVersion: string | undefined;

  constructor(readonly files: FileToks[]) {
    files.forEach((f, fi) => {
      const t = f.toks;
      for (let i = 0; i < t.length; i++) {
        const kw = t[i]!;
        if (kw.k !== 'id' || (kw.v !== 'val' && kw.v !== 'def' && kw.v !== 'var')) continue;
        const nameTok = t[i + 1];
        if (nameTok?.k !== 'id') continue;
        let j = i + 2;
        let params: string[] | undefined;
        while (t[j]?.k === 'punct' && (t[j]!.v === '(' || t[j]!.v === '[')) {
          const close = t[j]!.v === '(' ? ')' : ']';
          const isParams = t[j]!.v === '(';
          let d = 0;
          for (; j < t.length; j++) {
            const x = t[j]!;
            if (x.k === 'punct' && (x.v === '(' || x.v === '[')) d++;
            else if (x.k === 'punct' && (x.v === ')' || x.v === ']')) { d--; if (d === 0) break; }
            else if (isParams && d === 1 && x.k === 'id' && t[j + 1]?.k === 'op' && t[j + 1]!.v === ':') (params ??= []).push(x.v);
          }
          if (t[j]?.v !== close) break;
          j++;
        }
        if (t[j]?.k === 'op' && t[j]!.v === ':') {
          // type ascription: skip to `=` at bracket depth 0 on the same statement
          let d = 0; j++;
          for (; j < t.length; j++) {
            const x = t[j]!;
            if (x.k === 'punct' && (x.v === '(' || x.v === '[')) d++;
            else if (x.k === 'punct' && (x.v === ')' || x.v === ']')) d--;
            else if (d === 0 && x.k === 'op' && x.v === '=') break;
            else if (d === 0 && x.first) { j = -1; break; }
          }
          if (j < 0) continue;
        }
        if (!(t[j]?.k === 'op' && t[j]!.v === '=')) continue;
        const scope = f.scopeAt[i] ?? [];
        const def: Def = { qname: [...scope, nameTok.v].join('.'), file: fi, scope, rhs: j + 1, nameTok: i + 1, ...(params ? { params } : {}) };
        this.defs.set(nameTok.v, [...(this.defs.get(nameTok.v) ?? []), def]);
      }
    });
  }

  allDefs(): Def[] { return [...this.defs.values()].flat(); }

  isParamName(name: string): boolean {
    return this.allDefs().some((d) => d.params?.includes(name));
  }

  private lookup(parts: string[], ctx: Ctx): Def | undefined {
    const last = parts[parts.length - 1]!;
    const cands = this.defs.get(last) ?? [];
    if (!cands.length) return undefined;
    const want = parts.join('.');
    for (let i = ctx.scope.length; i >= 0; i--) {
      const q = [...ctx.scope.slice(0, i), want].join('.');
      const hit = cands.find((d) => d.qname === q && !d.params);
      if (hit) return hit;
    }
    const suffix = cands.filter((d) => !d.params && (d.qname === want || d.qname.endsWith(`.${want}`)));
    if (suffix.length === 1) return suffix[0];
    if (suffix.length > 1) {
      // prefer the definition in the same file, then the shortest qualified name
      const same = suffix.filter((d) => d.file === this.files.indexOf(ctx.file));
      return (same.length === 1 ? same : suffix).sort((a, b) => a.qname.length - b.qname.length)[0];
    }
    return undefined;
  }

  evalDef(d: Def): V {
    const hit = this.cache.get(d);
    if (hit) return hit;
    if (this.busy.has(d)) return unknown(`cyclic definition ${d.qname}`);
    this.busy.add(d);
    const file = this.files[d.file]!;
    const p = new Parser(this, { file, scope: d.scope, locals: [] }, d.rhs, d.file);
    let v = p.expr(0);
    if (!p.atStatementEnd()) v = unknown(`${d.qname} is not a plain value`);
    this.busy.delete(d);
    this.cache.set(d, v);
    if (v.k !== 'unknown') for (let x = d.rhs; x < p.pos; x++) this.consumed.add(`${d.file}:${x}`);
    return v;
  }

  ident(parts: string[], ctx: Ctx): { v: V; used: number } {
    for (const scope of [...ctx.locals].reverse()) if (scope.has(parts[0]!)) return { v: scope.get(parts[0]!)!, used: 1 };
    // longest resolvable prefix wins; the rest are member accesses (handled by the caller)
    for (let n = parts.length; n >= 1; n--) {
      const d = this.lookup(parts.slice(0, n), ctx);
      if (d) return { v: this.evalDef(d), used: n };
    }
    const [a, b] = parts;
    if (a && CONFIGS[a] && parts.length === 1) return { v: { k: 'config', name: CONFIGS[a] }, used: 1 };
    if (a === 'CrossVersion' && b && CROSS[b]) return { v: { k: 'crossv', mode: CROSS[b] }, used: 2 };
    if (a === 'Resolver' && b && WELL_KNOWN_RESOLVERS[b]) return { v: { k: 'resolver', url: WELL_KNOWN_RESOLVERS[b] }, used: 2 };
    if (a && WELL_KNOWN_RESOLVERS[a] && parts.length === 1) return { v: { k: 'resolver', url: WELL_KNOWN_RESOLVERS[a] }, used: 1 };
    if (a === 'Nil' && parts.length === 1) return { v: { k: 'list', items: [] }, used: 1 };
    if ((a === 'Seq' || a === 'List' || a === 'Vector') && b === 'empty') return { v: { k: 'list', items: [] }, used: 2 };
    if (a === 'scalaVersion' && b === 'value' && this.scalaVersion) return { v: { k: 'str', v: this.scalaVersion }, used: 2 };
    const imp = ctx.file.imports.get(a!);
    if (imp) return { v: unknown(`${a} (imported from ${imp})`, /\bBuildInfo\b/.test(imp) ? { buildInfo: imp } : {}), used: 1 };
    if (parts.length === 1 && this.isParamName(a!)) return { v: unknown(`${a} is a parameter`, { param: true }), used: 1 };
    return { v: unknown(`${parts.join('.')} is not a statically known value`), used: parts.length };
  }
}

const COLLECTIONS = new Set(['Seq', 'List', 'Vector', 'Set', 'Array', 'Iterable']);

class Parser {
  pos: number;
  private readonly t: Tok[];
  constructor(private readonly ev: SbtEvaluator, private readonly ctx: Ctx, start: number, private readonly fileIdx: number) {
    this.pos = start;
    this.t = ctx.file.toks;
  }

  private peek(o = 0): Tok | undefined { return this.t[this.pos + o]; }
  private is(k: TokKind, v?: string, o = 0): boolean { const x = this.peek(o); return !!x && x.k === k && (v === undefined || x.v === v); }

  atStatementEnd(): boolean {
    const x = this.peek();
    return !x || x.first || (x.k === 'punct' && (x.v === ',' || x.v === ')' || x.v === '}' || x.v === ';'));
  }

  private peekOp(): string | undefined {
    const x = this.peek();
    if (!x) return undefined;
    if (x.k === 'op' && x.v !== '=' && x.v !== '=>' && x.v !== ':' && precOf(x.v) > 0) return x.v;
    if (x.k === 'id' && x.v === 'at' && !x.first) return 'at';
    return undefined;
  }

  /**
   * Precedence climbing over Scala's operator table. A line that starts with an operator continues the expression
   * (Scala 3 leading infix); anything else on a new line ends it (the caller checks atStatementEnd()).
   */
  expr(minPrec: number): V {
    let left = this.postfix(this.prefix());
    for (let op = this.peekOp(); op !== undefined && precOf(op) >= minPrec; op = this.peekOp()) {
      this.pos++;
      const prec = precOf(op);
      const right = this.expr(op.endsWith(':') ? prec : prec + 1);
      left = binary(op, left, right);
      if (left.k === 'mod' && left.src === undefined) left = { ...left, src: this.ctx.file.relPath };
    }
    return left;
  }

  private args(): V[] | undefined {
    const open = this.peek();
    if (!open || open.k !== 'punct' || (open.v !== '(' && open.v !== '{')) return undefined;
    const close = open.v === '(' ? ')' : '}';
    this.pos++;
    const out: V[] = [];
    if (this.is('punct', close)) { this.pos++; return out; }
    for (;;) {
      // lambda: `x => expr` or `{ x => expr }` (single parameter)
      if (this.is('id') && this.is('op', '=>', 1)) return this.lambdaRest(close);
      out.push(this.expr(0));
      if (this.is('punct', ',')) {
        this.pos++;
        if (this.is('punct', close)) { this.pos++; return out; } // trailing comma
        continue;
      }
      if (this.is('punct', close)) { this.pos++; return out; }
      this.skipTo(close);
      return [...out, unknown('unsupported expression in an argument list')];
    }
  }

  /** A lambda in argument position: returns a single `fn` marker value encoded as unknown with the param name. */
  private lambdaRest(close: string): V[] {
    const param = this.peek()!.v;
    this.pos += 2;
    const bodyStart = this.pos;
    this.skipTo(close);
    return [{ k: 'unknown', why: `lambda:${param}:${bodyStart}` }];
  }

  private skipTo(close: string): void {
    let d = 0;
    for (; this.pos < this.t.length; this.pos++) {
      const x = this.t[this.pos]!;
      if (x.k === 'punct' && (x.v === '(' || x.v === '{' || x.v === '[')) d++;
      else if (x.k === 'punct' && (x.v === ')' || x.v === '}' || x.v === ']')) {
        if (d === 0 && x.v === close) { this.pos++; return; }
        d--;
      }
    }
  }

  private applyLambda(fn: V, items: V[]): V {
    if (fn.k !== 'unknown') return unknown('unsupported map function');
    const m = /^lambda:(\w+):(\d+)$/.exec(fn.why);
    if (!m) return unknown('unsupported map function');
    const out: V[] = [];
    for (const it of items) {
      const sub = new Parser(this.ev, { ...this.ctx, locals: [...this.ctx.locals, new Map([[m[1]!, it]])] }, Number(m[2]), this.fileIdx);
      out.push(sub.expr(0));
    }
    return { k: 'list', items: out };
  }

  private prefix(): V {
    const x = this.peek();
    if (!x) return unknown('unexpected end');
    if (x.k === 'str') { this.pos++; this.ev.consumed.add(`${this.fileIdx}:${this.pos - 1}`); return { k: 'str', v: x.v }; }
    if (x.k === 'istr') { this.pos++; return this.interpolate(x.v); }
    if (x.k === 'punct' && x.v === '(') {
      this.pos++;
      const v = this.expr(0);
      if (this.is('punct', ')')) { this.pos++; return v; }
      this.skipTo(')');
      return unknown('tuple or unsupported parenthesised expression');
    }
    if (x.k === 'punct' && x.v === '{') {
      this.pos++;
      const v = this.expr(0);
      if (this.is('punct', '}')) { this.pos++; return v; }
      this.skipTo('}');
      return unknown('block expression');
    }
    if (x.k === 'id') {
      if (['if', 'match', 'new', 'sys', 'System', 'for', 'while', 'try', 'throw', 'Def', 'settingKey', 'taskKey'].includes(x.v)) { this.pos++; return unknown(`${x.v} expression`); }
      if (x.v === '_' ) { this.pos++; return this.ctx.locals.at(-1)?.get('_') ?? unknown('placeholder'); }
      const parts = [x.v];
      let j = this.pos + 1;
      while (this.t[j]?.k === 'punct' && this.t[j]!.v === '.' && this.t[j + 1]?.k === 'id') { parts.push(this.t[j + 1]!.v); j += 2; }
      if (COLLECTIONS.has(parts[0]!) && parts.length === 1 && this.is('punct', '(', 1) && !this.t[this.pos + 1]!.first) {
        this.pos++;
        const items = this.args() ?? [];
        return { k: 'list', items };
      }
      const { v, used } = this.ev.ident(parts, this.ctx);
      // consume the resolved prefix; leave `.member` accesses to postfix()
      this.pos += 1 + (used - 1) * 2;
      return v;
    }
    this.pos++;
    return unknown(`unexpected ${x.v}`);
  }

  private postfix(v: V): V {
    for (;;) {
      if (!(this.is('punct', '.') && this.is('id', undefined, 1))) return v;
      const name = this.peek(1)!.v;
      this.pos += 2;
      const args = this.args();
      v = method(v, name, args, (fn, items) => this.applyLambda(fn, items));
    }
  }

  private interpolate(raw: string): V {
    let missing: V | undefined;
    const out = raw.replace(/\$\{([\w.]+)\}|\$(\w+)/g, (_m, a: string | undefined, b: string | undefined) => {
      const ref = (a ?? b)!;
      const { v, used } = this.ev.ident(ref.split('.'), this.ctx);
      if (v.k === 'str' && used === ref.split('.').length) return v.v;
      missing ??= v.k === 'unknown' ? v : unknown(`${ref} is not a string`);
      return '';
    });
    return missing ?? { k: 'str', v: out };
  }
}

function method(v: V, name: string, args: V[] | undefined, applyLambda: (fn: V, items: V[]) => V): V {
  const a = args ?? [];
  if (v.k === 'mod') {
    switch (name) {
      case 'classifier': return { ...v, classifier: true };
      case 'exclude': {
        const [g, n] = a;
        return g?.k === 'str' ? { ...v, excludes: [...v.excludes, [g.v, n?.k === 'str' ? n.v : undefined]] } : v;
      }
      case 'excludeAll': {
        const ex = a.flatMap((x) => (x.k === 'mod' && x.org.k === 'str' ? [[x.org.v, x.name.k === 'str' && x.name.v ? x.name.v : undefined] as [string, string | undefined]] : []));
        return { ...v, excludes: [...v.excludes, ...ex] };
      }
      case 'cross': return a[0]?.k === 'crossv' ? { ...v, cross: v.cross === 'none' && a[0].mode === 'binary' ? 'binary' : a[0].mode } : v;
      case 'withConfigurations': return v;
      case 'intransitive': return { ...v, excludes: [...v.excludes, ['*', undefined]] };
      case 'withSources': case 'withJavadoc': case 'force': case 'changing': case 'notTransitive': case 'artifacts': case 'jar': case 'withDottyCompat': return v;
      default: return unknown(`.${name} on a module`);
    }
  }
  if (v.k === 'list') {
    if (name === 'map' && args?.length === 1) return applyLambda(a[0]!, v.items);
    if (['toSeq', 'toList', 'toVector', 'distinct'].includes(name)) return v;
    return unknown(`.${name} on a sequence`);
  }
  if (v.k === 'str') {
    if (name === 'at' && a[0]?.k === 'str') return { k: 'resolver', url: a[0].v };
    if (name === 'trim') return { k: 'str', v: v.v.trim() };
    return unknown(`.${name} on a string`);
  }
  if (v.k === 'unknown') return v;
  return unknown(`.${name}`);
}

function binary(op: string, l: V, r: V): V {
  if (op === '%' || op === '%%' || op === '%%%') {
    if (l.k === 'str' || (l.k === 'unknown' && op !== '%')) {
      return { k: 'mod', org: l, name: r, cross: op === '%' ? 'none' : op === '%%' ? 'binary' : 'platform', excludes: [] };
    }
    if (l.k === 'mod' && op === '%') {
      if (l.version === undefined) {
        // ModuleID without version: `"g" %% "a"` then `% "v"`
        return { ...l, version: r };
      }
      if (r.k === 'config') return { ...l, config: r.name };
      if (r.k === 'str') return { ...l, config: r.v };
      return l;
    }
    if (l.k === 'unknown') return l;
    return unknown(`${op} on unsupported operands`);
  }
  const asList = (x: V): V[] => (x.k === 'list' ? x.items : [x]);
  if (op === '++' || op === '++:' || op === ':::') return { k: 'list', items: [...asList(l), ...asList(r)] };
  if (op === '::' || op === '+:') return { k: 'list', items: [l, ...asList(r)] };
  if (op === ':+') return { k: 'list', items: [...asList(l), r] };
  if (op === '+' && l.k === 'str' && r.k === 'str') return { k: 'str', v: l.v + r.v };
  if (op === 'at' && l.k === 'str' && r.k === 'str') return { k: 'resolver', url: r.v };
  if (l.k === 'unknown') return l;
  if (r.k === 'unknown') return r;
  return unknown(`operator ${op}`);
}

// ---------------------------------------------------------------- build model

export interface SbtDependency {
  /** groupId:artifactId with the Scala suffix applied (e.g. org.typelevel:cats-core_3). */
  name: string;
  version: string;
  /** sbt configuration as written (`test`, `provided`, `compile`, ...) or undefined (= compile). */
  configuration?: string;
  scope: 'runtime' | 'development';
  excludes: [string, string | undefined][];
  /** File that declares the coordinate (where an upgrade is edited). */
  manifestPath: string;
}

export interface SbtBuildModel {
  scalaVersion?: string;
  dependencies: SbtDependency[];
  /** dependencyOverrides: force semantics (can lower a version). */
  overrides: SbtDependency[];
  /** Declared resolvers (all of them; filter with publicRepositoryUrl before sending anything). */
  resolvers: string[];
  /** addSbtPlugin(...) coordinates of project/*.sbt (meta-build: not product dependencies). */
  plugins: { name: string; version: string }[];
  gaps: string[];
}

/** Scala binary version used by `%%`: 3.x -> "3", 2.13.x -> "2.13", 2.12.x -> "2.12". */
export function scalaBinaryVersion(v: string): string | undefined {
  const m = /^(\d+)\.(\d+)/.exec(v.trim());
  if (!m) return undefined;
  return m[1] === '3' ? '3' : `${m[1]}.${m[2]}`;
}

const DEV_CONFIG = /^(test|provided|it|optional|integrationtest)\b|->\s*test\b|^test->/i;
const SETTING_KEYS = new Set(['libraryDependencies', 'dependencyOverrides', 'resolvers', 'scalaVersion', 'crossScalaVersions', 'excludeDependencies']);

/**
 * Reads one sbt build statically: `files` are its build.sbt / *.sbt (root and subprojects) and project/*.scala|*.sbt,
 * with repo-relative paths. Pure: no I/O, deterministic output.
 */
export function parseSbtBuild(files: { relPath: string; content: string }[]): SbtBuildModel {
  const sorted = [...files].sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));
  const isPluginFile = (p: string) => /(^|\/)project\/[^/]+\.sbt$/.test(p);
  const fileToks: FileToks[] = sorted.map((f) => {
    const toks = tokenize(f.content);
    return { relPath: f.relPath, toks, scopeAt: scopesOf(toks), imports: importsOf(toks) };
  });
  const ev = new SbtEvaluator(fileToks);
  const gaps: string[] = [];
  const plugins = collectPlugins(fileToks, ev);
  const resolvers: string[] = [];
  type Raw = { v: V; manifestPath: string; axis?: string; key: string };
  const raws: Raw[] = [];

  // 1. Settings: `[Axis /] key (+= | ++= | :=) expr`
  const settings: { fi: number; i: number; key: string; axis?: string }[] = [];
  fileToks.forEach((f, fi) => {
    f.toks.forEach((t, i) => {
      if (t.k !== 'id' || !SETTING_KEYS.has(t.v)) return;
      const op = f.toks[i + 1];
      if (!(op?.k === 'op' && (op.v === '+=' || op.v === '++=' || op.v === ':='))) return;
      const axisTok = f.toks[i - 1]?.k === 'op' && f.toks[i - 1]!.v === '/' ? f.toks[i - 2] : undefined;
      settings.push({ fi, i, key: t.v, ...(axisTok?.k === 'id' ? { axis: axisTok.v } : {}) });
    });
  });
  // scalaVersion first: `%%` needs it.
  for (const s of settings.filter((x) => x.key === 'scalaVersion')) {
    const f = fileToks[s.fi]!;
    const v = new Parser(ev, { file: f, scope: f.scopeAt[s.i] ?? [], locals: [] }, s.i + 2, s.fi).expr(1);
    if (v.k === 'str' && !ev.scalaVersion) ev.scalaVersion = v.v;
    else if (v.k === 'str' && v.v !== ev.scalaVersion) gaps.push(`several scalaVersion settings (${ev.scalaVersion}, ${v.v}); ${ev.scalaVersion} is used for %% suffixes`);
    else if (v.k !== 'str') gaps.push(`scalaVersion is not statically known (${v.k === 'unknown' ? v.why : 'not a string'})`);
  }
  for (const s of settings.filter((x) => x.key !== 'scalaVersion')) {
    const f = fileToks[s.fi]!;
    const p = new Parser(ev, { file: f, scope: f.scopeAt[s.i] ?? [], locals: [] }, s.i + 2, s.fi);
    const v = p.expr(1);
    for (let x = s.i + 2; x < p.pos; x++) ev.consumed.add(`${s.fi}:${x}`);
    if (s.key === 'crossScalaVersions') { gaps.push(`crossScalaVersions is set; only scalaVersion ${ev.scalaVersion ?? '(unknown)'} is inventoried`); continue; }
    if (s.key === 'resolvers') {
      for (const r of flat(v)) {
        if (r.k === 'resolver') resolvers.push(r.url);
        else if (r.k === 'unknown' && !r.param) gaps.push(`${f.relPath}: a resolver is not statically known (${r.why})`);
      }
      continue;
    }
    raws.push({ v, manifestPath: f.relPath, key: s.key, ...(s.axis ? { axis: s.axis } : {}) });
  }
  // 2. Every value definition (val / def without parameters) that is a module or a sequence of modules.
  for (const d of ev.allDefs()) {
    if (d.params) continue;
    const f = fileToks[d.file]!;
    if (isPluginFile(f.relPath)) continue;
    const v = ev.evalDef(d);
    if (flat(v).some((x) => x.k === 'mod')) raws.push({ v, manifestPath: f.relPath, key: 'libraryDependencies' });
  }
  // 3. Inline coordinates nobody evaluated (arguments of helper calls such as module("x", Seq(), Seq("g" %% "a" % "v"))).
  fileToks.forEach((f, fi) => {
    f.toks.forEach((t, i) => {
      if (t.k !== 'str' && t.k !== 'istr' && t.k !== 'id') return;
      const op = f.toks[i + 1];
      if (!(op?.k === 'op' && (op.v === '%' || op.v === '%%' || op.v === '%%%'))) return;
      if (ev.consumed.has(`${fi}:${i}`)) return;
      // only the start of a coordinate chain (not `% "v"` inside one)
      const prev = f.toks[i - 1];
      if (prev?.k === 'op' && prev.v.startsWith('%')) return;
      if (prev?.k === 'punct' && prev.v === '.') return;
      // addSbtPlugin(...) in project/*.sbt: meta-build, recorded separately (collectPlugins)
      if (isPluginFile(f.relPath)) return;
      const p = new Parser(ev, { file: f, scope: f.scopeAt[i] ?? [], locals: [] }, i, fi);
      const v = p.expr(9);
      for (let x = i; x < p.pos; x++) ev.consumed.add(`${fi}:${x}`);
      if (v.k === 'mod') raws.push({ v, manifestPath: f.relPath, key: 'libraryDependencies' });
    });
  });

  // 4. Modules -> dependencies.
  const scalaBin = ev.scalaVersion ? scalaBinaryVersion(ev.scalaVersion) : undefined;
  const deps = new Map<string, SbtDependency>();
  const overrides = new Map<string, SbtDependency>();
  const excludeAll: [string, string | undefined][] = [];
  let platformNoted = false;
  for (const r of raws) {
    for (const m of flat(r.v)) {
      if (m.k === 'unknown') {
        if (!m.param && r.key !== 'libraryDependencies') gaps.push(`${r.manifestPath}: ${r.key} entry not statically known (${m.why})`);
        else if (!m.param && !m.why.startsWith('lambda:')) gaps.push(`${r.manifestPath}: a libraryDependencies entry is not statically known (${m.why})`);
        continue;
      }
      if (m.k !== 'mod') continue;
      if (r.key === 'excludeDependencies') {
        if (m.org.k === 'str') excludeAll.push([m.org.v, m.name.k === 'str' ? withSuffix(m.name.v, m.cross, ev.scalaVersion, scalaBin) : undefined]);
        continue;
      }
      if (m.org.k !== 'str' || m.name.k !== 'str') {
        const why = m.org.k === 'unknown' ? m.org.why : m.name.k === 'unknown' ? m.name.why : 'not a string';
        gaps.push(`${m.src ?? r.manifestPath}: a module's group or artifact is not statically known (${why})`);
        continue;
      }
      if ((m.cross !== 'none') && !scalaBin) { gaps.push(`${r.manifestPath}: ${m.org.v}:${m.name.v} uses %% but scalaVersion is not known`); continue; }
      if (m.cross === 'platform' && !platformNoted) { platformNoted = true; gaps.push('%%% (Scala.js / Scala Native) dependencies are inventoried for the JVM platform only'); }
      const name = `${m.org.v}:${withSuffix(m.name.v, m.cross, ev.scalaVersion, scalaBin)}`;
      let version: string | undefined;
      if (m.version?.k === 'str') version = m.version.v;
      else if (m.version?.k === 'unknown' && m.version.buildInfo) {
        const plugin = pluginVersionHeuristic(m.org.v, plugins);
        if (plugin) {
          version = plugin.version;
          gaps.push(`assumed: ${name} version ${plugin.version} taken from sbt plugin ${plugin.name} (its BuildInfo.version is compiled into the plugin)`);
        }
      }
      if (version === undefined) {
        const why = m.version === undefined ? 'no version' : m.version.k === 'unknown' ? m.version.why : 'not a string';
        gaps.push(`${m.src ?? r.manifestPath}: ${name} has no statically known version (${why})`);
        continue;
      }
      const configuration = m.config ?? (r.axis && CONFIGS[r.axis] ? CONFIGS[r.axis] : undefined);
      const dep: SbtDependency = {
        name, version, scope: configuration && DEV_CONFIG.test(configuration) ? 'development' : 'runtime', excludes: m.excludes,
        manifestPath: m.src ?? r.manifestPath, ...(configuration ? { configuration } : {}),
      };
      const target = r.key === 'dependencyOverrides' ? overrides : deps;
      const key = `${name}@${version}|${dep.scope}`;
      const prev = target.get(key);
      // keep the first declaration's file, but union exclusions
      if (!prev) target.set(key, dep);
    }
  }
  const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  const out = (m: Map<string, SbtDependency>) => [...m.values()]
    .map((d) => ({ ...d, excludes: [...d.excludes, ...excludeAll] }))
    .sort((a, b) => cmp(a.name, b.name) || cmp(a.version, b.version) || cmp(a.scope, b.scope) || cmp(a.manifestPath, b.manifestPath));
  return {
    ...(ev.scalaVersion ? { scalaVersion: ev.scalaVersion } : {}),
    dependencies: out(deps),
    overrides: out(overrides),
    resolvers: [...new Set(resolvers)],
    plugins: [...new Map(plugins.map((p) => [`${p.name}:${p.version}`, p])).values()].sort((a, b) => cmp(a.name, b.name)),
    gaps: [...new Set(gaps)].sort(),
  };
}

function collectPlugins(files: FileToks[], ev: SbtEvaluator): { name: string; version: string }[] {
  const out: { name: string; version: string }[] = [];
  files.forEach((f, fi) => {
    if (!/(^|\/)project\/[^/]+\.sbt$/.test(f.relPath)) return;
    f.toks.forEach((t, i) => {
      if (!(t.k === 'id' && t.v === 'addSbtPlugin' && f.toks[i + 1]?.v === '(')) return;
      const v = new Parser(ev, { file: f, scope: [], locals: [] }, i + 2, fi).expr(0);
      if (v.k === 'mod' && v.org.k === 'str' && v.name.k === 'str' && v.version?.k === 'str') out.push({ name: `${v.org.v}:${v.name.v}`, version: v.version.v });
    });
  });
  return out;
}

/**
 * The one labelled heuristic (dogfood lila: Play's version is `lichess.play.sbt.BuildInfo.version`, a constant compiled
 * into the liplay sbt plugin): an unresolved `<plugin>.BuildInfo.version` on a module whose groupId equals the groupId of
 * exactly one addSbtPlugin(...) takes that plugin's version. Reported as "assumed: ..." in gaps.
 */
export function pluginVersionHeuristic(groupId: string, plugins: { name: string; version: string }[]): { name: string; version: string } | undefined {
  const same = plugins.filter((p) => p.name.split(':')[0] === groupId);
  return same.length === 1 ? same[0] : undefined;
}

function withSuffix(artifact: string, cross: Cross, scalaVersion: string | undefined, binary: string | undefined): string {
  switch (cross) {
    case 'none': return artifact;
    case 'binary': case 'platform': return `${artifact}_${binary}`;
    case 'full': return `${artifact}_${scalaVersion}`;
    case 'for3Use2_13': return `${artifact}_${binary === '3' ? '2.13' : binary}`;
    case 'for2_13Use3': return `${artifact}_${binary === '2.13' ? '3' : binary}`;
  }
}

function flat(v: V): V[] {
  return v.k === 'list' ? v.items.flatMap(flat) : [v];
}

// ---------------------------------------------------------------- resolver

export interface SbtResolvedPackage extends ResolvedMavenPackage {
  /** File whose edit changes this package: the file declaring it (or its direct parent). */
  manifestPath: string;
  /** sbt configuration of the declaring direct dependency (e.g. "test", "provided"), when known. */
  configuration?: string;
  /** Repository the artifact was read from when it is not on Maven Central (purl repository_url). */
  repositoryUrl?: string;
}

export interface SbtProjectResolverDeps extends MavenGraphDeps {
  /** Hosts besides PUBLIC_REPOSITORY_HOSTS that declared resolvers may point to. */
  extraPublicRepositoryHosts?: string[];
  sleep?: (ms: number) => Promise<void>;
}

export interface SbtProjectResolver {
  /** One sbt build: its *.sbt and project/*.scala|*.sbt files (repo-relative paths). */
  resolveSbt(files: { relPath: string; content: string }[]): Promise<{ packages: SbtResolvedPackage[]; gaps: string[] }>;
}

/** Shared by the sbt and Clojure resolvers: declared deps -> highest-wins graph -> forced versions -> attribution. */
export async function resolveDeclaredJvm(
  declared: (GradleDependency & { manifestPath: string })[],
  forced: ReadonlyMap<string, string>,
  repositories: string[],
  deps: SbtProjectResolverDeps,
  /** Fallback clients by repository list, shared across calls of one scan (HTTP cache). */
  fallbacks: Map<string, RepositoryFallback> = new Map(),
  /** Conflict resolution. Default: resolveMavenGraph (highest wins, coursier/sbt) with `forced` applied on top. */
  expand?: (declared: GradleDependency[], graphDeps: MavenGraphDeps) => Promise<MavenGraphResult>,
): Promise<{ packages: SbtResolvedPackage[]; gaps: string[] }> {
  const central = (deps.mavenRepo ?? MAVEN_CENTRAL).replace(/\/+$/, '');
  const repos = [...new Set([central, ...repositories])];
  let fb = fallbacks.get(repos.join('|'));
  if (!fb) {
    fb = withRepositoryFallback({
      http: deps.http, repositories: repos,
      ...(deps.depsDevBase ? { depsDevBase: deps.depsDevBase } : {}), ...(deps.logger ? { logger: deps.logger } : {}),
      ...(deps.timeoutMs ? { timeoutMs: deps.timeoutMs } : {}), ...(deps.sleep ? { sleep: deps.sleep } : {}),
    });
    fallbacks.set(repos.join('|'), fb);
  }
  const repoClient = fb;
  const graphDeps: MavenGraphDeps = { ...deps, http: repoClient.http };
  const res = expand ? await expand(declared, graphDeps) : applyForcedVersions(await resolveMavenGraph(declared, graphDeps), forced);
  const manifestOf = new Map<string, string>();
  const configOf = new Map<string, string>();
  for (const d of declared) {
    if (d.kind !== 'dependency') continue;
    if (!manifestOf.has(d.name)) manifestOf.set(d.name, d.manifestPath);
    if (!configOf.has(d.name) && d.configuration) configOf.set(d.name, d.configuration);
  }
  const fallback = declared[0]?.manifestPath ?? 'build.sbt';
  const packages = res.packages.map((p): SbtResolvedPackage => {
    const origin = repoClient.originOf(p.name, p.version);
    const owner = p.direct ? p.name : p.via.find((v) => manifestOf.has(v));
    const configuration = owner ? configOf.get(owner) : undefined;
    return {
      ...p,
      manifestPath: (owner && manifestOf.get(owner)) ?? fallback,
      ...(configuration ? { configuration } : {}),
      ...(origin ? { repositoryUrl: origin } : {}),
    };
  });
  return { packages, gaps: res.gaps };
}

/**
 * Static sbt resolution: parseSbtBuild -> resolveMavenGraph (+ repository fallback for jitpack & co.) ->
 * dependencyOverrides and the Scala library forced. sbt is never run.
 */
export function createSbtProjectResolver(deps: SbtProjectResolverDeps): SbtProjectResolver {
  return {
    async resolveSbt(files) {
      const model = parseSbtBuild(files);
      const gaps = [...model.gaps];
      const repositories: string[] = [];
      for (const r of model.resolvers) {
        const u = publicRepositoryUrl(r, deps.extraPublicRepositoryHosts);
        if (u) repositories.push(u);
        else if (!/snapshot/i.test(r)) gaps.push(`resolver ${redactUrl(r)} is not a known public repository; artifacts only published there are not resolved`);
      }
      const declared: (GradleDependency & { manifestPath: string })[] = model.dependencies.map((d) => ({
        name: d.name, version: d.version, configuration: d.configuration ?? 'compile', kind: 'dependency', excludes: d.excludes,
        scope: d.scope, source: 'inline', manifestPath: d.manifestPath,
      }));
      const forced = new Map<string, string>();
      for (const o of model.overrides) forced.set(o.name, o.version);
      if (model.scalaVersion) {
        // sbt adds the Scala standard library to every project and forces it to scalaVersion.
        const lib = scalaBinaryVersion(model.scalaVersion) === '3' ? 'org.scala-lang:scala3-library_3' : 'org.scala-lang:scala-library';
        const buildFile = files.map((f) => f.relPath).filter((p) => /(^|\/)build\.sbt$/.test(p)).sort((a, b) => a.length - b.length)[0] ?? files[0]?.relPath ?? 'build.sbt';
        declared.push({ name: lib, version: model.scalaVersion, configuration: 'compile', kind: 'dependency', excludes: [], scope: 'runtime', source: 'inline', manifestPath: buildFile });
        forced.set(lib, model.scalaVersion);
      }
      if (!declared.length) return { packages: [], gaps };
      const res = await resolveDeclaredJvm(declared, forced, repositories, deps);
      return { packages: res.packages, gaps: [...new Set([...gaps, ...res.gaps])].sort() };
    },
  };
}

/** A URL without userinfo/query (never echo credentials into gaps). */
export function redactUrl(u: string): string {
  try { const x = new URL(u); return `${x.protocol}//${x.host}${x.pathname}`; } catch { return '(unparseable URL)'; }
}
