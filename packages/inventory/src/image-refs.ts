/**
 * Static discovery of container image references in a repository's IaC (dogfood round 2, issue 11).
 *
 * Sources, all read statically (no helm, no docker, no network):
 *  - Dockerfile / Containerfile `FROM` (multi-stage, global ARG defaults, stage references skipped);
 *  - docker-compose `services.*.image` (with `${VAR:-default}` interpolation);
 *  - plain Kubernetes manifests (`containers` / `initContainers` / `ephemeralContainers` `image`, CRD `spec.image`);
 *  - Helm charts: `values.yaml` image blocks (`registry` / `repository|repo|name` / `tag` / `digest|sha`), `image: "<ref>"`
 *    strings, `global.imageRegistry`, empty tags defaulting to `Chart.yaml appVersion` (with the `printf "v%s"` and
 *    `-distroless` template idioms and `.Capabilities` cluster-derived tags detected), in-repo subcharts with the
 *    parent's value overrides, `ci/*.yaml` value files, and literal `image:` lines in `templates/`.
 *
 * Pure apart from `collectImageRefFiles` (reads a checkout). Output is sorted; identical input gives identical output.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, posix } from 'node:path';
import type { ManifestDeclaration } from '@cvecatcher/contracts';

// ============================================================================================== public types

/** Where an image reference was found. The line is the one a tag bump has to edit. */
export type ImageOriginKind =
  | 'dockerfile-from'
  | 'compose'
  | 'k8s-manifest'
  | 'values-block'
  | 'values-string'
  | 'subchart'
  | 'ci-values'
  | 'template-literal';

/**
 * Where the tag came from:
 *  - 'literal': written in the reference itself (Dockerfile, compose, manifest, `image: "x:1"`);
 *  - 'values': a values.yaml `tag:`;
 *  - 'appVersion' / 'appVersion+v': the chart's `Chart.yaml appVersion` (the template adds a `v`);
 *  - 'arg-default': a Dockerfile ARG / compose variable default;
 *  - 'implicit-latest': no tag and no digest (Docker uses `latest`);
 *  - 'digest': pinned by digest only;
 *  - 'cluster': the tag depends on the cluster (`.Capabilities.KubeVersion`), so it is not a fact about the repo;
 *  - 'unresolved': a variable or template expression that cannot be resolved statically.
 */
export type ImageTagSource =
  | 'literal' | 'values' | 'appVersion' | 'appVersion+v' | 'arg-default' | 'implicit-latest' | 'digest' | 'cluster' | 'unresolved';

export interface ImageOrigin {
  /** Repo-relative path of the file to edit to change the tag (Chart.yaml for appVersion tags). */
  path: string;
  /** 1-based line of the tag (or of the reference when the tag is not set separately). */
  line: number;
  kind: ImageOriginKind;
  tagFrom: ImageTagSource;
  /** Dotted values path of the image block ("server.image"), Helm only. */
  yamlPath?: string;
  /** Chart directory, Helm only ("charts/prometheus"). For a subchart: the chart whose values were rendered. */
  chart?: string;
  /** values.yaml (or manifest) file + line where the repository is named, when it differs from `path`. */
  refPath?: string;
  refLine?: number;
  /** Dockerfile build stage, when named. */
  stage?: string;
  /** Dockerfile `--platform`. */
  platform?: string;
  /** Helm ci-values origins: the `ci/*.yaml` file that turns this reference on. */
  valuesFile?: string;
  /** Helm: the image is disabled by default (`enabled: false` above it, or a false subchart condition). */
  optional?: boolean;
}

export interface DiscoveredImageReference {
  /** Canonical reference: "docker.io/library/busybox:latest", "quay.io/prometheus/node-exporter:v1.13.1@sha256:..". */
  ref: string;
  registry: string;
  repository: string;
  /** Docker "familiar" name ("busybox", "bitnami/redis", "quay.io/prometheus/node-exporter"). */
  name: string;
  tag?: string;
  digest?: string;
  /** 'exact' when the tag (or digest) is known; 'unresolved' when it depends on the cluster or on an unknown variable. */
  tagStatus: 'exact' | 'unresolved';
  /** Every place the reference occurs, sorted by path, line, kind. */
  origins: ImageOrigin[];
}

export interface ImageRefProblem {
  path: string;
  line?: number;
  reason: string;
}

export interface ImageRefDiscovery {
  /** Sorted by ref. One entry per unique reference; occurrences are merged into `origins`. */
  references: DiscoveredImageReference[];
  /** Things seen but not resolvable statically (subchart from another repo, unparsable reference). Sorted. */
  problems: ImageRefProblem[];
  /** Files that were read as IaC, sorted (for coverage reporting). */
  filesRead: string[];
}

export interface RepoFile {
  /** Repo-relative POSIX path. */
  path: string;
  content: string;
}

export interface ImageRefOptions {
  /** Dockerfile --build-arg values, applied over ARG defaults. */
  buildArgs?: Record<string, string>;
  /** Environment for compose `${VAR}` interpolation (defaults are used otherwise). Never logged. */
  composeEnv?: Record<string, string>;
  /** Read `ci/*.yaml` value files of Helm charts (default true). */
  helmCiValues?: boolean;
}

// ============================================================================================== image refs

const DOCKER_HUB = 'docker.io';
const REPO_RE = /^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:\/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$/;
const TAG_RE = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;
const DIGEST_RE = /^[a-z0-9]+(?:[.+_-][a-z0-9]+)*:[a-fA-F0-9]{32,}$/;

interface ParsedRef { registry: string; repository: string; tag?: string; digest?: string }

function isRegistryHost(s: string): boolean {
  return s.includes('.') || s.includes(':') || s === 'localhost';
}

/** Parse "[registry/]repo[:tag][@digest]"; null if it is not a valid image reference. */
export function parseImageRef(input: string): ParsedRef | null {
  let rest = input.trim();
  if (!rest || /\s/.test(rest) || rest.includes('://') || rest.includes('{{') || rest.includes('$')) return null;
  let digest: string | undefined;
  const at = rest.indexOf('@');
  if (at >= 0) {
    digest = rest.slice(at + 1);
    rest = rest.slice(0, at);
    if (!DIGEST_RE.test(digest)) return null;
  }
  let tag: string | undefined;
  const lastSlash = rest.lastIndexOf('/');
  const colon = rest.lastIndexOf(':');
  if (colon > lastSlash) {
    tag = rest.slice(colon + 1);
    rest = rest.slice(0, colon);
    if (!TAG_RE.test(tag)) return null;
  }
  const parts = rest.split('/');
  let registry = DOCKER_HUB;
  if (parts.length > 1 && isRegistryHost(parts[0]!)) registry = parts.shift()!.toLowerCase();
  if (registry === 'index.docker.io' || registry === 'registry-1.docker.io' || registry === 'registry.hub.docker.com') registry = DOCKER_HUB;
  if (registry === DOCKER_HUB && parts.length === 1) parts.unshift('library');
  const repository = parts.join('/');
  if (!REPO_RE.test(repository)) return null;
  const out: ParsedRef = { registry, repository };
  if (tag !== undefined) out.tag = tag;
  if (digest !== undefined) out.digest = digest;
  return out;
}

/** Docker familiar name: "docker.io/library/node" -> "node", "docker.io/bitnami/redis" -> "bitnami/redis". */
export function familiarImageName(r: Pick<ParsedRef, 'registry' | 'repository'>): string {
  if (r.registry !== DOCKER_HUB) return `${r.registry}/${r.repository}`;
  return r.repository.startsWith('library/') && r.repository.split('/').length === 2 ? r.repository.slice(8) : r.repository;
}

/** Canonical, fully qualified reference string. */
export function canonicalImageRef(r: ParsedRef): string {
  return `${r.registry}/${r.repository}${r.tag !== undefined ? `:${r.tag}` : ''}${r.digest !== undefined ? `@${r.digest}` : ''}`;
}

// ============================================================================================== minimal YAML

/**
 * A small block-YAML reader that keeps line numbers (the `yaml` package is not a dependency of this package, and
 * we need positions anyway). Supports block mappings and sequences, plain/quoted scalars, comments, block scalars
 * (content skipped), single-line flow collections, anchors/tags (ignored) and multiple documents. Aliases and
 * merge keys are not resolved. Never throws: malformed lines are skipped.
 */
export type YNode = YScalar | YMap | YSeq;
export interface YScalar { kind: 'scalar'; value: string; isNull: boolean; line: number; file: string }
export interface YMap { kind: 'map'; entries: Map<string, YEntry>; line: number; file: string }
export interface YEntry { key: string; line: number; value: YNode }
export interface YSeq { kind: 'seq'; items: YNode[]; line: number; file: string }

interface YLine { indent: number; text: string; line: number }

function stripTrailingComment(s: string): string {
  let q: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (q) {
      if (c === '\\' && q === '"') { i++; continue; }
      if (c === q) q = null;
    } else if (c === '"' || c === "'") {
      if (i === 0 || /[\s[{,:]/.test(s[i - 1]!)) q = c;
    } else if (c === '#' && (i === 0 || /\s/.test(s[i - 1]!))) {
      return s.slice(0, i).trimEnd();
    }
  }
  return s.trimEnd();
}

/** Index of the ':' that ends a mapping key, or -1 when the line is not `key: ...`. */
function keyColon(text: string): number {
  const c0 = text[0];
  if (c0 === undefined || c0 === '[' || c0 === '{' || c0 === '#' || c0 === '|' || c0 === '>') return -1;
  if (c0 === '"' || c0 === "'") {
    let i = 1;
    for (; i < text.length; i++) {
      if (text[i] === '\\' && c0 === '"') { i++; continue; }
      if (text[i] === c0) {
        if (c0 === "'" && text[i + 1] === "'") { i++; continue; }
        break;
      }
    }
    let j = i + 1;
    while (text[j] === ' ') j++;
    return text[j] === ':' && (j + 1 === text.length || /\s/.test(text[j + 1]!)) ? j : -1;
  }
  if (text.startsWith('{{')) return -1;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === ':' && (i + 1 === text.length || /\s/.test(text[i + 1]!))) return i;
    if (text[i] === ' ' && text[i + 1] === '#') return -1;
  }
  return -1;
}

function unquote(raw: string): { value: string; quoted: boolean } {
  const s = raw.trim();
  if (s.length >= 2 && s[0] === '"' && s.endsWith('"')) {
    return { value: s.slice(1, -1).replace(/\\(["\\/nt])/g, (_m, c: string) => (c === 'n' ? '\n' : c === 't' ? '\t' : c)), quoted: true };
  }
  if (s.length >= 2 && s[0] === "'" && s.endsWith("'")) return { value: s.slice(1, -1).replace(/''/g, "'"), quoted: true };
  return { value: s, quoted: false };
}

/** Drops leading anchors (&a) and tags (!!str, !foo). */
function stripProps(s: string): string {
  let r = s;
  for (;;) {
    const m = /^(?:&[^\s]+|![^\s]*)(?:\s+|$)/.exec(r);
    if (!m) return r;
    r = r.slice(m[0].length);
  }
}

function splitFlow(inner: string): string[] {
  const out: string[] = [];
  let depth = 0, q: string | null = null, cur = '';
  for (const c of inner) {
    if (q) { cur += c; if (c === q) q = null; continue; }
    if (c === '"' || c === "'") { q = c; cur += c; continue; }
    if (c === '[' || c === '{') depth++;
    if (c === ']' || c === '}') depth--;
    if (c === ',' && depth === 0) { out.push(cur.trim()); cur = ''; continue; }
    cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

class YamlReader {
  private pos = 0;
  private readonly lines: YLine[];
  private readonly file: string;
  constructor(lines: YLine[], file: string) {
    this.lines = lines;
    this.file = file;
  }

  private scalar(value: string, line: number, isNull = false): YScalar {
    return { kind: 'scalar', value, isNull, line, file: this.file };
  }

  private flow(text: string, line: number): YNode {
    const t = text.trim();
    if (t.startsWith('[') && t.endsWith(']')) {
      return { kind: 'seq', items: splitFlow(t.slice(1, -1)).map((x) => this.flow(x, line)), line, file: this.file };
    }
    if (t.startsWith('{') && t.endsWith('}')) {
      const entries = new Map<string, YEntry>();
      for (const part of splitFlow(t.slice(1, -1))) {
        const c = keyColon(part);
        if (c < 0) continue;
        const key = unquote(part.slice(0, c)).value;
        entries.set(key, { key, line, value: this.flow(part.slice(c + 1), line) });
      }
      return { kind: 'map', entries, line, file: this.file };
    }
    const u = unquote(t);
    const isNull = !u.quoted && (u.value === '' || u.value === '~' || u.value === 'null');
    return this.scalar(isNull ? '' : u.value, line, isNull);
  }

  /** Consumes lines more indented than `indent` (continuations, block scalar bodies). Returns them. */
  private consumeDeeper(indent: number): YLine[] {
    const out: YLine[] = [];
    while (this.pos < this.lines.length && this.lines[this.pos]!.indent > indent) out.push(this.lines[this.pos++]!);
    return out;
  }

  /** Value text after `key:` or `- `. */
  private inlineValue(rest: string, indent: number, line: number): YNode {
    const r = stripProps(stripTrailingComment(rest));
    if (r === '') {
      const next = this.lines[this.pos];
      if (next && next.indent > indent) return this.node(next.indent);
      if (next && next.indent === indent && /^-(\s|$)/.test(next.text)) return this.seq(indent);
      return this.scalar('', line, true);
    }
    if (r[0] === '|' || r[0] === '>') {
      this.consumeDeeper(indent);
      return this.scalar('', line);
    }
    if (r[0] === '[' || r[0] === '{') {
      let text = r;
      const close = r[0] === '[' ? ']' : '}';
      if (!text.endsWith(close)) for (const l of this.consumeDeeper(indent)) text += ` ${stripTrailingComment(l.text)}`;
      return this.flow(text, line);
    }
    if ((r[0] === '"' || r[0] === "'") && !(r.length > 1 && r.endsWith(r[0]))) {
      let text = r;
      for (const l of this.consumeDeeper(indent)) text += ` ${l.text}`;
      return this.flow(text, line);
    }
    // Multi-line plain scalar: continuation lines are folded with spaces.
    let text = r;
    const cont = this.consumeDeeper(indent);
    for (const l of cont) text += ` ${stripTrailingComment(l.text)}`;
    return this.flow(text, line);
  }

  node(indent: number): YNode {
    const l = this.lines[this.pos];
    if (!l || l.indent < indent) return this.scalar('', l?.line ?? 0, true);
    if (/^-(\s|$)/.test(l.text)) return this.seq(l.indent);
    if (keyColon(l.text) > 0) return this.map(l.indent);
    this.pos++;
    return this.inlineValue(l.text, l.indent, l.line);
  }

  private map(indent: number): YMap {
    const first = this.lines[this.pos]!;
    const m: YMap = { kind: 'map', entries: new Map(), line: first.line, file: this.file };
    while (this.pos < this.lines.length) {
      const l = this.lines[this.pos]!;
      if (l.indent < indent) break;
      if (l.indent > indent) { this.pos++; continue; } // malformed: skip
      if (/^-(\s|$)/.test(l.text)) break;
      const c = keyColon(l.text);
      this.pos++;
      if (c <= 0) continue;
      const key = unquote(stripProps(l.text.slice(0, c))).value;
      const value = this.inlineValue(l.text.slice(c + 1).trim(), indent, l.line);
      m.entries.set(key, { key, line: l.line, value });
    }
    return m;
  }

  private seq(indent: number): YSeq {
    const first = this.lines[this.pos]!;
    const s: YSeq = { kind: 'seq', items: [], line: first.line, file: this.file };
    while (this.pos < this.lines.length) {
      const l = this.lines[this.pos]!;
      if (l.indent !== indent || !/^-(\s|$)/.test(l.text)) {
        if (l.indent > indent) { this.pos++; continue; }
        break;
      }
      const rest = l.text.slice(1).replace(/^\s+/, '');
      if (rest === '' || rest.startsWith('#')) {
        this.pos++;
        const next = this.lines[this.pos];
        s.items.push(next && next.indent > indent ? this.node(next.indent) : this.scalar('', l.line, true));
        continue;
      }
      // "- key: v" opens a mapping whose keys sit at the column after "- ".
      const inner = indent + (l.text.length - rest.length);
      const stripped = stripProps(rest);
      if (keyColon(stripped) > 0 || /^-(\s|$)/.test(stripped)) {
        this.lines[this.pos] = { indent: inner + (rest.length - stripped.length), text: stripped, line: l.line };
        s.items.push(this.node(inner));
      } else {
        this.pos++;
        s.items.push(this.inlineValue(rest, indent, l.line));
      }
    }
    return s;
  }

  documents(): YNode[] {
    const docs: YNode[] = [];
    while (this.pos < this.lines.length) {
      const l = this.lines[this.pos]!;
      if (l.indent === 0 && /^(---|\.\.\.)(\s|$)/.test(l.text)) { this.pos++; continue; }
      const before = this.pos;
      docs.push(this.node(l.indent));
      if (this.pos === before) this.pos++;
    }
    return docs;
  }
}

/** Parses YAML text into documents (see YamlReader). Lines are 1-based. */
export function parseYamlDocuments(content: string, file = ''): YNode[] {
  const raw = content.split(/\r?\n/);
  const docs: YLine[][] = [[]];
  for (let i = 0; i < raw.length; i++) {
    const r = raw[i]!.replace(/\t/g, ' ');
    const trimmed = r.trim();
    if (trimmed === '' || trimmed.startsWith('#') || trimmed.startsWith('%')) continue;
    const indent = r.length - r.trimStart().length;
    if (indent === 0 && /^(---|\.\.\.)(\s|$)/.test(trimmed)) {
      docs.push([]);
      const after = trimmed.slice(3).trim();
      if (after && !after.startsWith('#') && trimmed.startsWith('---')) docs[docs.length - 1]!.push({ indent: 0, text: after, line: i + 1 });
      continue;
    }
    docs[docs.length - 1]!.push({ indent, text: r.trim(), line: i + 1 });
  }
  const out: YNode[] = [];
  for (const d of docs) {
    if (!d.length) continue;
    out.push(...new YamlReader(d, file).documents());
  }
  return out;
}

function get(n: YNode | undefined, key: string): YNode | undefined {
  return n?.kind === 'map' ? n.entries.get(key)?.value : undefined;
}
function entry(n: YNode | undefined, key: string): YEntry | undefined {
  return n?.kind === 'map' ? n.entries.get(key) : undefined;
}
function str(n: YNode | undefined): string | undefined {
  return n?.kind === 'scalar' && !n.isNull ? n.value : undefined;
}

/** Helm-style deep merge: maps merge key by key; anything else in `over` replaces `base`. */
export function mergeYaml(base: YNode | undefined, over: YNode | undefined): YNode | undefined {
  if (!over || (over.kind === 'scalar' && over.isNull)) return base;
  if (!base || base.kind !== 'map' || over.kind !== 'map') return over;
  const entries = new Map(base.entries);
  for (const [k, e] of over.entries) {
    const b = entries.get(k);
    entries.set(k, b ? { key: k, line: e.line, value: mergeYaml(b.value, e.value)! } : e);
  }
  return { kind: 'map', entries, line: base.line, file: base.file };
}

// ============================================================================================== collector

interface Occurrence { parsed: ParsedRef; tagStatus: 'exact' | 'unresolved'; origin: ImageOrigin }

class Collector {
  private readonly refs = new Map<string, DiscoveredImageReference>();
  readonly problems: ImageRefProblem[] = [];

  add(o: Occurrence): void {
    const p = o.parsed;
    const key = canonicalImageRef(p);
    let r = this.refs.get(key);
    if (!r) {
      r = { ref: key, registry: p.registry, repository: p.repository, name: familiarImageName(p), tagStatus: o.tagStatus, origins: [] };
      if (p.tag !== undefined) r.tag = p.tag;
      if (p.digest !== undefined) r.digest = p.digest;
      this.refs.set(key, r);
    } else if (o.tagStatus === 'unresolved') {
      r.tagStatus = 'unresolved';
    }
    const id = originKey(o.origin);
    if (!r.origins.some((x) => originKey(x) === id)) r.origins.push(o.origin);
  }

  all(): DiscoveredImageReference[] {
    return [...this.refs.values()];
  }

  copyInto(other: Collector): void {
    for (const r of this.refs.values()) {
      const parsed: ParsedRef = { registry: r.registry, repository: r.repository };
      if (r.tag !== undefined) parsed.tag = r.tag;
      if (r.digest !== undefined) parsed.digest = r.digest;
      for (const origin of r.origins) other.add({ parsed: { ...parsed }, tagStatus: r.tagStatus, origin });
    }
    for (const p of this.problems) other.problem(p);
  }

  problem(p: ImageRefProblem): void {
    if (!this.problems.some((x) => x.path === p.path && x.line === p.line && x.reason === p.reason)) this.problems.push(p);
  }

  result(filesRead: string[]): ImageRefDiscovery {
    const references = [...this.refs.values()].sort((a, b) => cmp(a.ref, b.ref));
    for (const r of references) r.origins.sort(compareOrigins);
    const problems = [...this.problems].sort((a, b) => cmp(a.path, b.path) || (a.line ?? 0) - (b.line ?? 0) || cmp(a.reason, b.reason));
    return { references, problems, filesRead: [...new Set(filesRead)].sort() };
  }
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
function originKey(o: ImageOrigin): string {
  return [o.path, o.line, o.kind, o.tagFrom, o.yamlPath ?? '', o.chart ?? '', o.refPath ?? '', o.refLine ?? '', o.stage ?? '', o.valuesFile ?? '', o.optional ? '1' : ''].join('\u0000');
}
function compareOrigins(a: ImageOrigin, b: ImageOrigin): number {
  return cmp(a.path, b.path) || a.line - b.line || cmp(a.kind, b.kind) || cmp(originKey(a), originKey(b));
}

// ============================================================================================== Dockerfile

/** Logical Dockerfile instructions with the 1-based line each starts on. */
function dockerInstructions(content: string): { text: string; line: number }[] {
  const lines = content.split(/\r?\n/);
  let escape = '\\';
  for (const l of lines) {
    const d = /^#\s*([a-zA-Z]+)\s*=\s*(\S+)\s*$/.exec(l);
    if (!d) break;
    if (d[1]!.toLowerCase() === 'escape' && (d[2] === '`' || d[2] === '\\')) escape = d[2];
  }
  const out: { text: string; line: number }[] = [];
  let cur = '';
  let start = 0;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const trimmed = raw.trim();
    if (trimmed.startsWith('#')) continue;
    if (cur === '' && trimmed === '') continue;
    if (cur === '') start = i + 1;
    const line = raw.replace(/\s+$/, '');
    if (line.endsWith(escape)) { cur += line.slice(0, -1) + ' '; continue; }
    cur += line;
    if (cur.trim()) out.push({ text: cur.trim(), line: start });
    cur = '';
  }
  if (cur.trim()) out.push({ text: cur.trim(), line: start });
  return out;
}

/** Shell-style substitution: $V, ${V}, ${V:-d}, ${V-d}, ${V:+a}. Reports whether every variable resolved. */
export function substituteVars(s: string, vars: ReadonlyMap<string, string>): { value: string; resolved: boolean; usedDefault: boolean } {
  let resolved = true, usedDefault = false;
  const value = s.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-+?])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)/g,
    (m, braced: string | undefined, op: string | undefined, word: string | undefined, bare: string | undefined) => {
      const name = braced ?? bare!;
      const v = vars.get(name);
      const set = op?.startsWith(':') ? v !== undefined && v !== '' : v !== undefined;
      if (op === ':-' || op === '-') {
        if (set) return v!;
        usedDefault = true;
        return word ?? '';
      }
      if (op === ':+' || op === '+') return set ? word ?? '' : '';
      if (v === undefined) { resolved = false; return m; }
      return v;
    });
  return { value, resolved, usedDefault };
}

function dockerfile(file: RepoFile, c: Collector, buildArgs: Record<string, string>): void {
  const vars = new Map<string, string>(Object.entries(buildArgs));
  const argDefaults = new Set<string>();
  const stages = new Set<string>();
  let seenFrom = false;
  for (const ins of dockerInstructions(file.content)) {
    const m = /^([A-Za-z]+)\s+(.*)$/.exec(ins.text);
    if (!m) continue;
    const kw = m[1]!.toUpperCase();
    const args = m[2]!.trim();
    if (kw === 'ARG' && !seenFrom) {
      for (const tok of args.split(/\s+/)) {
        const eq = tok.indexOf('=');
        const name = eq < 0 ? tok : tok.slice(0, eq);
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name) || buildArgs[name] !== undefined) continue;
        if (eq >= 0) {
          vars.set(name, substituteVars(unquote(tok.slice(eq + 1)).value, vars).value);
          argDefaults.add(name);
        }
      }
      continue;
    }
    if (kw !== 'FROM') continue;
    seenFrom = true;
    const toks = args.split(/\s+/);
    let platform: string | undefined;
    while (toks[0]?.startsWith('--')) {
      const flag = toks.shift()!;
      if (flag.startsWith('--platform=')) platform = flag.slice('--platform='.length);
    }
    const raw = toks[0];
    if (!raw) continue;
    const stage = toks.length >= 3 && toks[1]!.toUpperCase() === 'AS' ? toks[2]! : undefined;
    const sub = substituteVars(raw, vars);
    const lower = sub.value.toLowerCase();
    const usesArg = /\$/.test(raw);
    if (lower !== 'scratch' && !stages.has(lower)) {
      const parsed = sub.resolved ? parseImageRef(sub.value) : null;
      if (!parsed) {
        c.problem({ path: file.path, line: ins.line, reason: sub.resolved ? `FROM ${raw}: not an image reference` : `FROM ${raw}: build argument without a default` });
      } else {
        const tagFrom: ImageTagSource = parsed.tag === undefined
          ? (parsed.digest ? 'digest' : 'implicit-latest')
          : usesArg && [...argDefaults].some((a) => raw.includes(a)) ? 'arg-default' : 'literal';
        if (parsed.tag === undefined && !parsed.digest) parsed.tag = 'latest';
        const origin: ImageOrigin = { path: file.path, line: ins.line, kind: 'dockerfile-from', tagFrom };
        if (stage) origin.stage = stage;
        if (platform !== undefined) origin.platform = platform;
        c.add({ parsed, tagStatus: 'exact', origin });
      }
    }
    if (stage) stages.add(stage.toLowerCase());
  }
}

// ============================================================================================== compose / k8s

function addLiteral(c: Collector, raw: string, path: string, line: number, kind: ImageOriginKind, vars?: ReadonlyMap<string, string>): void {
  let value = raw.trim();
  let tagFromVar = false;
  if (vars && value.includes('$')) {
    const s = substituteVars(value, vars);
    if (!s.resolved) {
      c.problem({ path, line, reason: `image ${raw}: variable without a default` });
      return;
    }
    tagFromVar = s.usedDefault;
    value = s.value;
  }
  if (value.includes('{{')) return; // template expression, handled by the Helm reader
  const parsed = parseImageRef(value);
  if (!parsed) {
    c.problem({ path, line, reason: `image "${raw}": not an image reference` });
    return;
  }
  let tagFrom: ImageTagSource = tagFromVar ? 'arg-default' : 'literal';
  if (parsed.tag === undefined) {
    if (parsed.digest) tagFrom = 'digest';
    else { parsed.tag = 'latest'; tagFrom = 'implicit-latest'; }
  }
  c.add({ parsed, tagStatus: 'exact', origin: { path, line, kind, tagFrom } });
}

function compose(file: RepoFile, c: Collector, env: Record<string, string>): void {
  const vars = new Map(Object.entries(env));
  // Scalar anchors (`x-image: &img repo:tag` ... `image: *img`), which the YAML reader leaves as "*img".
  const anchors = new Map<string, string>();
  for (const m of file.content.matchAll(/^[^#\n]*?&([A-Za-z0-9_-]+)[ \t]+(['"]?)([^\s'"#]+)\2[ \t]*(?:#.*)?$/gm)) anchors.set(m[1]!, m[3]!);
  for (const doc of parseYamlDocuments(file.content, file.path)) {
    let services = get(doc, 'services');
    // Compose file format v1 (and fragments included by other files) lists services at the top level.
    if (services === undefined && doc.kind === 'map' && [...doc.entries.values()].some((e) => entry(e.value, 'image'))) services = doc;
    if (services?.kind !== 'map') continue;
    for (const svc of [...services.entries.values()].sort((a, b) => a.line - b.line)) {
      const e = entry(svc.value, 'image');
      let v = str(e?.value);
      if (v?.startsWith('*')) v = anchors.get(v.slice(1)) ?? v;
      if (e && v) addLiteral(c, v, file.path, e.value.line || e.line, 'compose', vars);
    }
  }
}

const CONTAINER_LISTS = new Set(['containers', 'initContainers', 'ephemeralContainers']);

/** Kubernetes objects: every container list anywhere in the object, plus `spec.image` (operator CRDs). */
function k8sManifest(file: RepoFile, c: Collector): void {
  for (const doc of parseYamlDocuments(file.content, file.path)) {
    if (!str(get(doc, 'apiVersion')) || !str(get(doc, 'kind'))) continue;
    const visit = (n: YNode, key: string | null, depth: number): void => {
      if (depth > 40) return;
      if (n.kind === 'map') {
        for (const e of n.entries.values()) {
          if (CONTAINER_LISTS.has(e.key) && e.value.kind === 'seq') {
            for (const item of e.value.items) {
              const ie = entry(item, 'image');
              const v = str(ie?.value);
              if (ie && v) addLiteral(c, v, file.path, ie.value.line || ie.line, 'k8s-manifest');
            }
          } else if (e.key === 'image' && key === 'spec' && e.value.kind === 'scalar') {
            const v = str(e.value);
            if (v) addLiteral(c, v, file.path, e.value.line || e.line, 'k8s-manifest');
          } else {
            visit(e.value, e.key, depth + 1);
          }
        }
      } else if (n.kind === 'seq') {
        for (const i of n.items) visit(i, null, depth + 1);
      }
    };
    visit(doc, null, 0);
  }
}

// ============================================================================================== Helm

interface ChartDependency { name: string; alias?: string; version?: string; repository?: string; condition?: string }

interface Chart {
  dir: string;
  name: string;
  version: string;
  appVersion?: string;
  appVersionLine: number;
  chartYaml: string;
  dependencies: ChartDependency[];
  values?: YNode;
  ciValues: { path: string; node: YNode }[];
  /** templates/** split into lines, by path, with the line ranges of each `define` block. */
  templates: { path: string; text: string; lines: string[]; defines: [number, number][] }[];
  /** Chart-wide idioms, used when an image block is passed to a helper instead of being referenced by path. */
  helperVPrefix: boolean;
  helperDistroless: boolean;
  idioms: Map<string, TagIdiom>;
}

/** Template idioms around how a values image block becomes a tag, found by grepping the chart's templates. */
interface TagIdiom { vPrefix: boolean; cluster: boolean; distroless: boolean; registryUsed: boolean | null; otherDefault: boolean }

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** `printf "v%s" .Chart.AppVersion` or `print "v" .Chart.AppVersion`: the template adds a "v" to appVersion. */
const V_PREFIX_RE = /printf\s+"v%s"\s+[$.\w]*Chart\.AppVersion|print\s+"v"\s+[$.\w]*Chart\.AppVersion/;

function tagIdiom(chart: Chart, yamlPath: string): TagIdiom {
  const cached = chart.idioms.get(yamlPath);
  if (cached) return cached;
  const out: TagIdiom = { vPrefix: false, cluster: false, distroless: false, registryUsed: null, otherDefault: false };
  const base = `.Values.${yamlPath}`;
  const tagRe = new RegExp(`${escapeRe(base)}\\.tag\\b`);
  const regRe = new RegExp(`${escapeRe(base)}\\.registry\\b`);
  const repoRe = new RegExp(`${escapeRe(base)}\\.(repository|repo|name)\\b`);
  let tagSeen = false;
  for (const t of chart.templates) {
    if (!t.text.includes(base)) continue;
    t.lines.forEach((l, i) => {
      if (!l.includes(base)) return;
      if (repoRe.test(l)) out.registryUsed = (out.registryUsed ?? false) || regRe.test(l) || /\$[A-Za-z]*[Rr]egistry\b/.test(l);
      if (regRe.test(l)) out.registryUsed = true;
      if (!tagRe.test(l)) return;
      tagSeen = true;
      // Inside a named template (`define`), the whole helper decides the tag; elsewhere the line does.
      const d = t.defines.find(([s, e]) => i >= s && i < e);
      let ctx = d ? t.lines.slice(d[0], Math.min(d[1], d[0] + 80)).join('\n') : l;
      // A `$var` default: include the line that defines it.
      for (const v of l.match(/\$[A-Za-z_][A-Za-z0-9_]*/g) ?? []) {
        const defRe = new RegExp(`${escapeRe(v)}\\s*:=`);
        const def = t.lines.find((x) => defRe.test(x));
        if (def) ctx += `\n${def}`;
      }
      if (/\.Capabilities\.KubeVersion/.test(ctx)) out.cluster = true;
      if (V_PREFIX_RE.test(ctx)) out.vPrefix = true;
      if (/-distroless/.test(ctx)) out.distroless = true;
      if (!/Chart\.AppVersion/.test(ctx) && /\|\s*default\s|default\s+\(?[$.]/.test(ctx) && !out.cluster) out.otherDefault = true;
    });
  }
  if (!tagSeen) {
    out.vPrefix = chart.helperVPrefix;
    out.distroless = chart.helperDistroless;
  }
  chart.idioms.set(yamlPath, out);
  return out;
}

const REPO_KEYS = ['repository', 'repo', 'image'] as const;

function truthy(n: YNode | undefined): boolean {
  const v = str(n);
  return v !== undefined && /^(true|yes|on)$/i.test(v);
}
function falsy(n: YNode | undefined): boolean {
  const v = str(n);
  return v !== undefined && /^(false|no|off)$/i.test(v);
}

function at(n: YNode | undefined, path: string): YNode | undefined {
  let cur = n;
  for (const seg of path.split('.')) cur = get(cur, seg);
  return cur;
}

interface ChartInstance {
  chart: Chart;
  values: YNode | undefined;
  kind: 'values' | 'subchart';
  /** The subchart is disabled by its dependency condition. */
  disabled: boolean;
  /** Top-level value keys that belong to subcharts (rendered with the subchart). */
  subchartKeys: ReadonlySet<string>;
}

function emitValues(inst: ChartInstance, c: Collector): void {
  const { chart } = inst;
  const g = get(inst.values, 'global');
  const globalRegistry = str(get(g, 'imageRegistry')) || str(get(g, 'registry'));

  const walk = (n: YNode, path: string[], optional: boolean, depth: number): void => {
    if (depth > 30) return;
    if (n.kind === 'seq') {
      n.items.forEach((it, i) => walk(it, [...path, String(i)], optional, depth + 1));
      return;
    }
    if (n.kind !== 'map') return;
    const off = optional || falsy(get(n, 'enabled'));
    if (block(n, path, off)) return;
    for (const e of n.entries.values()) {
      if (depth === 0 && inst.subchartKeys.has(e.key)) continue;
      if (e.value.kind === 'scalar' && /image$/i.test(e.key) && !/pull|policy/i.test(e.key)) {
        const v = str(e.value);
        if (v && !v.includes('{{')) {
          const parsed = parseImageRef(v);
          if (parsed && (parsed.tag !== undefined || parsed.digest !== undefined || v.includes('/'))) {
            if (parsed.tag === undefined && !parsed.digest) parsed.tag = 'latest';
            const origin: ImageOrigin = { path: e.value.file, line: e.value.line, kind: inst.kind === 'subchart' ? 'subchart' : 'values-string', tagFrom: 'literal', yamlPath: [...path, e.key].join('.'), chart: chart.dir };
            if (off) origin.optional = true;
            c.add({ parsed, tagStatus: 'exact', origin });
          }
        }
        continue;
      }
      walk(e.value, [...path, e.key], off, depth + 1);
    }
  };

  const block = (n: YMap, path: string[], optional: boolean): boolean => {
    const has = (k: string) => n.entries.has(k);
    const imagey = path.some((p) => /image/i.test(p));
    let repoEntry: YEntry | undefined;
    for (const k of REPO_KEYS) {
      const e = n.entries.get(k);
      if (e && e.value.kind === 'scalar' && (k !== 'image' || has('tag'))) { repoEntry = e; break; }
    }
    if (!repoEntry && imagey && has('name') && (has('tag') || has('registry'))) repoEntry = n.entries.get('name');
    if (!repoEntry) {
      // An image block that names no repository (`prefix` + component built in a template): say so, never stay silent.
      const last = path[path.length - 1] ?? '';
      if (/image$/i.test(last) && (has('registry') || has('tag'))) {
        c.problem({ path: n.file, line: n.line, reason: `${path.join('.')}: image block without a repository; the template builds the name, so these images are not discovered` });
        return true;
      }
      return false;
    }
    if (!(imagey || has('tag') || has('registry') || has('digest'))) return false;
    const repoRaw = str(repoEntry.value);
    const yamlPath = path.join('.');
    if (!repoRaw) return true; // an image block with an empty repository: nothing is deployed by default
    if (repoRaw.includes('://')) return false; // a chart/helm repository URL, not an image
    if (repoRaw.includes('{{') || repoRaw.includes('$')) {
      c.problem({ path: repoEntry.value.file, line: repoEntry.value.line, reason: `${yamlPath}: repository is a template expression` });
      return true;
    }
    const idiom = tagIdiom(chart, yamlPath);
    const registryRaw = str(get(n, 'registry'));
    const registry = globalRegistry || (idiom.registryUsed !== false ? registryRaw : undefined);
    const tagEntry = entry(n, 'tag');
    let tag = str(tagEntry?.value);
    let digestRaw = str(get(n, 'digest')) || str(get(n, 'sha'));
    if (digestRaw && !digestRaw.includes(':')) digestRaw = `sha256:${digestRaw}`;

    let tagFrom: ImageTagSource;
    let editPath = repoEntry.value.file;
    let editLine = repoEntry.value.line || repoEntry.line;
    let tagStatus: 'exact' | 'unresolved' = 'exact';
    const fromRepo = parseImageRef(repoRaw);
    if (tag && (tag.includes('{{') || tag.includes('$'))) {
      tagFrom = 'unresolved';
      tagStatus = 'unresolved';
      tag = undefined;
    } else if (tag) {
      tagFrom = 'values';
      editPath = tagEntry!.value.file;
      editLine = tagEntry!.value.line || tagEntry!.line;
    } else if (fromRepo?.tag !== undefined) {
      tagFrom = 'literal';
    } else if (idiom.cluster) {
      tagFrom = 'cluster';
      tagStatus = 'unresolved';
    } else if (idiom.otherDefault) {
      tagFrom = 'unresolved';
      tagStatus = 'unresolved';
    } else if (chart.appVersion) {
      tag = idiom.vPrefix && !chart.appVersion.startsWith('v') ? `v${chart.appVersion}` : chart.appVersion;
      tagFrom = idiom.vPrefix ? 'appVersion+v' : 'appVersion';
      editPath = chart.chartYaml;
      editLine = chart.appVersionLine;
    } else if (digestRaw) {
      tagFrom = 'digest';
    } else {
      tag = 'latest';
      tagFrom = 'implicit-latest';
    }
    if (tag && idiom.distroless && truthy(get(n, 'distroless')) && !tag.endsWith('-distroless')) tag = `${tag}-distroless`;

    const full = `${registry ? `${registry.replace(/\/+$/, '')}/` : ''}${repoRaw}`;
    const parsed = parseImageRef(full);
    if (!parsed) {
      c.problem({ path: repoEntry.value.file, line: repoEntry.value.line, reason: `${yamlPath}: "${full}" is not an image reference` });
      return true;
    }
    if (tag !== undefined && parsed.tag === undefined) parsed.tag = tag;
    if (tagStatus === 'unresolved') delete parsed.tag;
    if (digestRaw && DIGEST_RE.test(digestRaw)) parsed.digest = digestRaw;
    const origin: ImageOrigin = { path: editPath, line: editLine, kind: inst.kind === 'subchart' ? 'subchart' : 'values-block', tagFrom, yamlPath, chart: chart.dir };
    if (editPath !== repoEntry.value.file || editLine !== (repoEntry.value.line || repoEntry.line)) {
      origin.refPath = repoEntry.value.file;
      origin.refLine = repoEntry.value.line || repoEntry.line;
    }
    if (optional) origin.optional = true;
    c.add({ parsed, tagStatus, origin });
    return true;
  };

  if (inst.values) walk(inst.values, [], inst.disabled, 0);
}

/** `image: <literal>` lines in templates (helm test pods, hooks). Lines with template expressions are skipped. */
function templateLiterals(chart: Chart, c: Collector): void {
  for (const t of chart.templates) {
    if (!t.text.includes('image:')) continue;
    t.lines.forEach((l, i) => {
      const m = /^\s*(?:-\s+)?image:\s*(.+?)\s*$/.exec(l);
      if (!m) return;
      const raw = unquote(stripTrailingComment(m[1]!)).value;
      if (!raw || raw.includes('{{') || raw.includes('$')) return;
      const parsed = parseImageRef(raw);
      if (!parsed) return;
      let tagFrom: ImageTagSource = 'literal';
      if (parsed.tag === undefined) {
        if (parsed.digest) tagFrom = 'digest';
        else { parsed.tag = 'latest'; tagFrom = 'implicit-latest'; }
      }
      c.add({ parsed, tagStatus: 'exact', origin: { path: t.path, line: i + 1, kind: 'template-literal', tagFrom, chart: chart.dir } });
    });
  }
}

function readChart(dir: string, files: ReadonlyMap<string, string>, byDir: ReadonlyMap<string, string[]>): Chart | null {
  const chartYaml = dir ? `${dir}/Chart.yaml` : 'Chart.yaml';
  const content = files.get(chartYaml);
  if (content === undefined) return null;
  const doc = parseYamlDocuments(content, chartYaml)[0];
  const name = str(get(doc, 'name'));
  if (!name) return null;
  const appEntry = entry(doc, 'appVersion');
  const deps: ChartDependency[] = [];
  const depNode = get(doc, 'dependencies');
  if (depNode?.kind === 'seq') {
    for (const d of depNode.items) {
      const n = str(get(d, 'name'));
      if (!n) continue;
      const dep: ChartDependency = { name: n };
      for (const k of ['alias', 'version', 'repository', 'condition'] as const) {
        const v = str(get(d, k));
        if (v) dep[k] = v;
      }
      deps.push(dep);
    }
  }
  const prefix = dir ? `${dir}/` : '';
  const valuesPath = files.has(`${prefix}values.yaml`) ? `${prefix}values.yaml` : `${prefix}values.yml`;
  const valuesText = files.get(valuesPath);
  const values = valuesText !== undefined ? parseYamlDocuments(valuesText, valuesPath)[0] : undefined;
  const ciValues: Chart['ciValues'] = [];
  const templates: Chart['templates'] = [];
  for (const p of byDir.get(dir) ?? []) {
    const rel = p.slice(prefix.length);
    const text = files.get(p)!;
    if (/^ci\/[^/]+\.ya?ml$/.test(rel)) {
      const node = parseYamlDocuments(text, p)[0];
      if (node) ciValues.push({ path: p, node });
    } else if (/^templates\/.+\.(ya?ml|tpl|txt)$/.test(rel)) {
      const lines = text.split(/\r?\n/);
      const starts = lines.flatMap((l, i) => (/\{\{-?\s*define\s+"/.test(l) ? [i] : []));
      templates.push({ path: p, text, lines, defines: starts.map((s, k) => [s, starts[k + 1] ?? lines.length] as [number, number]) });
    }
  }
  // Chart-wide idioms: every image-tag default that uses appVersion adds a "v" (node-exporter's helper).
  const appLines: string[] = [];
  let distroless = false;
  for (const t of templates) {
    if (t.text.includes('distroless')) distroless ||= /ternary\s+"-distroless"|-distroless/.test(t.text);
    if (!t.text.includes('AppVersion')) continue;
    for (const l of t.lines) {
      if (l.includes('Chart.AppVersion') && /default|coalesce|print/.test(l) && !/app\.kubernetes\.io\/version|helm\.sh\/chart/.test(l)) appLines.push(l);
    }
  }
  const chart: Chart = {
    dir, name, version: str(get(doc, 'version')) ?? '', appVersionLine: appEntry ? appEntry.value.line || appEntry.line : 0, chartYaml,
    dependencies: deps,
    ciValues: ciValues.sort((a, b) => cmp(a.path, b.path)),
    templates: templates.sort((a, b) => cmp(a.path, b.path)),
    helperVPrefix: appLines.length > 0 && appLines.every((l) => V_PREFIX_RE.test(l)),
    helperDistroless: distroless,
    idioms: new Map(),
  };
  const appVersion = str(appEntry?.value);
  if (appVersion) chart.appVersion = appVersion;
  if (values) chart.values = values;
  return chart;
}

/** Helm's dependency condition: the first path that exists in the parent's values decides. */
function conditionOff(values: YNode | undefined, condition: string | undefined): boolean {
  if (!condition) return false;
  for (const p of condition.split(',').map((x) => x.trim()).filter(Boolean)) {
    const v = at(values, p);
    if (v !== undefined && v.kind === 'scalar' && !v.isNull) return falsy(v);
  }
  return false;
}

function helm(files: ReadonlyMap<string, string>, chartDirs: string[], c: Collector, ciValues: boolean): void {
  // Files grouped by their innermost chart directory.
  const sortedDirs = [...chartDirs].sort((a, b) => b.length - a.length);
  const byDir = new Map<string, string[]>();
  for (const p of files.keys()) {
    const d = sortedDirs.find((x) => x === '' || p.startsWith(`${x}/`));
    if (d !== undefined) byDir.set(d, [...(byDir.get(d) ?? []), p]);
  }
  const charts = new Map<string, Chart>();
  for (const d of chartDirs) {
    const ch = readChart(d, files, byDir);
    if (ch) charts.set(d, ch);
  }
  const byName = new Map<string, Chart[]>();
  for (const ch of charts.values()) byName.set(ch.name, [...(byName.get(ch.name) ?? []), ch]);
  const parentDir = (dir: string) => dir.replace(/\/?charts\/[^/]+$/, '');
  /** A chart inside another chart's charts/ directory is only rendered through its parent. */
  const nested = (dir: string) => /(^|\/)charts\/[^/]+$/.test(dir) && charts.has(parentDir(dir));

  const resolveDependency = (parent: Chart, dep: ChartDependency): Chart | undefined => {
    const repo = dep.repository ?? '';
    if (repo.startsWith('file://')) {
      const dir = posix.normalize(posix.join(parent.dir || '.', repo.slice('file://'.length))).replace(/\/$/, '');
      return charts.get(dir === '.' ? '' : dir);
    }
    const local = charts.get(parent.dir ? `${parent.dir}/charts/${dep.name}` : `charts/${dep.name}`);
    if (local) return local;
    // A published chart this repository also builds: used when the pinned version is the one in the tree.
    return (byName.get(dep.name) ?? []).find((ch) => ch !== parent && !nested(ch.dir) && (!dep.version || dep.version === ch.version));
  };

  const render = (chart: Chart, values: YNode | undefined, kind: ChartInstance['kind'], disabled: boolean, seen: ReadonlySet<string>, sink: Collector): void => {
    const subs: { dep: ChartDependency; sub: Chart | undefined }[] = chart.dependencies.map((dep) => ({ dep, sub: resolveDependency(chart, dep) }));
    const subchartKeys = new Set(subs.filter((s) => s.sub).map((s) => s.dep.alias ?? s.dep.name));
    emitValues({ chart, values, kind, disabled, subchartKeys }, sink);
    for (const { dep, sub } of subs) {
      if (!sub) {
        sink.problem({ path: chart.chartYaml, reason: `subchart ${dep.name}${dep.version ? `@${dep.version}` : ''}${dep.repository ? ` from ${dep.repository}` : ''} is not in the repository; its images are not discovered` });
        continue;
      }
      if (seen.has(sub.dir)) continue;
      let subValues = mergeYaml(sub.values, get(values, dep.alias ?? dep.name));
      const parentGlobal = get(values, 'global');
      if (parentGlobal) {
        const gm: YMap = { kind: 'map', entries: new Map([['global', { key: 'global', line: 0, value: parentGlobal }]]), line: 0, file: chart.chartYaml };
        subValues = mergeYaml(subValues, gm);
      }
      render(sub, subValues, 'subchart', disabled || conditionOff(values, dep.condition), new Set([...seen, sub.dir]), sink);
    }
  };

  for (const chart of [...charts.values()].sort((a, b) => cmp(a.dir, b.dir))) {
    if (nested(chart.dir)) continue;
    const defaults = new Collector();
    render(chart, chart.values, 'values', false, new Set([chart.dir]), defaults);
    const seenKeys = new Set<string>();
    for (const r of defaults.all()) for (const o of r.origins) if (!o.optional) seenKeys.add(`${r.ref}\u0000${o.path}\u0000${o.line}`);
    defaults.copyInto(c);
    if (ciValues) {
      for (const ci of chart.ciValues) {
        const tmp = new Collector();
        render(chart, mergeYaml(chart.values, ci.node), 'values', false, new Set([chart.dir]), tmp);
        // Only what the ci values change is reported; it is test configuration, not a default deployment.
        for (const r of tmp.all()) {
          for (const o of r.origins) {
            // Kept when the default render does not deploy it (absent, or disabled) and the ci values do.
            if (o.optional || seenKeys.has(`${r.ref}\u0000${o.path}\u0000${o.line}`)) continue;
            const parsed = parseImageRef(r.ref)!;
            const origin: ImageOrigin = { ...o, kind: 'ci-values', valuesFile: ci.path };
            delete origin.optional;
            c.add({ parsed, tagStatus: r.tagStatus, origin });
          }
        }
      }
    }
    templateLiterals(chart, c);
    for (const dep of chart.dependencies) {
      const sub = resolveDependency(chart, dep);
      if (sub && nested(sub.dir)) templateLiterals(sub, c);
    }
  }
}

// ============================================================================================== entry points

const DOCKERFILE_RE = /(^|\/)(Dockerfile|Containerfile)(\.[^/]+)?$|(^|\/)[^/]+\.(Dockerfile|dockerfile|Containerfile)$/;
// Any compose[-.]*.yml name the census names (docker-compose-image-tag.yml, compose.prod.yaml).
const COMPOSE_RE = /(^|\/)(docker-)?compose([.-][^/]*)?\.ya?ml$/;
const YAML_RE = /\.ya?ml$/;

export type ImageRefFileKind = 'dockerfile' | 'compose' | 'chart' | 'yaml';

/** Which reader a path goes to (null: not IaC this module reads). */
export function imageRefFileKind(path: string): ImageRefFileKind | null {
  if (DOCKERFILE_RE.test(path)) return 'dockerfile';
  if (COMPOSE_RE.test(path)) return 'compose';
  if (/(^|\/)Chart\.yaml$/.test(path)) return 'chart';
  if (YAML_RE.test(path)) return 'yaml';
  return null;
}

/** Discovers image references in the given repository files. Pure and deterministic. */
export function discoverImageReferences(input: readonly RepoFile[], opts: ImageRefOptions = {}): ImageRefDiscovery {
  const c = new Collector();
  const files = new Map<string, string>();
  for (const f of [...input].sort((a, b) => cmp(a.path, b.path))) files.set(f.path.replace(/^\.\//, ''), f.content);
  const read: string[] = [];

  const chartDirs = [...files.keys()].filter((p) => /(^|\/)Chart\.yaml$/.test(p)).map((p) => p.replace(/\/?Chart\.yaml$/, ''));
  const inChart = (p: string) => chartDirs.some((d) => d === '' || p.startsWith(`${d}/`));
  const helmTemplate = (p: string) => chartDirs.some((d) => p.startsWith(d ? `${d}/templates/` : 'templates/'));

  for (const [path, content] of files) {
    const kind = imageRefFileKind(path);
    if (!kind || kind === 'chart') continue;
    const file = { path, content };
    if (kind === 'dockerfile') { dockerfile(file, c, opts.buildArgs ?? {}); read.push(path); }
    else if (kind === 'compose') { compose(file, c, opts.composeEnv ?? {}); read.push(path); }
    else if (!inChart(path) && !helmTemplate(path) && /^\s*(apiVersion|kind)\s*:/m.test(content)) { k8sManifest(file, c); read.push(path); }
  }
  if (chartDirs.length) {
    helm(files, chartDirs, c, opts.helmCiValues ?? true);
    for (const p of files.keys()) {
      if (/(^|\/)(Chart|values)\.ya?ml$/.test(p) || /(^|\/)ci\/[^/]+\.ya?ml$/.test(p) || helmTemplate(p)) if (inChart(p)) read.push(p);
    }
  }
  return c.result(read);
}

const SKIP_DIRS = new Set(['.git', 'node_modules', 'vendor', '.terraform', 'dist', 'build', 'target', '.venv', 'venv', '__pycache__']);

export interface CollectOptions {
  /** Max bytes per file (default 1 MiB): larger files are skipped. */
  maxFileBytes?: number;
  /** Max files collected (default 20,000). */
  maxFiles?: number;
  /** Extra directory names to skip. */
  skipDirs?: readonly string[];
  /** Repo-relative paths to leave out (e.g. the inventory's exclude globs, test fixtures). */
  exclude?: (path: string) => boolean;
}

/** Reads the IaC files `discoverImageReferences` needs from a checkout (Dockerfiles, compose, YAML, Helm templates). */
export function collectImageRefFiles(root: string, opts: CollectOptions = {}): RepoFile[] {
  const max = opts.maxFileBytes ?? 1024 * 1024;
  const maxFiles = opts.maxFiles ?? 20_000;
  const skip = new Set([...SKIP_DIRS, ...(opts.skipDirs ?? [])]);
  const out: RepoFile[] = [];
  const walk = (rel: string): void => {
    let names: string[];
    try { names = readdirSync(join(root, rel)).sort(); } catch { return; }
    for (const n of names) {
      if (out.length >= maxFiles) return;
      const p = rel ? `${rel}/${n}` : n;
      if (opts.exclude?.(p)) continue;
      let st;
      try { st = statSync(join(root, p)); } catch { continue; }
      if (st.isDirectory()) {
        if (!skip.has(n)) walk(p);
        continue;
      }
      if (!st.isFile() || st.size > max) continue;
      if (imageRefFileKind(p) || /\/templates\/.+\.tpl$/.test(p) || /^templates\/.+\.tpl$/.test(p)) {
        try { out.push({ path: p, content: readFileSync(join(root, p), 'utf8') }); } catch { /* unreadable: skip */ }
      }
    }
  };
  walk('');
  return out;
}

// ============================================================================================== consumers

/**
 * The references as OCI manifest declarations, one per (origin file, image): name = familiar image name,
 * constraint/resolved = tag, digest when pinned. References whose tag is not a fact about the repo (cluster-derived,
 * unresolved) are omitted. Sorted by manifestPath, name, constraint.
 */
export function imageRefDeclarations(d: ImageRefDiscovery, opts: { includeCi?: boolean } = {}): ManifestDeclaration[] {
  const out = new Map<string, ManifestDeclaration>();
  for (const r of d.references) {
    if (r.tagStatus !== 'exact') continue;
    for (const o of r.origins) {
      if (o.kind === 'ci-values' && !opts.includeCi) continue;
      const manifestPath = o.refPath ?? o.path;
      const constraint = r.tag ?? '';
      const key = `${manifestPath}\u0000${r.name}\u0000${constraint}\u0000${r.digest ?? ''}`;
      if (out.has(key)) continue;
      const decl: ManifestDeclaration = { name: r.name, constraint, direct: true, manifestPath };
      if (r.tag !== undefined) decl.resolved = r.tag;
      if (r.digest !== undefined) decl.digest = r.digest;
      out.set(key, decl);
    }
  }
  return [...out.values()].sort((a, b) => cmp(a.manifestPath, b.manifestPath) || cmp(a.name, b.name) || cmp(a.constraint, b.constraint));
}

export interface ImageTargetSeed {
  ref: string;
  sourceRepo: string;
  /** First Dockerfile that builds FROM this image, if any (Target.dockerfilePath). */
  dockerfilePath?: string;
  origins: ImageOrigin[];
}

/**
 * Image targets to upsert for a scanned repository: one per unique exact reference. By default a reference is skipped
 * when every origin is test configuration (`ci-values`), disabled by default (`optional`), or an implicit `latest`.
 * TODO(contracts): Target.sourceLocations to keep every origin (today only `dockerfilePath` exists).
 */
export function imageTargetSeeds(
  d: ImageRefDiscovery, sourceRepo: string, opts: { includeCi?: boolean; includeOptional?: boolean; includeLatest?: boolean } = {},
): ImageTargetSeed[] {
  const out: ImageTargetSeed[] = [];
  for (const r of d.references) {
    if (r.tagStatus !== 'exact') continue;
    const origins = r.origins.filter((o) => (opts.includeCi || o.kind !== 'ci-values') && (opts.includeOptional || !o.optional));
    if (!origins.length) continue;
    if (!opts.includeLatest && origins.every((o) => o.tagFrom === 'implicit-latest')) continue;
    const seed: ImageTargetSeed = { ref: r.ref, sourceRepo, origins };
    const df = origins.find((o) => o.kind === 'dockerfile-from');
    if (df) seed.dockerfilePath = df.path;
    out.push(seed);
  }
  return out;
}

/** purl for an image reference (`pkg:docker/<namespace>/<name>@<tag>?repository_url=<registry>`). */
export function imageRefPurl(r: Pick<DiscoveredImageReference, 'registry' | 'repository' | 'tag' | 'digest'>): string {
  const segs = r.repository.split('/');
  const name = segs.pop()!;
  const ns = segs.map(encodeURIComponent).join('/');
  const version = r.tag ?? r.digest;
  const q: string[] = [];
  if (r.registry !== DOCKER_HUB) q.push(`repository_url=${encodeURIComponent(r.registry)}`);
  if (r.tag !== undefined && r.digest !== undefined) q.push(`digest=${encodeURIComponent(r.digest)}`);
  return `pkg:docker/${ns ? `${ns}/` : ''}${encodeURIComponent(name)}${version !== undefined ? `@${encodeURIComponent(version)}` : ''}${q.length ? `?${q.join('&')}` : ''}`;
}
