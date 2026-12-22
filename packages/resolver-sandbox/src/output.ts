/**
 * Validation of what a sandbox prints, OUTSIDE the sandbox. The sandbox is attacker-controlled, so its output
 * is untrusted input: a size cap, exactly one result line carrying the run's nonce, a closed schema (CycloneDX 1.6
 * subset: components + dependency graph), name/version grammars, ecosystem fixed by the tool, count caps. Anything
 * else rejects the whole run (fail closed). Purls are rebuilt here, never copied from the sandbox. Pure, sorted output.
 */
import { isDevelopmentUnit } from './plan.js';
import { isSafeRelativePath } from './inputs.js';
import type { ResolutionFailureReason, ResolutionUnit, ResolvedPackage, ResolverTool } from './types.js';

export const RESULT_FORMAT = 'cvc-resolver/1';
export const RESULT_MARKER = 'CVC-RESULT';

export interface OutputCaps {
  maxComponents: number;
  maxEdges: number;
  maxNotes: number;
}
export const DEFAULT_OUTPUT_CAPS: OutputCaps = { maxComponents: 20_000, maxEdges: 200_000, maxNotes: 50 };

export type ParsedOutput =
  | { ok: true; tool: string; packages: ResolvedPackage[]; notes: string[] }
  | { ok: false; reason: ResolutionFailureReason; detail: string };

const PYPI_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,198}[A-Za-z0-9])?$/;
const MAVEN_PART = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,199}$/;
const VERSION = /^[A-Za-z0-9][A-Za-z0-9._+!-]{0,99}$/;
const TOOL_VERSION = /^[a-z][a-z0-9.-]{0,20} [0-9][A-Za-z0-9.+-]{0,30}$/;
const CONFIGURATION = /^[A-Za-z][A-Za-z0-9_-]{0,99}$/;
const FAILURE_REASONS: ReadonlySet<string> = new Set(['resolver-failed', 'network-blocked', 'resource-limit']);

export const normalisePypiName = (n: string) => n.toLowerCase().replace(/[-_.]+/g, '-');

/** Printable, short, single line: sandbox-provided text never carries control characters or long dumps. */
export function cleanText(s: unknown, max = 300): string {
  if (typeof s !== 'string') return '';
  // eslint-disable-next-line no-control-regex
  return s.replace(/[\u0000-\u001f\u007f-\u009f]+/g, ' ').trim().slice(0, max);
}

const invalid = (detail: string): ParsedOutput => ({ ok: false, reason: 'invalid-output', detail });
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The single `CVC-RESULT <nonce> <json>` line, or an error. Lines without the marker (tool chatter) are ignored. */
export function extractResultLine(stdout: string, nonce: string): { ok: true; json: string } | { ok: false; detail: string } {
  const hits = stdout.split('\n').filter((l) => l.startsWith(`${RESULT_MARKER} `));
  if (hits.length === 0) return { ok: false, detail: 'the sandbox printed no result' };
  if (hits.length > 1) return { ok: false, detail: 'the sandbox printed more than one result' };
  const line = hits[0] ?? '';
  const prefix = `${RESULT_MARKER} ${nonce} `;
  if (!line.startsWith(prefix)) return { ok: false, detail: 'the result does not carry this run\'s nonce' };
  return { ok: true, json: line.slice(prefix.length) };
}

interface Node {
  pkg: ResolvedPackage;
  configurations: Set<string>;
}

export function parseSandboxOutput(stdout: string, nonce: string, unit: ResolutionUnit, caps: OutputCaps = DEFAULT_OUTPUT_CAPS): ParsedOutput {
  const line = extractResultLine(stdout, nonce);
  if (!line.ok) return invalid(line.detail);
  let doc: unknown;
  try {
    doc = JSON.parse(line.json);
  } catch {
    return invalid('the result is not JSON');
  }
  if (!isObj(doc) || doc.format !== RESULT_FORMAT) return invalid('unknown result format');
  if (doc.tool !== unit.tool) return invalid('the result names another tool');
  if (doc.status === 'error') {
    const reason = typeof doc.reason === 'string' && FAILURE_REASONS.has(doc.reason) ? (doc.reason as ResolutionFailureReason) : 'resolver-failed';
    return { ok: false, reason, detail: cleanText(doc.detail) || 'the resolver failed' };
  }
  if (doc.status !== 'ok') return invalid('unknown result status');
  const toolVersion = typeof doc.toolVersion === 'string' && TOOL_VERSION.test(doc.toolVersion) ? doc.toolVersion : null;
  if (!toolVersion) return invalid('missing or malformed toolVersion');
  const notesRaw = doc.notes === undefined ? [] : doc.notes;
  if (!Array.isArray(notesRaw) || notesRaw.length > caps.maxNotes) return invalid('malformed notes');
  const notes = notesRaw.map((n) => cleanText(n)).filter(Boolean).sort();

  const bom = doc.bom;
  if (!isObj(bom) || bom.bomFormat !== 'CycloneDX' || bom.specVersion !== '1.6') return invalid('the result has no CycloneDX 1.6 BOM');
  const components = bom.components;
  const dependencies = bom.dependencies ?? [];
  if (!Array.isArray(components) || !Array.isArray(dependencies)) return invalid('malformed BOM');
  if (components.length > caps.maxComponents) return invalid(`more than ${caps.maxComponents} components`);

  const ecosystem: 'pypi' | 'maven' = unit.tool === 'pip' ? 'pypi' : 'maven';
  const devUnit = isDevelopmentUnit(unit);
  const byRef = new Map<string, string>(); // bom-ref -> purl
  const nodes = new Map<string, Node>();
  for (const c of components) {
    const parsed = parseComponent(c, unit, ecosystem);
    if (!parsed.ok) return invalid(parsed.detail);
    const { ref, name, version, direct, manifestPath, configurations, development } = parsed;
    if (byRef.has(ref)) return invalid('duplicate bom-ref');
    const purl = purlOf(ecosystem, name, version);
    byRef.set(ref, purl);
    const prev = nodes.get(purl);
    const scope: 'runtime' | 'development' = devUnit || development ? 'development' : 'runtime';
    if (prev) {
      prev.pkg.direct ||= direct;
      if (scope === 'runtime') prev.pkg.scope = 'runtime';
      for (const cfg of configurations) prev.configurations.add(cfg);
      if (manifestPath < prev.pkg.manifestPath) prev.pkg.manifestPath = manifestPath;
    } else {
      nodes.set(purl, { pkg: { ecosystem, name, version, purl, direct, scope, manifestPath }, configurations: new Set(configurations) });
    }
  }

  const edges = new Map<string, Set<string>>();
  let edgeCount = 0;
  for (const d of dependencies) {
    if (!isObj(d) || typeof d.ref !== 'string' || !Array.isArray(d.dependsOn ?? [])) return invalid('malformed dependency entry');
    const from = byRef.get(d.ref);
    if (!from) return invalid('a dependency entry names an unknown component');
    for (const to of (d.dependsOn ?? []) as unknown[]) {
      if (typeof to !== 'string') return invalid('malformed dependsOn');
      const toPurl = byRef.get(to);
      if (!toPurl) return invalid('dependsOn names an unknown component');
      if (++edgeCount > caps.maxEdges) return invalid(`more than ${caps.maxEdges} dependency edges`);
      if (toPurl === from) continue;
      let s = edges.get(from);
      if (!s) edges.set(from, (s = new Set()));
      s.add(toPurl);
    }
  }

  const chains = introducedByChains(nodes, edges);
  const packages = [...nodes.values()]
    .map(({ pkg, configurations }) => {
      const out: ResolvedPackage = { ...pkg };
      if (configurations.size) out.configurations = [...configurations].sort();
      const ch = chains.get(pkg.purl);
      if (!pkg.direct && ch?.length) out.introducedBy = ch;
      return out;
    })
    .sort((a, b) => (a.purl < b.purl ? -1 : a.purl > b.purl ? 1 : 0));
  return { ok: true, tool: toolVersion, packages, notes };
}

type ParsedComponent =
  | { ok: true; ref: string; name: string; version: string; direct: boolean; manifestPath: string; configurations: string[]; development: boolean }
  | { ok: false; detail: string };

const ALLOWED_COMPONENT_KEYS: ReadonlySet<string> = new Set(['bom-ref', 'type', 'group', 'name', 'version', 'purl', 'scope', 'properties']);

function parseComponent(c: unknown, unit: ResolutionUnit, ecosystem: 'pypi' | 'maven'): ParsedComponent {
  if (!isObj(c)) return { ok: false, detail: 'malformed component' };
  for (const k of Object.keys(c)) if (!ALLOWED_COMPONENT_KEYS.has(k)) return { ok: false, detail: `unexpected component field "${cleanText(k, 40)}"` };
  const ref = c['bom-ref'];
  if (typeof ref !== 'string' || ref.length === 0 || ref.length > 600) return { ok: false, detail: 'malformed bom-ref' };
  if (c.type !== undefined && c.type !== 'library') return { ok: false, detail: 'component type is not library' };
  const version = c.version;
  if (typeof version !== 'string' || !VERSION.test(version)) return { ok: false, detail: 'malformed component version' };
  let name: string;
  if (ecosystem === 'pypi') {
    if (c.group !== undefined || typeof c.name !== 'string' || !PYPI_NAME.test(c.name)) return { ok: false, detail: 'malformed PyPI component name' };
    name = normalisePypiName(c.name);
  } else {
    if (typeof c.group !== 'string' || !MAVEN_PART.test(c.group) || typeof c.name !== 'string' || !MAVEN_PART.test(c.name))
      return { ok: false, detail: 'malformed Maven component coordinates' };
    name = `${c.group}:${c.name}`;
  }
  if (c.scope !== undefined && !['required', 'optional', 'excluded'].includes(c.scope as string)) return { ok: false, detail: 'malformed component scope' };
  let direct = false;
  let manifestPath = unit.manifest;
  const configurations: string[] = [];
  let development = c.scope === 'excluded';
  const props = c.properties ?? [];
  if (!Array.isArray(props) || props.length > 200) return { ok: false, detail: 'malformed properties' };
  for (const p of props) {
    if (!isObj(p) || typeof p.name !== 'string' || typeof p.value !== 'string') return { ok: false, detail: 'malformed property' };
    if (p.name === 'cvc:direct') direct = p.value === 'true';
    else if (p.name === 'cvc:development') development ||= p.value === 'true';
    else if (p.name === 'cvc:manifest') {
      const inRoot = unit.root === '' || p.value.startsWith(`${unit.root}/`);
      if (!isSafeRelativePath(p.value) || !inRoot) return { ok: false, detail: 'a component names a manifest outside the build' };
      manifestPath = p.value;
    } else if (p.name === 'cvc:configuration') {
      if (!CONFIGURATION.test(p.value)) return { ok: false, detail: 'malformed configuration name' };
      configurations.push(p.value);
    } else return { ok: false, detail: `unexpected property "${cleanText(p.name, 40)}"` };
  }
  // A package is development only when every configuration it was seen in is a test/dev one.
  if (configurations.length) development ||= configurations.every((x) => isTestConfiguration(unit.tool, x));
  return { ok: true, ref, name, version, direct, manifestPath, configurations, development };
}

/** Gradle test/debug/lint classpaths and Maven test scope ship nothing. */
export function isTestConfiguration(tool: ResolverTool, cfg: string): boolean {
  if (tool === 'maven') return cfg === 'test';
  return /test|lint|debug|benchmark|kapt|annotationProcessor|detekt|ktlint|spotless/i.test(cfg);
}

export function purlOf(ecosystem: 'pypi' | 'maven', name: string, version: string): string {
  const enc = (s: string) => encodeURIComponent(s).replace(/%2B/g, '+');
  if (ecosystem === 'pypi') return `pkg:pypi/${enc(normalisePypiName(name))}@${enc(version)}`;
  const [group = '', artifact = ''] = name.split(':');
  return `pkg:maven/${enc(group)}/${enc(artifact)}@${enc(version)}`;
}

/** Up to 5 shortest chains "name@version" from a direct package down to (not including) each package. */
export function introducedByChains(nodes: ReadonlyMap<string, { pkg: ResolvedPackage }>, edges: ReadonlyMap<string, ReadonlySet<string>>): Map<string, string[][]> {
  const label = (purl: string) => {
    const p = nodes.get(purl)?.pkg;
    return p ? `${p.name}@${p.version}` : purl;
  };
  const chains = new Map<string, string[][]>();
  const level = new Map<string, number>();
  let frontier = [...nodes.values()].filter((n) => n.pkg.direct).map((n) => n.pkg.purl).sort();
  for (const r of frontier) {
    level.set(r, 0);
    chains.set(r, [[]]);
  }
  let depth = 0;
  while (frontier.length && depth < 50) {
    const next = new Set<string>();
    for (const from of frontier) {
      const fromChains = chains.get(from) ?? [];
      for (const to of [...(edges.get(from) ?? [])].sort()) {
        const lv = level.get(to);
        if (lv !== undefined && lv <= depth) continue;
        level.set(to, depth + 1);
        const list = chains.get(to) ?? [];
        for (const ch of fromChains) {
          if (list.length >= 5) break;
          list.push([...ch, label(from)]);
        }
        chains.set(to, list);
        next.add(to);
      }
    }
    frontier = [...next].sort();
    depth++;
  }
  for (const n of nodes.values()) if (n.pkg.direct) chains.delete(n.pkg.purl);
  return chains;
}
