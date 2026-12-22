/**
 * WP-125 (contracts v0.12 AssetLocation.declaredIn): where a person edits a direct dependency when the inventory
 * attributes it to a file that does not declare it:
 *   - a lockfile (the reader-first inventory's common case: yarn.lock, uv.lock, Cargo.lock, mix.lock, ...): the
 *     manifest next to it, then the workspace members the lockfile (or its root manifest) names;
 *   - a manifest that inherits its dependencies: a Maven module from the parent POMs above it, an MSBuild project from
 *     Directory.Build.props / Directory.Packages.props above it.
 * `declarationCandidates` only names files, nearest and most specific first; the caller reads them and keeps the first
 * one whose declaration lines (declarationLines) contain the package. Nothing is guessed: a package no candidate
 * declares gets no declaredIn.
 *
 * Also the dependency graphs of two more lockfiles for chains (same rules as WP-122: up to 5 shortest, cycle safe,
 * absent when unknown): NuGet packages.lock.json and mix.lock. pubspec.lock records no edges (only "direct main" /
 * "transitive" per package), so it has none.
 */
import { parseMixExs, parseMixLock } from '../hex/manifest.js';
import { isPackagesLockJson, normalizeNuGetId } from '../nuget/manifest.js';
import { joinRel, npmLockfileGraph, NO_FILES, type ManifestFiles } from '../npm/lockfiles.js';
import { pypiLockfileGraph } from '../pypi/lockfiles.js';
import type { ChainGraph, ChainGraphNode } from './chains.js';

const basename = (p: string) => p.slice(p.lastIndexOf('/') + 1);
const dirPrefix = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/') + 1) : '');
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const text = (content: string | Uint8Array) => (typeof content === 'string' ? content : new TextDecoder().decode(content));

const NPM_LOCKS = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb', 'deno.lock']);
const PY_LOCKS = new Set(['uv.lock', 'poetry.lock', 'pdm.lock']);
const MSBUILD_PROJECT = /\.(cs|fs|vb)proj$/i;
/** Workspace members read per lockfile, at most (a monorepo with more is still served by its first ones). */
const MAX_MEMBERS = 500;

/** Directories from `dir` (a "a/b/" prefix, '' = root) up to the repository root, nearest first. */
function ancestors(dir: string): string[] {
  const out = [dir];
  let d = dir;
  while (d) {
    d = dirPrefix(d.slice(0, -1));
    out.push(d);
  }
  return out;
}

/** MSBuild files above a project that may declare its packages (PackageReference / PackageVersion), nearest first. */
function msbuildAncestors(dir: string): string[] {
  return ancestors(dir).flatMap((d) => [`${d}Directory.Packages.props`, `${d}Directory.Build.props`, `${d}Directory.Build.targets`]);
}

/** `[workspace] members = [...]` of a Cargo.toml; a trailing `/*` is expanded with files.listDirs. */
function cargoMembers(dir: string, files: ManifestFiles): string[] {
  const root = files.read(`${dir}Cargo.toml`);
  if (root === undefined) return [];
  const ws = /^\s*\[workspace\]\s*$([\s\S]*?)(?=^\s*\[|(?![\s\S]))/m.exec(root);
  const members = ws ? /^\s*members\s*=\s*\[([\s\S]*?)\]/m.exec(ws[1]!) : null;
  if (!members) return [];
  const out: string[] = [];
  for (const m of members[1]!.matchAll(/"([^"]+)"|'([^']+)'/g)) {
    const pattern = (m[1] ?? m[2] ?? '').replace(/\/+$/, '');
    if (!pattern || pattern.split('/').includes('..')) continue;
    if (/^[^*?[]*\/\*$/.test(pattern) || pattern === '*') {
      const parent = pattern === '*' ? '' : pattern.slice(0, -2);
      for (const sub of files.listDirs(joinRel(dir, parent))) out.push(joinRel(dir, parent, sub, 'Cargo.toml'));
    } else if (!/[*?[]/.test(pattern)) {
      out.push(joinRel(dir, pattern, 'Cargo.toml'));
    }
  }
  return out;
}

/**
 * Files that may declare the direct dependencies attributed to `path`, nearest and most specific first, never `path`
 * itself. `content` is the file's content (lockfile workspaces are read from it); a parse error yields fewer
 * candidates, never an exception.
 */
export function declarationCandidates(path: string, content: string | Uint8Array | undefined, files: ManifestFiles = NO_FILES): string[] {
  const f = basename(path);
  const dir = dirPrefix(path);
  const out: string[] = [];
  const add = (p: string) => { if (p && p !== path && !out.includes(p)) out.push(p); };
  const at = (...names: string[]) => names.forEach((n) => add(`${dir}${n}`));
  const members = (list: string[]) => [...new Set(list)].sort(cmp).slice(0, MAX_MEMBERS).forEach(add);
  try {
    if (NPM_LOCKS.has(f)) {
      if (f === 'deno.lock') at('deno.json', 'deno.jsonc', 'package.json');
      else at('package.json');
      if (content !== undefined) {
        const { graph, memberFile } = npmLockfileGraph(path, content, files);
        members(graph.importers.filter((i) => i.path !== '').map((i) => joinRel(dir, i.path, memberFile ? basename(memberFile(i.path)) : 'package.json')));
      }
    } else if (PY_LOCKS.has(f) || /^pylock(\.[^.]+)?\.toml$/.test(f)) {
      at('pyproject.toml');
      if (f.startsWith('pylock')) at('Pipfile');
      if (content !== undefined) {
        const graph = pypiLockfileGraph(path, text(content), files);
        members(graph.importers.filter((i) => i.path !== '').map((i) => joinRel(dir, i.path, 'pyproject.toml')));
      }
    } else if (f === 'Pipfile.lock') at('Pipfile');
    else if (f === 'Cargo.lock') { at('Cargo.toml'); members(cargoMembers(dir, files)); }
    else if (f === 'Gemfile.lock') at('Gemfile');
    else if (f === 'gems.locked') at('gems.rb');
    else if (f === 'composer.lock') at('composer.json');
    else if (f === 'mix.lock') { at('mix.exs'); members(files.listDirs(`${dir}apps`).map((a) => `${dir}apps/${a}/mix.exs`)); }
    else if (f === 'pubspec.lock') at('pubspec.yaml');
    else if (f === 'Package.resolved') at('Package.swift');
    else if (f === 'go.sum') at('go.mod');
    else if (f === 'gradle.lockfile') at('build.gradle.kts', 'build.gradle');
    else if (isPackagesLockJson(path)) {
      // The project file sits next to its lock; its name varies (MyApp.csproj), so the directory is listed when possible.
      (files.listFiles?.(dir.replace(/\/$/, '')) ?? []).filter((n) => MSBUILD_PROJECT.test(n)).sort(cmp).forEach((n) => add(`${dir}${n}`));
      msbuildAncestors(dir).forEach(add);
    } else if (MSBUILD_PROJECT.test(f)) msbuildAncestors(dir).forEach(add);
    else if (f === 'pom.xml') ancestors(dir).forEach((d) => add(`${d}pom.xml`));
  } catch {
    // A lockfile the graph readers refuse still has its plain manifest candidates.
  }
  return out;
}

// ---------------------------------------------------------------- more lockfile graphs (chains)

/**
 * NuGet packages.lock.json (v1/v2): per target framework (and runtime), `Direct` entries are the roots and each
 * entry's `dependencies` names its children (resolved within the same framework). A `Project` reference is not a
 * package: the packages it declares (its own direct dependencies, listed in its `dependencies`) are roots too, so a
 * chain always starts at a package someone declared.
 */
export function nugetLockGraph(content: string): ChainGraph {
  // One node per package@version across frameworks (children merged): two frameworks may resolve different children,
  // and per-framework copies of one label would hide each other's subtrees in the chain search.
  const nodes = new Map<string, { name: string; version: string; children: Set<string> }>();
  const roots = new Set<string>();
  let doc: unknown;
  try { doc = JSON.parse(content.replace(/^\uFEFF/, '')); } catch { return { nodes, importers: [] }; }
  if (!isRecord(doc) || !isRecord(doc.dependencies)) return { nodes, importers: [] };
  for (const tfm of Object.keys(doc.dependencies).sort(cmp)) {
    const deps = doc.dependencies[tfm];
    if (!isRecord(deps)) continue;
    const resolved = new Map<string, string>();
    for (const [name, e] of Object.entries(deps)) if (isRecord(e) && e.type !== 'Project' && typeof e.resolved === 'string') resolved.set(normalizeNuGetId(name), `${normalizeNuGetId(name)}@${e.resolved.toLowerCase()}`);
    const idOf = (name: string) => resolved.get(normalizeNuGetId(name));
    for (const name of Object.keys(deps).sort(cmp)) {
      const e = deps[name];
      if (!isRecord(e)) continue;
      const children = isRecord(e.dependencies) ? Object.keys(e.dependencies).map(idOf).filter((c): c is string => c !== undefined) : [];
      if (e.type === 'Project') { children.forEach((c) => roots.add(c)); continue; }
      const id = idOf(name);
      if (!id || typeof e.resolved !== 'string') continue;
      const node = nodes.get(id) ?? { name, version: e.resolved, children: new Set<string>() };
      children.forEach((c) => node.children.add(c));
      nodes.set(id, node);
      if (e.type === 'Direct') roots.add(id);
    }
  }
  return { nodes, importers: [{ deps: [...roots].sort(cmp).map((node) => ({ node })) }] };
}

/**
 * mix.lock: every hex entry lists its deps (by app name). The roots are the deps of the project's mix.exs and, for an
 * umbrella, of every apps/<app>/mix.exs (as parseManifestWithFiles reads them). Packages are named by their Hex
 * package name (`hex: :hpack_erl`), as the inventory names them. Without a readable mix.exs there are no roots.
 */
export function mixLockGraph(lockPath: string, content: string, files: ManifestFiles = NO_FILES): ChainGraph {
  const dir = dirPrefix(lockPath);
  const nodes = new Map<string, ChainGraphNode>();
  for (const e of parseMixLock(lockPath, content)) {
    if (e.kind === 'hex') nodes.set(e.app, { name: e.name, version: e.version, children: e.deps.map((d) => d.app) });
    else if (e.kind === 'git') nodes.set(e.app, { name: e.app, version: e.ref, children: [] });
  }
  const manifests = [`${dir}mix.exs`, ...files.listDirs(`${dir}apps`).map((a) => `${dir}apps/${a}/mix.exs`)];
  const roots = new Set<string>();
  for (const m of manifests) {
    const c = files.read(m);
    if (c === undefined) continue;
    for (const d of parseMixExs(m, c)) roots.add(d.app);
  }
  return { nodes, importers: [{ deps: [...roots].sort(cmp).map((node) => ({ node })) }] };
}
