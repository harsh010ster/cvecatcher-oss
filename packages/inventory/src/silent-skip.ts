/**
 * Silent-skip detector. "No silent misses on what we scan": after inventory, every file the dependency-file
 * matcher recognises (isDependencyFile) must be accounted for:
 *   - read:     at least one component is attributed to it (manifestPath or declaredIn.path);
 *   - gap:      a typed gap (Sbom.gaps[].path) or a coverage-gap line names it;
 *   - empty:    a reader marked it as declaring nothing (`empty`), or it visibly declares no dependency (see EMPTY);
 *   - covered:  it is read through another file that was accounted for: a manifest whose lockfile (same directory or a
 *               workspace root above) was read, or build configuration read together with its build (SUPPORT);
 *   - silent:   none of the above. That is a bug: a reader skipped a file without saying so (differential 2026-11-29
 *               B2: ragflow requirements files with no component and no gap).
 *
 * Pure apart from listDependencyFiles (a directory walk). Deterministic: paths sorted by code point. Never reads or
 * logs more than the file names and the few bytes the EMPTY checks look at; nothing of a file's content is returned.
 */
import { readdir, readFile, stat } from 'node:fs/promises';
import { join } from 'node:path';
import type { CoverageGap, Sbom } from '@cvecatcher/contracts';
import { isDependencyFile } from './dependency-files.js';
import { DEFAULT_SKIP_DIRS } from './reconcile.js';

export type DependencyFileStatus = 'read' | 'gap' | 'empty' | 'covered' | 'silent';

export interface DependencyFileAccount {
  path: string;
  status: DependencyFileStatus;
  /** For 'covered': the file or rule that accounts for it (e.g. "package-lock.json", "build configuration"). */
  by?: string;
}

/** A dependency file and, optionally, its text (for the EMPTY checks; files over 256 KiB, or past 64 MiB per walk, are passed without content). */
export interface DependencyFileInput {
  path: string;
  content?: string;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const base = (p: string) => p.slice(p.lastIndexOf('/') + 1);
const dirOf = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
/** The directory itself, then each ancestor up to the root (''), nearest first. */
function dirsUp(dir: string): string[] {
  const out = [dir];
  for (let d = dir; d; ) { d = dirOf(d); out.push(d); }
  return out;
}

/**
 * Build configuration and workspace metadata: read together with the build or lockfile next to it, never a source of
 * components on its own. If that build or lockfile is silent, IT is reported; these files never add noise.
 */
const SUPPORT: readonly RegExp[] = [
  /(^|\/)gradle\.properties$/, /(^|\/)settings\.gradle(\.kts)?$/, /(^|\/)gradle\/[^/]+\.versions\.toml$/, /(^|\/)gradle-wrapper\.properties$/,
  /(^|\/)project\/[^/]+\.(properties|scala)$/,
  /(^|\/)(pnpm-workspace\.yaml|\.yarnrc\.yml|lerna\.json|\.npmrc)$/,
  /(^|\/)(global\.json|NuGet\.config|Directory\.Build\.(props|targets))$/i,
  /(^|\/)(cabal\.project(\.local)?|stack\.yaml)$/,
];

/**
 * Manifest -> lockfiles that pin it, looked for in the manifest's directory and its ancestors (workspaces: a member's
 * package.json is pinned by the root lockfile). A manifest whose lockfile was read is covered by it.
 */
const PAIRS: readonly [RegExp, readonly string[]][] = [
  [/^package\.json$/, ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb', 'deno.lock']],
  [/^deno\.jsonc?$/, ['deno.lock']],
  [/^Cargo\.toml$/, ['Cargo.lock']],
  [/^(Gemfile|gems\.rb|[^/]+\.gemspec)$/, ['Gemfile.lock', 'gems.locked']],
  [/^composer\.json$/, ['composer.lock']],
  [/^mix\.exs$/, ['mix.lock']],
  [/^(pyproject\.toml|setup\.py|setup\.cfg)$/, ['uv.lock', 'poetry.lock', 'pdm.lock', 'pylock.toml', 'Pipfile.lock']],
  [/^Pipfile$/, ['Pipfile.lock']],
  [/^pubspec\.yaml$/, ['pubspec.lock']],
  [/^Package\.swift$/, ['Package.resolved']],
  [/^go\.(sum|work)$/, ['go.mod']],
  [/^DESCRIPTION$/, ['renv.lock']],
  [/\.(csproj|fsproj|vbproj)$/, ['packages.lock.json']],
  [/^(build\.gradle(\.kts)?)$/, ['gradle.lockfile']],
  [/^[^/]+\.cabal$/, ['cabal.project.freeze', 'stack.yaml.lock']],
  [/^Podfile$/, ['Podfile.lock']],
  [/^Cartfile$/, ['Cartfile.resolved']],
];

/**
 * Files that visibly declare no dependency (so no component is the correct result). Conservative: anything we are not
 * sure of is NOT empty, so it stays visible as silent.
 */
function declaresNothing(path: string, content: string | undefined): boolean {
  if (content === undefined) return false;
  const b = base(path);
  const text = content.replace(/^﻿/, '');
  if (b === 'package.json' || b === 'composer.json') {
    try {
      const j = JSON.parse(text) as Record<string, unknown>;
      const keys = b === 'package.json'
        ? ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies', 'bundleDependencies', 'bundledDependencies']
        : ['require', 'require-dev'];
      return keys.every((k) => { const v = j[k]; return v === undefined || (typeof v === 'object' && v !== null && Object.keys(v).length === 0); });
    } catch { return false; }
  }
  if (/requirements[^/]*\.(txt|in)$/i.test(b) || /(^|\/)requirements\/[^/]+\.(txt|in)$/i.test(path)) {
    // Only comments, blank lines and pip options that add nothing by themselves (--index-url, --hash continuations).
    return text.split(/\r?\n/).every((l) => { const t = l.replace(/(^|\s)#.*$/, '').trim(); return !t || /^--?(index-url|extra-index-url|trusted-host|find-links|no-index|pre|prefer-binary|only-binary|no-binary)\b/.test(t) || t === '\\'; });
  }
  if (b === 'packages.lock.json' || b === 'package-lock.json' || b === 'npm-shrinkwrap.json') {
    // A NuGet lock whose every target framework is empty; an npm lock with no package besides the root project.
    try {
      const j = JSON.parse(text) as { dependencies?: Record<string, unknown>; packages?: Record<string, unknown> };
      if (b === 'packages.lock.json') return !!j.dependencies && Object.values(j.dependencies).every((t) => !!t && typeof t === 'object' && Object.keys(t).length === 0);
      return Object.keys(j.packages ?? {}).every((k) => k === '') && Object.keys(j.dependencies ?? {}).length === 0;
    } catch { return false; }
  }
  if (b === 'pom.xml') return !/<dependency>|<dependency\s/.test(text);
  if (/^(build|settings)\.gradle(\.kts)?$/.test(b)) return !/\bdependencies\s*\{|\bplatform\s*\(|\bclasspath\s*\(/.test(text);
  if (b === 'go.mod') return !/^\s*(require|toolchain)\b/m.test(text) && !/^\s*go\s+\d/m.test(text);
  if (b === 'Cargo.toml') return !/^\s*\[(workspace\.)?(dev-|build-)?dependencies|^\s*\[target\..*dependencies/m.test(text);
  if (/\.(csproj|fsproj|vbproj)$/.test(b) || b === 'Directory.Packages.props') return !/<PackageReference\b|<PackageVersion\b|<FrameworkReference\b/i.test(text);
  if (b === 'Gemfile' || b === 'gems.rb') return !/^\s*gem\s/m.test(text) && !/^\s*gemspec\b/m.test(text);
  // A workflow / composite action whose every `uses:` is a local path (./...) references no third-party action.
  if (/(^|\/)\.github\/(workflows\/[^/]+|actions\/.+\/action)\.ya?ml$/i.test(path) || /^action\.ya?ml$/i.test(b)) {
    const uses = [...text.matchAll(/^\s*-?\s*uses\s*:\s*['"]?([^'"\s#]+)/gm)].map((m) => m[1]!);
    return uses.every((u) => u.startsWith('./'));
  }
  return false;
}

function coveredOf(f: DependencyFileInput, files: readonly DependencyFileInput[], accounted: (p: string) => boolean, present: ReadonlySet<string>, o: AccountOptions): string | undefined {
  if (SUPPORT.some((r) => r.test(f.path))) return 'build configuration';
  const by = o.covered?.get(f.path) ?? coveredByRelated(f, files, accounted, present);
  if (by) return by;
  const b = base(f.path);
  for (const [re, locks] of PAIRS) {
    if (!re.test(b)) continue;
    for (const d of dirsUp(dirOf(f.path))) {
      const hit = locks.map((l) => (d ? `${d}/${l}` : l)).find((l) => present.has(l) && accounted(l));
      if (hit) return hit;
    }
  }
  return undefined;
}

/** Gradle (settings.gradle) and sbt (build.sbt) build roots: build scripts below one are read by its resolver. */
const GRADLE_SCRIPT = /(^|\/)build\.gradle(\.kts)?$/;
const GRADLE_FAMILY = /(^|\/)(build\.gradle(\.kts)?|gradle\.lockfile|[^/]+\.versions\.toml|dependencies\/[^/]+\.txt)$/;
const SBT_SCRIPT = /(^|\/)(project\/[^/]+\.(sbt|scala)|[^/]+\.sbt)$/;
const REQ = /(^|\/)([^/]*requirements[^/]*|requirements\/[^/]+)\.(txt|in)$/i;
const escapeRe = (x: string) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Covered through a related file (beyond the lockfile PAIRS):
 *   - a Gradle build script, when anything of the same Gradle build (nearest settings.gradle above, else its own
 *     directory) was read or named: the static resolver reads all of a build's scripts and attributes packages to the
 *     catalog or the declaring script;
 *   - an sbt build file (project/plugins.sbt, project/*.scala), when its build (build.sbt above) was read or named;
 *   - a pip-compile input `x.in`, when its compiled `x.txt` next to it was read;
 *   - a requirements file that only includes others (`-r requirements.txt`), when every include was accounted for;
 *   - a Python project manifest a read requirements file was compiled from (`# via name (pyproject.toml)`,
 *     `uv pip compile pyproject.toml`), and setup.py / setup.cfg next to an accounted pyproject.toml.
 */
function coveredByRelated(f: DependencyFileInput, files: readonly DependencyFileInput[], accounted: (p: string) => boolean, present: ReadonlySet<string>): string | undefined {
  const p = f.path;
  const dir = dirOf(p);
  const under = (root: string, x: string) => root === '' || x.startsWith(`${root}/`);
  if (GRADLE_SCRIPT.test(p)) {
    // Nearest settings root first, then the builds that include it (build-logic is an included build of the main one).
    const settingsOf = (d: string) => ['settings.gradle', 'settings.gradle.kts'].map((n) => (d ? `${d}/${n}` : n)).find((x) => present.has(x));
    const all = dirsUp(dir).filter((d) => settingsOf(d) !== undefined);
    // An outer build counts only when its settings file includes the inner one (`includeBuild("build-logic")`).
    const roots: string[] = [];
    for (const d of all) {
      const inner = roots[roots.length - 1];
      if (inner !== undefined) {
        const rel = d ? inner.slice(d.length + 1) : inner;
        const text = files.find((x) => x.path === settingsOf(d))?.content ?? '';
        if (!new RegExp(`includeBuild\\s*\\(?\\s*["'](?:\\./)?${escapeRe(rel)}/?["']`).test(text)) break;
      }
      roots.push(d);
    }
    for (const root of roots.length ? roots : [dir]) {
      const hit = files.find((x) => x.path !== p && under(root, x.path) && GRADLE_FAMILY.test(x.path) && accounted(x.path));
      if (hit) return `Gradle build ${root || '(repository root)'}`;
    }
  }
  if (SBT_SCRIPT.test(p)) {
    const root = dirsUp(dir).find((d) => present.has(d ? `${d}/build.sbt` : 'build.sbt'));
    if (root !== undefined && accounted(root ? `${root}/build.sbt` : 'build.sbt')) return `sbt build ${root || '(repository root)'}`;
  }
  if (/(^|\/)Directory\.Packages\.props$/i.test(p)) {
    // Central package management: the versions it sets are inventoried at the project files below it.
    const hit = files.find((x) => under(dir, x.path) && /\.(cs|fs|vb)proj$|(^|\/)packages(\.[^/]+)?\.lock\.json$/i.test(x.path) && accounted(x.path));
    if (hit) return hit.path;
  }
  if (/\.in$/.test(p) && REQ.test(p)) {
    const txt = p.replace(/\.in$/, '.txt');
    if (present.has(txt) && accounted(txt)) return txt;
  }
  if (REQ.test(p) && f.content !== undefined) {
    const lines = f.content.split(/\r?\n/).map((l) => l.replace(/(^|\s)#.*$/, '').trim()).filter(Boolean);
    const inc = lines.map((l) => /^(?:-r|--requirement|-c|--constraint)\s*=?\s*(\S+)$/.exec(l)?.[1]);
    if (lines.length && inc.every((x) => x !== undefined)) {
      const targets = inc.map((t) => (dir ? `${dir}/${t!}` : t!).replace(/(^|\/)\.\//g, '$1'));
      if (targets.every((t) => present.has(t) && accounted(t))) return targets[0];
    }
  }
  if (/(^|\/)(pyproject\.toml|setup\.py|setup\.cfg)$/.test(p)) {
    const rel = base(p);
    const compiled = files.find((x) => REQ.test(x.path) && accounted(x.path) && x.content !== undefined && (dirOf(x.path) === dir || dirOf(x.path).startsWith(dir ? `${dir}/` : ''))
      && new RegExp(`\\(${escapeRe(dir ? p : rel)}\\)|compile[^\\n]*\\s${escapeRe(dir ? p : rel)}(\\s|$)`, 'm').test(x.content));
    if (compiled) return compiled.path;
    if (rel !== 'pyproject.toml') {
      const pp = dir ? `${dir}/pyproject.toml` : 'pyproject.toml';
      if (present.has(pp) && accounted(pp)) return pp;
    }
  }
  return undefined;
}

/** A coverage-gap line names `path` (as a whole path, not a suffix of a longer one). */
function lineNames(line: string, path: string): boolean {
  let i = line.indexOf(path);
  while (i >= 0) {
    const before = i === 0 ? ' ' : line[i - 1]!;
    const after = line[i + path.length] ?? ' ';
    if (!/[A-Za-z0-9_./-]/.test(before) && !/[A-Za-z0-9_-]/.test(after) && !(after === '.' && /[A-Za-z0-9]/.test(line[i + path.length + 1] ?? ''))) return true;
    i = line.indexOf(path, i + 1);
  }
  return false;
}

export interface AccountOptions {
  /** Paths a reader read and found to declare nothing (the explicit "empty" mark). */
  empty?: ReadonlySet<string>;
  /**
   * Paths another component already accounts for, with what covers them: the census's WP-84 `onCovered` (a project
   * directory installed by a read requirements/lock file, `-e ./superset-core`).
   */
  covered?: ReadonlyMap<string, string>;
}

/** Accounts for every dependency file of a checkout against the SBOM built from it. Sorted by path. */
export function accountDependencyFiles(sbom: Sbom, files: readonly DependencyFileInput[], o: AccountOptions = {}): DependencyFileAccount[] {
  const read = new Set<string>();
  for (const a of sbom.components) {
    if (a.location.manifestPath) read.add(a.location.manifestPath);
    if (a.location.declaredIn?.path) read.add(a.location.declaredIn.path);
  }
  const gapPaths = new Set((sbom.gaps ?? []).flatMap((g) => (g.path ? [g.path] : [])));
  const lines = [...(sbom.coverageGaps ?? []), ...(sbom.gaps ?? []).map((g) => g.detail)];
  const present = new Set(files.map((f) => f.path));

  const first = new Map<string, DependencyFileAccount>();
  for (const f of [...files].sort((a, b) => cmp(a.path, b.path))) {
    const p = f.path;
    if (read.has(p)) first.set(p, { path: p, status: 'read' });
    else if (gapPaths.has(p) || lines.some((l) => lineNames(l, p))) first.set(p, { path: p, status: 'gap' });
    else if (o.empty?.has(p) || declaresNothing(p, f.content)) first.set(p, { path: p, status: 'empty' });
  }
  // Covered files account for others too (setup.py next to a pyproject.toml a compiled requirements file covers):
  // repeat until nothing changes. Each round only adds, so this ends after at most files.length rounds.
  const coveredBy = new Map<string, string>();
  const accounted = (p: string) => (first.has(p) && first.get(p)!.status !== 'empty') || coveredBy.has(p);
  const pending = [...files].sort((a, b) => cmp(a.path, b.path)).filter((f) => !first.has(f.path));
  for (let changed = true; changed; ) {
    changed = false;
    for (const f of pending) {
      if (coveredBy.has(f.path)) continue;
      const by = coveredOf(f, files, accounted, present, o);
      if (by) { coveredBy.set(f.path, by); changed = true; }
    }
  }
  const out: DependencyFileAccount[] = [];
  for (const f of [...files].sort((a, b) => cmp(a.path, b.path))) {
    const done = first.get(f.path);
    const by = coveredBy.get(f.path);
    out.push(done ?? (by ? { path: f.path, status: 'covered', by } : { path: f.path, status: 'silent' }));
  }
  return out;
}

/** The silent files only (each is a reader bug or a missing gap). */
export function silentSkips(sbom: Sbom, files: readonly DependencyFileInput[], o: AccountOptions = {}): string[] {
  return accountDependencyFiles(sbom, files, o).filter((a) => a.status === 'silent').map((a) => a.path);
}

/**
 * Typed gaps for silent files, so a scan never ends with a silent miss even before the reader is fixed. Wording keeps
 * classifyGapLine's 'unread-manifest' kind for the text line.
 */
export function silentSkipGaps(silent: readonly string[]): CoverageGap[] {
  return [...silent].sort(cmp).map((path) => ({
    kind: 'unread-manifest' as const, path, count: 1,
    detail: `${path}: dependency file not read: no component and no named gap came from it (silent-skip detector)`,
  }));
}

/** Largest file whose content the EMPTY checks read. */
const MAX_CONTENT = 256 * 1024;
/** Total text held for one walk (a monorepo with thousands of lockfiles must not hold gigabytes; integrator review). */
const MAX_TOTAL_CONTENT = 64 * 1024 * 1024;

/**
 * Dependency files of a checkout (isDependencyFile), with their text for the EMPTY checks. Skips the inventory's skip
 * dirs (node_modules, .git, vendor, ...), symlinks and `excluded` paths, like the readers do.
 */
export async function listDependencyFiles(root: string, excluded: (rel: string) => boolean = () => false): Promise<DependencyFileInput[]> {
  const out: DependencyFileInput[] = [];
  let held = 0;
  const walk = async (dir: string, rel: string): Promise<void> => {
    let entries;
    try { entries = await readdir(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => cmp(a.name, b.name))) {
      const r = rel ? `${rel}/${e.name}` : e.name;
      if (excluded(r)) continue;
      if (e.isDirectory()) {
        if (!DEFAULT_SKIP_DIRS.has(e.name) || (e.name === 'vendor')) await walk(join(dir, e.name), r);
      } else if (e.isFile() && isDependencyFile(r)) {
        const full = join(dir, e.name);
        let content: string | undefined;
        try {
          const size = (await stat(full)).size;
          if (size <= MAX_CONTENT && held + size <= MAX_TOTAL_CONTENT) {
            content = await readFile(full, 'utf8');
            held += size;
          }
        } catch { /* vanished */ }
        out.push({ path: r, ...(content !== undefined ? { content } : {}) });
      }
    }
  };
  await walk(root, '');
  return out;
}
