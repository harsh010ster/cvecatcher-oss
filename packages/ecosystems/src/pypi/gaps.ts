/**
 * What a PyPI manifest declares that reader-first inventory cannot check, as named coverage-gap lines.
 *
 * With cdxgen off for PyPI, our readers are the only source of PyPI packages, so nothing a manifest declares may
 * disappear silently (golden corpus: pipenv docs/requirements.txt ranges, superset `-e ./superset-core`,
 * RELEASING/requirements.txt). Lines are deterministic (sorted, at most MAX_LISTED names each) and never contain URLs
 * (they may carry credentials) or absolute paths (they may name a home directory).
 *
 * - Requirements files (`requirementsGaps`): a file that is not a complete lock (neither pip-compile / uv output
 *   nor `--hash` on every line), whose pinned packages' dependencies are not inventoried; unpinned requirements (ranges, or no version) that no `-c` constraint
 *   pins; VCS/URL requirements; local and editable projects; `-r` / `-c` targets that cannot be read.
 * - Lockfiles (`pypiLockfileGaps`): packages from git, URLs or local paths (`nonRegistry`), which have no registry
 *   release to match.
 * - Project manifests without a lockfile (`pythonProjectGaps`): pyproject.toml, setup.py, setup.cfg and Pipfile
 *   declare ranges; without uv.lock / poetry.lock / pdm.lock / Pipfile.lock / pylock.toml the installed versions are
 *   unknown. Inventory's manifest census wires this (it is not a manifest the PyPI reader source sees).
 */
import type { CoverageGap, ManifestDeclaration } from '@cvecatcher/contracts';
import { NO_FILES, type ManifestFiles } from '../npm/lockfiles.js';
import { cmpStr } from '../npm/upgrade.js';
import { declaredPythonDeps, isPypiLockfile, parsePypiLockfile } from './lockfiles.js';
import { normalizePypiName, parsePep508 } from './pep508.js';
import { hasCompiledSibling, isCompleteRequirementsLock, isRequirementsFile, parseRequirementsTxt, resolveTarget, scanRequirements } from './requirements.js';

/** Names listed per gap line; the rest are counted ("+3 more"). */
export const MAX_LISTED = 10;

function listed(items: readonly string[]): string {
  const uniq = [...new Set(items)].sort(cmpStr);
  const head = uniq.slice(0, MAX_LISTED).join(', ');
  return uniq.length > MAX_LISTED ? `${head}, +${uniq.length - MAX_LISTED} more` : head;
}

function basename(p: string): string {
  return p.split(/[\\/]/).pop() ?? p;
}

/** A path as written, unless absolute (could name a home directory). */
function safePath(text: string): string {
  return /^(\/|~|[A-Za-z]:[\\/])/.test(text) ? '<absolute path>' : text;
}

/** `-e ./core` / `./pkg` / `file:../x` as written, without credentials or absolute paths. */
function safeLocal(text: string): string {
  const editable = text.startsWith('-e ');
  const target = (editable ? text.slice(3) : text).replace(/^file:(\/\/)?/i, '').replace(/[#?].*$/, '').replace(/\[[^\]]*\]$/, '');
  return `${editable ? '-e ' : ''}${safePath(target)}`;
}

/** Gap lines for a requirements file. `files` lets `-c` constraints resolve ranges (as the parser does). */
export function requirementsGaps(manifestPath: string, content: string, files: ManifestFiles = NO_FILES): string[] {
  const scan = scanRequirements(content);
  // A pip-compile input (`base.in`) next to its compiled output (`base.txt`): the output pins every range and lists
  // the editable projects, so only the input's unreadable includes are worth a line.
  const inputOnly = hasCompiledSibling(manifestPath, files);
  const decls = parseRequirementsTxt(manifestPath, content, files).filter((d) => d.manifestPath === manifestPath && d.role !== 'constraint');
  const pinned = new Set(decls.filter((d) => d.resolved).map((d) => d.name));
  const unpinned: string[] = [];
  const urls: string[] = [];
  for (const d of decls) {
    if (d.resolved) continue;
    if (d.constraint.startsWith('@')) urls.push(d.name);
    else if (!pinned.has(d.name)) unpinned.push(d.name);
  }
  const local: string[] = [];
  for (const s of scan.skipped) {
    if (s.kind === 'url') urls.push(s.name ?? 'a requirement without a name');
    else local.push(safeLocal(s.text));
  }
  const gaps: string[] = [];
  const n = (xs: readonly string[]) => new Set(xs).size;
  if (inputOnly) { unpinned.length = 0; urls.length = 0; local.length = 0; }
  // A file that is not a complete lock names only some packages; what they depend on is never inventoried.
  if (!inputOnly && !isCompleteRequirementsLock(scan, manifestPath, files) && pinned.size) gaps.push(transitiveLine(manifestPath, pinned));
  if (unpinned.length) {
    gaps.push(`${manifestPath}: ${n(unpinned)} PyPI requirements are not pinned (version ranges), so the installed versions are unknown and were not checked (${listed(unpinned)})`);
  }
  if (urls.length) {
    gaps.push(`${manifestPath}: ${urls.length} PyPI requirements from VCS or URLs have no registry version and were not checked (${listed(urls)})`);
  }
  if (local.length) {
    const why = scan.compiled
      ? 'their dependencies are pinned in this file'
      : 'their own dependencies (pyproject.toml, setup.py, setup.cfg) are inventoried only where a lockfile pins them';
    gaps.push(`${manifestPath}: ${local.length} local or editable projects are not PyPI packages and were not checked; ${why} (${listed(local)})`);
  }
  // Includes the scan could not follow: remote files are never fetched; missing files are named.
  const unreadable: string[] = [];
  for (const t of [...scan.includes, ...scan.constraints]) {
    const target = resolveTarget(manifestPath, t);
    if (!target) { unreadable.push(/^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? '<remote file>' : safePath(t)); continue; }
    // Without repository access nothing can be judged: the reader skipped the include, it did not lose it.
    if (files !== NO_FILES && files.read(target) === undefined) unreadable.push(t);
  }
  if (unreadable.length) {
    gaps.push(`${manifestPath}: ${n(unreadable)} -r/-c files could not be read, so the requirements in them were not inventoried (${listed(unreadable)})`);
  }
  return gaps;
}

function transitiveLine(manifestPath: string, pinned: ReadonlySet<string>): string {
  const these = pinned.size === 1 ? 'this package' : `these ${pinned.size} packages`;
  return `${manifestPath}: PyPI requirements are not a complete lock: dependencies of ${these} were not checked (${listed([...pinned])})`;
}

/**
 * WP-134 (differential 2026-11-29 cluster 1, D8 home-assistant): the typed gap for the indirect dependencies of a
 * requirements file's pins that no lock lists and nothing resolved. `count` is the number of pins whose dependencies
 * are unknown; `packages` names them (normalised, sorted) so a size estimate can look up their dependency counts.
 * `detail` is exactly requirementsGaps' line, so Sbom.gaps de-duplicates against the text gap (withTypedGaps).
 * Undefined when the file is a complete lock, a pip-compile input next to its output, or pins nothing.
 * WP-131's resolver sandbox resolves these pins when it is on; then this gap is not emitted by the caller.
 */
export function requirementsTransitiveGap(manifestPath: string, content: string, files: ManifestFiles = NO_FILES): (CoverageGap & { packages: { name: string; version: string }[] }) | undefined {
  if (!isRequirementsFile(manifestPath) || hasCompiledSibling(manifestPath, files)) return undefined;
  const scan = scanRequirements(content);
  if (isCompleteRequirementsLock(scan, manifestPath, files)) return undefined;
  const decls = parseRequirementsTxt(manifestPath, content, files).filter((d) => d.manifestPath === manifestPath && d.role !== 'constraint' && d.resolved);
  if (!decls.length) return undefined;
  const pinned = new Set(decls.map((d) => d.name));
  const packages = [...new Map(decls.map((d) => [`${normalizePypiName(d.name)}@${d.resolved!}`, { name: normalizePypiName(d.name), version: d.resolved! }])).values()]
    .sort((a, b) => cmpStr(`${a.name}@${a.version}`, `${b.name}@${b.version}`));
  return { kind: 'not-inventoried', path: manifestPath, ecosystem: 'pypi', count: pinned.size, detail: transitiveLine(manifestPath, pinned), packages };
}

/** Gap lines for a uv / poetry / pdm / Pipfile / pylock lockfile: packages with no registry release. */
export function pypiLockfileGaps(lockPath: string, content: string, files: ManifestFiles = NO_FILES): string[] {
  const decls = parsePypiLockfile(lockPath, content, files) as (ManifestDeclaration & { nonRegistry?: boolean })[];
  // One version locked both from the registry and from a URL (paperless-ngx psycopg-c: PyPI for one platform, a
  // project-built wheel for others) is checked through the registry entry: not a gap.
  const registry = new Set(decls.filter((d) => !d.nonRegistry && d.resolved).map((d) => `${d.name}@${d.resolved}`));
  const names = decls.filter((d) => d.nonRegistry && !registry.has(`${d.name}@${d.resolved ?? ''}`)).map((d) => d.name);
  if (!names.length) return [];
  return [`${lockPath}: ${new Set(names).size} PyPI packages from git, URLs or local paths have no registry release and were not checked (${listed(names)})`];
}

/** Project manifests that declare PyPI dependencies but pin nothing. */
export const PYTHON_PROJECT_MANIFEST = /(^|\/)(pyproject\.toml|setup\.py|setup\.cfg|Pipfile)$/;

/** Lockfile names that pin a Python project's dependencies (in its directory or above). */
export const PYTHON_LOCKFILE_NAMES: readonly string[] = ['uv.lock', 'poetry.lock', 'pdm.lock', 'Pipfile.lock', 'pylock.toml'];

/** PEP 508 string literals of a Python literal (`["a>=1", 'b']`, `{"extra": ["c"]}`), in order. */
function requirementStrings(source: string): string[] {
  // Every quoted string in order; dict keys (`{"tests": [...]}` in extras_require) are extra names, not requirements.
  const out: string[] = [];
  for (const m of source.matchAll(/(["'])((?:(?!\1)[^\\\n]|\\.)*)\1/g)) {
    if (/^\s*:/.test(source.slice(m.index + m[0].length))) continue;
    if (parsePep508(m[2]!) !== null) out.push(m[2]!);
  }
  return out;
}

/** The bracketed value after `key=` / `key =` in setup.py (`install_requires=[...]`), balanced; undefined if not literal. */
function literalAfter(source: string, key: string): string | undefined {
  const m = new RegExp(`\\b${key}\\s*=\\s*([\\[{(])`).exec(source);
  if (!m) return undefined;
  const open = m[1]!;
  const close = open === '[' ? ']' : open === '{' ? '}' : ')';
  let depth = 0;
  for (let i = m.index + m[0].length - 1; i < source.length; i++) {
    const c = source[i]!;
    if (c === '"' || c === "'") {
      const end = source.indexOf(c, i + 1);
      if (end < 0) return undefined;
      i = end;
      continue;
    }
    if (c === '#') { const nl = source.indexOf('\n', i); i = nl < 0 ? source.length : nl; continue; }
    if (c === open) depth++;
    else if (c === close && --depth === 0) return source.slice(m.index + m[0].length - 1, i + 1);
  }
  return undefined;
}

/** setup.cfg: `install_requires` in [options] and every key of [options.extras_require] (INI multi-line values). */
function setupCfgRequirements(content: string): string[] {
  const out: string[] = [];
  let section = '';
  let collecting = false;
  for (const raw of content.replace(/\r\n?/g, '\n').split('\n')) {
    const line = raw.replace(/\s[#;].*$/, '');
    const h = /^\s*\[([^\]]+)\]\s*$/.exec(line);
    if (h) { section = h[1]!.trim().toLowerCase(); collecting = false; continue; }
    if (/^\s*[#;]/.test(raw) || !line.trim()) continue;
    const kv = /^([A-Za-z0-9_.-]+)\s*[=:]\s*(.*)$/.exec(line);
    if (kv && !/^\s/.test(line)) {
      collecting = (section === 'options' && kv[1]!.toLowerCase() === 'install_requires') || section === 'options.extras_require';
      if (collecting && kv[2]!.trim()) out.push(...kv[2]!.split(';')[0]!.split(',').map((s) => s.trim()).filter(Boolean));
      continue;
    }
    if (collecting && /^\s/.test(line)) out.push(line.trim());
  }
  return out.filter((s) => parsePep508(s) !== null);
}

/**
 * Number of PyPI dependencies a pyproject.toml / setup.py / setup.cfg / Pipfile declares (names, de-duplicated),
 * read without executing anything; undefined when it cannot be read statically (a setup.py computing its list,
 * invalid TOML). Local path / VCS entries count: they are not inventoried either.
 */
export function pythonProjectDependencyCount(path: string, content: string): number | undefined {
  const file = basename(path);
  let names: string[];
  if (file === 'pyproject.toml' || file === 'Pipfile') {
    try { names = declaredPythonDeps(path, content).map((d) => d.name); } catch { return undefined; }
  } else if (file === 'setup.cfg') {
    names = setupCfgRequirements(content).map((s) => parsePep508(s)!.name);
  } else if (file === 'setup.py') {
    const lists = ['install_requires', 'extras_require', 'tests_require'].map((k) => literalAfter(content, k));
    const computed = /\binstall_requires\s*=/.test(content) && lists[0] === undefined;
    if (computed) return undefined;
    names = lists.flatMap((l) => (l ? requirementStrings(l) : [])).map((s) => parsePep508(s)!.name);
  } else {
    return undefined;
  }
  return new Set(names.map(normalizePypiName)).size;
}

/**
 * Gap line for a Python project manifest with no PyPI lockfile in its directory or above (`hasLockfile`), or [] when
 * it declares nothing. A requirements file that compiles this project (`# via <name> (pyproject.toml)`) does not
 * count as its lockfile here: the census decides that from the components attributed under the directory.
 */
export function pythonProjectGaps(path: string, content: string, hasLockfile: boolean): string[] {
  if (hasLockfile || !PYTHON_PROJECT_MANIFEST.test(path)) return [];
  const n = pythonProjectDependencyCount(path, content);
  if (n === 0) return [];
  const what = n === undefined ? 'PyPI dependencies (computed at build time, not read statically)' : `${n} PyPI dependencies`;
  return [`${path}: no lockfile pins these ${what}, so they were not inventoried`];
}

/** Every gap line our readers know for a PyPI file (requirements file, lockfile); [] for other files. */
export function pypiCoverageGaps(path: string, content: string, files: ManifestFiles = NO_FILES): string[] {
  if (isPypiLockfile(path)) return pypiLockfileGaps(path, content, files);
  if (isRequirementsFile(path)) return requirementsGaps(path, content, files);
  return [];
}
