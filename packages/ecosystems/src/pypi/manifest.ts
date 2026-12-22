import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { ManifestParseError } from '../npm/manifest.js';
import { cmpStr } from '../npm/upgrade.js';
import { NO_FILES, type ManifestFiles } from '../npm/lockfiles.js';
import { parseToml, TomlError, type TomlTable, type TomlValue } from './toml.js';
import { normalizePypiName, parsePep508, pinnedVersion } from './pep508.js';
import { isRequirementsFile, parseRequirementsTxt } from './requirements.js';
import { isPylockFile, parsePylock } from './lockfiles.js';

export { normalizePypiName, parsePep508, pinnedVersion, type Pep508Requirement } from './pep508.js';
export { isRequirementsFile, isDevRequirementsFile, parseRequirementsTxt } from './requirements.js';

function basename(p: string): string {
  return p.split(/[\\/]/).pop() ?? p;
}

function str(v: TomlValue | undefined): string | undefined {
  return typeof v === 'string' ? v : undefined;
}
function table(v: TomlValue | undefined): TomlTable | undefined {
  return typeof v === 'object' && v !== null && !Array.isArray(v) ? v : undefined;
}

/** Poetry dependency value: "^1.2" | { version = "^1.2", ... } | [ {version, markers}, ... ] | { git = ... }. */
function poetryConstraint(v: TomlValue): string | null {
  if (typeof v === 'string') return v;
  const t = table(v);
  if (t) {
    const version = str(t.version);
    if (version !== undefined) return version;
    for (const k of ['git', 'url', 'path'] as const) {
      const ref = str(t[k]);
      if (ref !== undefined) return `@ ${ref}`;
    }
    return '*';
  }
  if (Array.isArray(v)) {
    // Multiple-constraint dependency: keep all distinct versions, joined as Poetry writes them.
    const versions = [...new Set(v.map((e) => str(table(e)?.version)).filter((x): x is string => x !== undefined))];
    return versions.length ? versions.join(' || ') : '*';
  }
  return null;
}

interface Declared { name: string; constraint: string }

function pyprojectDeps(doc: TomlTable): Declared[] {
  const out: Declared[] = [];
  const project = table(doc.project);
  const addPep508 = (list: TomlValue | undefined) => {
    if (!Array.isArray(list)) return;
    for (const e of list) {
      const r = typeof e === 'string' ? parsePep508(e) : null;
      if (r) out.push({ name: r.name, constraint: r.specifier });
    }
  };
  // PEP 621
  addPep508(project?.dependencies);
  const optional = table(project?.['optional-dependencies']);
  if (optional) for (const k of Object.keys(optional).sort(cmpStr)) addPep508(optional[k]);
  // PEP 735 dependency groups (entries may also be {include-group = "..."}; those are skipped)
  const groups = table(doc['dependency-groups']);
  if (groups) for (const k of Object.keys(groups).sort(cmpStr)) addPep508(groups[k]);
  // Poetry
  const poetry = table(table(doc.tool)?.poetry);
  const addPoetry = (deps: TomlTable | undefined) => {
    if (!deps) return;
    for (const [name, v] of Object.entries(deps)) {
      if (name.toLowerCase() === 'python') continue;
      const c = poetryConstraint(v);
      if (c !== null) out.push({ name: normalizePypiName(name), constraint: c });
    }
  };
  addPoetry(table(poetry?.dependencies));
  addPoetry(table(poetry?.['dev-dependencies']));
  const pgroups = table(poetry?.group);
  if (pgroups) for (const g of Object.keys(pgroups).sort(cmpStr)) addPoetry(table(table(pgroups[g])?.dependencies));
  return out;
}

interface Locked { name: string; version: string; parentRanges: string[] }

/** poetry.lock / uv.lock / pdm.lock: [[package]] tables with name + version (+ dependencies). */
function readPyLock(path: string, content: string): Locked[] {
  let doc: TomlTable;
  try { doc = parseToml(content); } catch (e) { throw new ManifestParseError(path, e instanceof TomlError ? e.message : 'invalid TOML'); }
  const pkgs = Array.isArray(doc.package) ? doc.package.map(table).filter((t): t is TomlTable => !!t) : [];
  const ranges = new Map<string, string[]>();
  for (const p of pkgs) {
    const deps = p.dependencies;
    if (table(deps)) {
      // Poetry: [package.dependencies] name = "constraint" | { version = ... }
      for (const [n, v] of Object.entries(table(deps)!)) {
        const c = poetryConstraint(v);
        if (c !== null) ranges.set(normalizePypiName(n), [...(ranges.get(normalizePypiName(n)) ?? []), c]);
      }
    } else if (Array.isArray(deps)) {
      // uv: dependencies = [{ name = "x" }, ...] or pdm: ["x>=1"]
      for (const d of deps) {
        const r = typeof d === 'string' ? parsePep508(d) : null;
        if (r) ranges.set(r.name, [...(ranges.get(r.name) ?? []), r.specifier || '*']);
      }
    }
  }
  const out: Locked[] = [];
  for (const p of pkgs) {
    const name = str(p.name);
    const version = str(p.version);
    if (!name || !version) continue;
    // uv lists the project itself as a virtual/editable package.
    const src = table(p.source);
    if (src && (src.virtual !== undefined || src.editable !== undefined)) continue;
    const n = normalizePypiName(name);
    out.push({ name: n, version, parentRanges: ranges.get(n) ?? [] });
  }
  return out;
}

const LOCKFILES = new Set(['poetry.lock', 'uv.lock', 'pdm.lock']);

/**
 * Parse a PyPI manifest: requirements*.txt, pyproject.toml (PEP 621, PEP 735 groups, Poetry), optionally with
 * a poetry.lock (uv.lock and pdm.lock share the [[package]] shape), or a lockfile on its own (all transitive,
 * since a lockfile alone does not say which packages are direct). Names are PEP 503-normalized.
 * Output is sorted and de-duplicated, so it is deterministic.
 */
export function parsePypiManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
  return parsePypiManifestWithFiles(manifestPath, content, NO_FILES, lockfile);
}

/**
 * parsePypiManifest with read-only repository access: requirements files follow `-c` / `-r` targets, and
 * pylock.toml finds its sibling Pipfile / pyproject.toml for direct flags.
 */
export function parsePypiManifestWithFiles(
  manifestPath: string, content: string, files: ManifestFiles = NO_FILES, lockfile?: { path: string; content: string },
): ManifestDeclaration[] {
  const file = basename(manifestPath).toLowerCase();
  if (isPylockFile(manifestPath)) return parsePylock(manifestPath, content, files);
  let declared: Declared[] = [];
  let locked: Locked[] | null = null;
  if (LOCKFILES.has(file)) {
    locked = readPyLock(manifestPath, content);
  } else if (file === 'pyproject.toml') {
    let doc: TomlTable;
    try { doc = parseToml(content); } catch (e) { throw new ManifestParseError(manifestPath, e instanceof TomlError ? e.message : 'invalid TOML'); }
    declared = pyprojectDeps(doc);
    if (lockfile) locked = readPyLock(lockfile.path, lockfile.content);
  } else if (isRequirementsFile(manifestPath) || file.endsWith('.txt')) {
    return dedupeSort(parseRequirementsTxt(manifestPath, content, files));
  } else {
    throw new ManifestParseError(manifestPath, 'unsupported PyPI manifest');
  }

  const lockedByName = new Map<string, string>();
  for (const l of locked ?? []) if (!lockedByName.has(l.name)) lockedByName.set(l.name, l.version);
  const out: ManifestDeclaration[] = [];
  const directNames = new Set<string>();
  for (const d of declared) {
    directNames.add(d.name);
    const resolved = lockedByName.get(d.name) ?? pinnedVersion(d.constraint);
    out.push({ name: d.name, constraint: d.constraint, ...(resolved ? { resolved } : {}), direct: true, manifestPath });
  }
  for (const l of locked ?? []) {
    if (directNames.has(l.name)) continue;
    const distinct = [...new Set(l.parentRanges)];
    out.push({ name: l.name, constraint: distinct.length === 1 ? distinct[0]! : `==${l.version}`, resolved: l.version, direct: false, manifestPath });
  }
  return dedupeSort(out);
}

function dedupeSort(list: ManifestDeclaration[]): ManifestDeclaration[] {
  const sorted = [...list].sort((a, b) =>
    cmpStr(a.name, b.name) || Number(b.direct) - Number(a.direct) || cmpStr(a.resolved ?? '', b.resolved ?? '') || cmpStr(a.constraint, b.constraint)
    || cmpStr(a.manifestPath, b.manifestPath) || cmpStr(a.role ?? '', b.role ?? '') || cmpStr(a.markers ?? '', b.markers ?? ''));
  const seen = new Set<string>();
  return sorted.filter((d) => {
    const k = `${d.name}|${d.direct}|${d.resolved ?? ''}|${d.constraint}|${d.manifestPath}|${d.role ?? ''}|${d.markers ?? ''}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
