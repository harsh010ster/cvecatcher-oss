/**
 * Single-file NuGet manifest parsing (EcosystemAdapter.parseManifest), for reconcile and Fix:
 *  - *.csproj / *.fsproj / *.vbproj and Directory.Build.props/.targets: PackageReference (Version, VersionOverride or
 *    none under central package management). An optional companion file passed as `lockfile` completes it:
 *    the governing Directory.Packages.props (central versions) or the project's packages.lock.json (resolved
 *    versions plus transitive packages).
 *  - Directory.Packages.props: PackageVersion as role 'constraint' (pins only what something references; dogfood:
 *    4 unused entries in jellyfin must not become packages) and GlobalPackageReference as a direct dependency.
 *  - packages.lock.json: Direct / Transitive / CentralTransitive entries of every target framework; Project entries
 *    (the solution's own projects) are skipped.
 *  - packages.config (legacy).
 * Assembly references (`<Reference Include="...">`) are never packages (dogfood 5.6) and are ignored.
 * Package ids keep the spelling of the file; compare them with normalizeNuGetId.
 */
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { ManifestParseError } from '../npm/manifest.js';
import { isRecord } from '../npm/http.js';
import { local, parseXml } from '../maven/xml.js';
import { applyProperties, expandProperties, isTrue, parseMsBuildFile, PropertyBag, type MsBuildFile } from './msbuild.js';

/** NuGet ids are case-insensitive. */
export function normalizeNuGetId(id: string): string {
  return id.trim().toLowerCase();
}

const basename = (p: string) => p.split(/[\\/]/).pop() ?? p;

export function isPackagesLockJson(p: string): boolean { return /^packages(\.[^/\\]+)?\.lock\.json$/i.test(basename(p)); }
export function isDirectoryPackagesProps(p: string): boolean { return /^directory\.packages\.props$/i.test(basename(p)); }
export function isPackagesConfig(p: string): boolean { return /^packages\.config$/i.test(basename(p)); }
export function isMsBuildFile(p: string): boolean { return /\.((cs|fs|vb)proj|props|targets)$/i.test(p); }

/** File names this parser understands (for reconcile's MANIFEST_PATTERNS). */
export function isNuGetManifest(p: string): boolean {
  return isPackagesLockJson(p) || isPackagesConfig(p) || /\.(cs|fs|vb)proj$/i.test(p) || /^directory\.(packages|build)\.(props|targets)$/i.test(basename(p));
}

/**
 * The exact version a NuGet range resolves to without consulting the registry, when it is unambiguous:
 * a bare version ("13.0.1" means >= 13.0.1, and restore picks the lowest applicable, i.e. that version when it
 * exists) or an exact range "[13.0.1]". Floating and interval ranges give undefined.
 */
export function exactNuGetVersion(constraint: string): string | undefined {
  const c = constraint.trim();
  const m = /^\[\s*([^,\]\s]+)\s*\]$/.exec(c);
  const v = m ? m[1]! : c;
  return /^\d+(\.\d+){0,3}(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/.test(v) ? v : undefined;
}

function declare(name: string, constraint: string, manifestPath: string, extra: Partial<ManifestDeclaration> = {}): ManifestDeclaration {
  const d: ManifestDeclaration = { name, constraint, direct: true, manifestPath, ...extra };
  const exact = extra.resolved ?? exactNuGetVersion(constraint);
  if (exact !== undefined) d.resolved = exact;
  else delete d.resolved;
  return d;
}

function parseMsBuild(path: string, content: string): MsBuildFile {
  try {
    return parseMsBuildFile(content);
  } catch (e) {
    throw new ManifestParseError(path, e instanceof Error ? e.message : 'invalid XML');
  }
}

/** Central versions (PackageVersion Include) of a Directory.Packages.props, keyed by normalized id. */
export function centralVersions(file: MsBuildFile, props: PropertyBag = new PropertyBag()): Map<string, { id: string; version: string }> {
  const out = new Map<string, { id: string; version: string }>();
  for (const it of file.items) {
    if (it.kind !== 'PackageVersion' || it.version === undefined) continue;
    const key = normalizeNuGetId(it.id);
    if (it.op === 'Remove') { out.delete(key); continue; }
    const { value } = expandProperties(it.version, props);
    if (it.op === 'Include' || out.has(key)) out.set(key, { id: it.id, version: value });
  }
  return out;
}

/** Directory.Packages.props: PackageVersion -> constraint, GlobalPackageReference -> direct dependency. */
function parseDirectoryPackagesProps(path: string, content: string): ManifestDeclaration[] {
  const file = parseMsBuild(path, content);
  const props = new PropertyBag();
  applyProperties(file, props);
  const out: ManifestDeclaration[] = [];
  for (const { id, version } of centralVersions(file, props).values()) out.push(declare(id, version, path, { role: 'constraint' }));
  for (const it of file.items) {
    if (it.kind !== 'GlobalPackageReference' || it.op !== 'Include' || it.version === undefined) continue;
    out.push(declare(it.id, expandProperties(it.version, props).value, path));
  }
  out.push(...projectDeclarations(path, file, props, new Map()));
  return out;
}

/** PackageReference items of a project or Directory.Build.* file, versions from the file or the central map. */
function projectDeclarations(path: string, file: MsBuildFile, props: PropertyBag, central: Map<string, { id: string; version: string }>): ManifestDeclaration[] {
  const refs = new Map<string, ManifestDeclaration>();
  for (const it of file.items) {
    if (it.kind !== 'PackageReference') continue;
    const key = normalizeNuGetId(it.id);
    if (it.op === 'Remove') { refs.delete(key); continue; }
    const own = it.versionOverride ?? it.version;
    const expanded = own === undefined ? undefined : expandProperties(own, props);
    const version = expanded && !expanded.unresolved ? expanded.value : (central.get(key)?.version ?? expanded?.value ?? '');
    if (it.op === 'Update') {
      // Update changes an item included elsewhere (e.g. Directory.Build.props): a constraint, not a new package.
      const prev = refs.get(key);
      if (prev) refs.set(key, declare(prev.name, version || prev.constraint, path));
      else if (version) refs.set(key, declare(it.id, version, path, { role: 'constraint' }));
      continue;
    }
    if (/[$@%]\(/.test(it.id)) continue;
    refs.set(key, declare(it.id, version, path));
  }
  return [...refs.values()];
}

interface LockEntry { type?: string; requested?: string; resolved?: string }

/** packages.lock.json (version 1 and 2): one declaration per (id, resolved version) across target frameworks. */
export function parsePackagesLockJson(path: string, content: string): ManifestDeclaration[] {
  let doc: unknown;
  try { doc = JSON.parse(content.replace(/^﻿/, '')); } catch { throw new ManifestParseError(path, 'invalid JSON'); }
  if (!isRecord(doc) || !isRecord(doc.dependencies)) throw new ManifestParseError(path, 'missing "dependencies"');
  const out = new Map<string, ManifestDeclaration>();
  for (const tfm of Object.keys(doc.dependencies).sort()) {
    const deps = doc.dependencies[tfm];
    if (!isRecord(deps)) continue;
    for (const name of Object.keys(deps).sort()) {
      const e = deps[name] as LockEntry;
      if (!isRecord(e) || e.type === 'Project' || typeof e.resolved !== 'string') continue;
      const key = `${normalizeNuGetId(name)}@${e.resolved.toLowerCase()}`;
      const direct = e.type === 'Direct';
      const prev = out.get(key);
      if (prev) { prev.direct ||= direct; continue; }
      out.set(key, { name, constraint: typeof e.requested === 'string' ? e.requested : e.resolved, resolved: e.resolved, direct, manifestPath: path });
    }
  }
  return [...out.values()];
}

/** packages.config: <package id version [allowedVersions] [developmentDependency]/>. */
export function parsePackagesConfig(path: string, content: string): ManifestDeclaration[] {
  let doc;
  try { doc = parseXml(content.replace(/^﻿/, '')); } catch (e) { throw new ManifestParseError(path, e instanceof Error ? e.message : 'invalid XML'); }
  const root = doc.children.find((c) => local(c.name) === 'packages');
  if (!root) return [];
  const out: ManifestDeclaration[] = [];
  for (const p of root.children) {
    if (local(p.name) !== 'package') continue;
    const id = p.attrs.id?.trim(), version = p.attrs.version?.trim();
    if (!id || !version) continue;
    out.push({ name: id, constraint: p.attrs.allowedVersions?.trim() || version, resolved: version, direct: true, manifestPath: path });
  }
  return out;
}

/**
 * Parses one NuGet manifest. For a project file, `companion` may be its governing Directory.Packages.props (fills
 * version-less references) or its packages.lock.json (resolved versions + transitive packages).
 */
export function parseNuGetManifest(manifestPath: string, content: string, companion?: { path: string; content: string }): ManifestDeclaration[] {
  if (isPackagesLockJson(manifestPath)) return parsePackagesLockJson(manifestPath, content);
  if (isPackagesConfig(manifestPath)) return parsePackagesConfig(manifestPath, content);
  if (isDirectoryPackagesProps(manifestPath)) return parseDirectoryPackagesProps(manifestPath, content);
  if (!isMsBuildFile(manifestPath)) throw new ManifestParseError(manifestPath, 'not a NuGet manifest');

  const file = parseMsBuild(manifestPath, content);
  const props = new PropertyBag();
  let central = new Map<string, { id: string; version: string }>();
  if (companion && isDirectoryPackagesProps(companion.path)) {
    const dpp = parseMsBuild(companion.path, companion.content);
    applyProperties(dpp, props);
    central = centralVersions(dpp, props);
  }
  applyProperties(file, props);
  // Without CPM a version-less reference has no version (NU1604); with CPM the central version applies.
  const cpm = isTrue(props.get('ManagePackageVersionsCentrally')) || central.size > 0;
  const decls = projectDeclarations(manifestPath, file, props, cpm ? central : new Map());

  if (companion && isPackagesLockJson(companion.path)) {
    const locked = parsePackagesLockJson(companion.path, companion.content);
    const byName = new Map<string, ManifestDeclaration[]>();
    for (const l of locked) byName.set(normalizeNuGetId(l.name), [...(byName.get(normalizeNuGetId(l.name)) ?? []), l]);
    const declared = new Set<string>();
    for (const d of decls) {
      const key = normalizeNuGetId(d.name);
      declared.add(key);
      const hit = byName.get(key)?.find((l) => l.direct) ?? byName.get(key)?.[0];
      if (hit) d.resolved = hit.resolved!;
    }
    // Lock entries not written in this file: transitive packages, or Direct ones inherited from Directory.Build.props.
    for (const l of locked) if (!declared.has(normalizeNuGetId(l.name))) decls.push({ ...l, manifestPath });
  }
  return decls;
}
