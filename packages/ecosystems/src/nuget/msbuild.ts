/**
 * Static (non-executing) reading of MSBuild project files for NuGet: *.csproj / *.fsproj / *.vbproj,
 * Directory.Build.props/.targets, Directory.Packages.props and other imported .props/.targets.
 *
 * cvecatcher never runs `dotnet restore` or MSBuild on customer code (MSBuild evaluates tasks and targets, i.e.
 * arbitrary code). We read the XML: properties (last definition wins, `$(Name)` expansion), the NuGet item types
 * (PackageReference, PackageVersion, GlobalPackageReference) and Imports. Conditions are not evaluated: every item is
 * taken (an over-approximation; e.g. Debug-only analyzers are part of a default restore as well).
 */
import { decodeEntities, local, parseXml, type XmlElement } from '../maven/xml.js';

export type NuGetItemKind = 'PackageReference' | 'PackageVersion' | 'GlobalPackageReference' | 'ProjectReference' | 'FrameworkReference';

export interface MsBuildItem {
  kind: NuGetItemKind;
  op: 'Include' | 'Update' | 'Remove';
  /** Package id (or project path for ProjectReference), as written (may still contain `$(...)`). */
  id: string;
  version?: string;
  versionOverride?: string;
  privateAssets?: string;
  /** True when the item or its ItemGroup carries a Condition (not evaluated). */
  conditional: boolean;
}

export interface MsBuildImport {
  /** Project attribute as written. */
  project: string;
  conditional: boolean;
}

export interface MsBuildFile {
  /** Properties in document order (duplicates kept; evaluation applies them in order). */
  properties: { name: string; value: string }[];
  items: MsBuildItem[];
  imports: MsBuildImport[];
  /** <Project Sdk="..."> */
  sdk?: string;
}

const ITEM_KINDS: ReadonlySet<string> = new Set(['PackageReference', 'PackageVersion', 'GlobalPackageReference', 'ProjectReference', 'FrameworkReference']);

/** Case-insensitive attribute lookup (MSBuild attribute and metadata names are case-insensitive). */
function attr(el: XmlElement, name: string): string | undefined {
  const k = Object.keys(el.attrs).find((a) => a.toLowerCase() === name.toLowerCase());
  return k === undefined ? undefined : decodeEntities(el.attrs[k]!);
}

/** Metadata given as an attribute or as a child element (`<Version>1.0</Version>`). */
function metadata(el: XmlElement, name: string): string | undefined {
  const a = attr(el, name);
  if (a !== undefined) return a.trim();
  const c = el.children.find((ch) => local(ch.name).toLowerCase() === name.toLowerCase());
  return c ? c.text.trim() : undefined;
}

export function parseMsBuildFile(content: string): MsBuildFile {
  const doc = parseXml(content.replace(/^﻿/, ''));
  const project = doc.children.find((c) => local(c.name) === 'Project');
  const out: MsBuildFile = { properties: [], items: [], imports: [] };
  if (!project) return out;
  const sdk = attr(project, 'Sdk');
  if (sdk) out.sdk = sdk;
  const visit = (el: XmlElement, conditional: boolean) => {
    for (const c of el.children) {
      const name = local(c.name);
      const cond = conditional || attr(c, 'Condition') !== undefined;
      if (name === 'PropertyGroup') {
        for (const p of c.children) out.properties.push({ name: local(p.name), value: p.text.trim() });
      } else if (name === 'ItemGroup') {
        for (const it of c.children) {
          const kind = local(it.name);
          if (!ITEM_KINDS.has(kind)) continue;
          const itemCond = cond || attr(it, 'Condition') !== undefined;
          for (const op of ['Include', 'Update', 'Remove'] as const) {
            const raw = attr(it, op);
            if (raw === undefined) continue;
            for (const id of raw.split(';').map((s) => s.trim()).filter(Boolean)) {
              const item: MsBuildItem = { kind: kind as NuGetItemKind, op, id, conditional: itemCond };
              const version = metadata(it, 'Version');
              const versionOverride = metadata(it, 'VersionOverride');
              const privateAssets = metadata(it, 'PrivateAssets');
              if (version !== undefined) item.version = version;
              if (versionOverride !== undefined) item.versionOverride = versionOverride;
              if (privateAssets !== undefined) item.privateAssets = privateAssets;
              out.items.push(item);
            }
            break;
          }
        }
      } else if (name === 'Import') {
        const p = attr(c, 'Project');
        if (p) out.imports.push({ project: p.trim(), conditional: cond });
      } else if (name === 'ImportGroup' || name === 'Choose' || name === 'When' || name === 'Otherwise') {
        visit(c, cond);
      }
    }
  };
  visit(project, false);
  return out;
}

/** MSBuild property bag with case-insensitive names. */
export class PropertyBag {
  private readonly map = new Map<string, string>();
  constructor(init?: Record<string, string>) {
    for (const [k, v] of Object.entries(init ?? {})) this.set(k, v);
  }
  get(name: string): string | undefined {
    return this.map.get(name.toLowerCase());
  }
  set(name: string, value: string): void {
    this.map.set(name.toLowerCase(), value);
  }
  clone(): PropertyBag {
    const b = new PropertyBag();
    for (const [k, v] of this.map) b.map.set(k, v);
    return b;
  }
}

/**
 * Expands `$(Name)` references. Unknown properties expand to "" like MSBuild does; returns `unresolved: true` when a
 * reference was unknown or a property function (`$([...])`) or item list (`@(...)`) was found, so callers can avoid
 * trusting the value.
 */
export function expandProperties(value: string, props: PropertyBag): { value: string; unresolved: boolean } {
  let unresolved = false;
  let cur = value;
  for (let depth = 0; depth < 8 && cur.includes('$('); depth++) {
    const next = cur.replace(/\$\(([A-Za-z_][A-Za-z0-9_.-]*)\)/g, (_m, n: string) => {
      const v = props.get(n);
      if (v === undefined) { unresolved = true; return ''; }
      return v;
    });
    if (next === cur) break;
    cur = next;
  }
  if (/\$\(\[|\$\(|@\(|%\(/.test(cur)) unresolved = true;
  return { value: cur, unresolved };
}

/** Applies a file's properties to the bag in document order (conditions not evaluated: last definition wins). */
export function applyProperties(file: MsBuildFile, props: PropertyBag): void {
  for (const p of file.properties) props.set(p.name, expandProperties(p.value, props).value);
}

export function isTrue(v: string | undefined): boolean {
  return v !== undefined && v.trim().toLowerCase() === 'true';
}

/** Repo-relative POSIX path helpers (no filesystem access). */
export function dirOf(rel: string): string {
  const i = rel.lastIndexOf('/');
  return i < 0 ? '' : rel.slice(0, i);
}

export function joinRel(dir: string, rel: string): string | null {
  const parts = (dir ? dir.split('/') : []).concat(rel.replace(/\\/g, '/').split('/'));
  const out: string[] = [];
  for (const p of parts) {
    if (p === '' || p === '.') continue;
    if (p === '..') {
      if (!out.length) return null; // escapes the checkout
      out.pop();
    } else out.push(p);
  }
  return out.join('/');
}

/** Nearest file named `name` in `dir` or any ancestor (MSBuild GetPathOfFileAbove / GetDirectoryNameOfFileAbove). */
export function findAbove(dir: string | null, name: string, exists: (rel: string) => boolean): string | null {
  let d = dir;
  while (d !== null) {
    const cand = d ? `${d}/${name}` : name;
    if (exists(cand)) return cand;
    d = d === '' ? null : dirOf(d);
  }
  return null;
}

/**
 * Resolves an Import's Project attribute to a repo-relative path, for the patterns real repos use:
 *  - relative paths, optionally prefixed with $(MSBuildThisFileDirectory) / $(MSBuildProjectDirectory) / other
 *    properties that expand to paths;
 *  - $([MSBuild]::GetPathOfFileAbove('Name', '<start dir>')) (start dir defaults to the importing file's directory);
 *  - $([MSBuild]::GetDirectoryNameOfFileAbove(<start dir>, Name))/Name.
 * Returns null for SDK imports, wildcards, absolute paths, files outside the checkout or anything else we cannot
 * evaluate statically.
 */
export function resolveImport(project: string, fromFile: string, props: PropertyBag, exists: (rel: string) => boolean): string | null {
  const here = dirOf(fromFile);
  const bag = props.clone();
  bag.set('MSBuildThisFileDirectory', here ? `${here}/` : '');
  bag.set('MSBuildThisFileFullPath', fromFile);
  const fn = propertyFunction(project.trim(), 'GetPathOfFileAbove');
  if (fn && !fn.rest) {
    const [name, startArg] = fn.args;
    if (!name) return null;
    const start = startArg !== undefined ? startDir(startArg, bag, here) : here;
    if (start === undefined) return null;
    // The search starts in `start`; a file importing "itself" (same name, own directory) is skipped like MSBuild does.
    const found = findAbove(start, name, (p) => p !== fromFile && exists(p));
    return found;
  }
  const dn = propertyFunction(project.trim(), 'GetDirectoryNameOfFileAbove');
  if (dn && dn.args.length === 2 && /^[\\/]/.test(dn.rest)) {
    const start = startDir(dn.args[0]!, bag, here);
    if (start === undefined) return null;
    const dirFile = findAbove(start, dn.args[1]!, exists);
    if (dirFile === null) return null;
    const target = joinRel(dirOf(dirFile), dn.rest.slice(1));
    return target && target !== fromFile && exists(target) ? target : null;
  }
  const { value, unresolved } = expandProperties(project, bag);
  if (unresolved || !value || /[*?]/.test(value) || /^([A-Za-z]:|[\\/])/.test(value)) return null;
  // $(MSBuildThisFileDirectory) expanded to a repo-relative directory: the value is now relative to the root.
  const rel = project.trim().startsWith('$(') ? joinRel('', value) : joinRel(here, value);
  return rel && rel !== fromFile && exists(rel) ? rel : null;
}

/**
 * Splits `$([MSBuild]::Name(arg1, arg2))rest` into unquoted, trimmed arguments (commas inside `$(...)` or quotes do
 * not split) and the text after the call. Null when `s` is not that call.
 */
function propertyFunction(s: string, name: string): { args: string[]; rest: string } | null {
  const prefix = `$([MSBuild]::${name}(`;
  if (s.slice(0, prefix.length).toLowerCase() !== prefix.toLowerCase()) return null;
  const args: string[] = [];
  let depth = 0, quote: string | null = null, cur = '';
  for (let i = prefix.length; i < s.length; i++) {
    const ch = s[i]!;
    if (quote) { if (ch === quote) quote = null; else cur += ch; continue; }
    if (ch === "'" || ch === '"') { quote = ch; continue; }
    if (ch === '(') depth++;
    if (ch === ')') {
      if (depth === 0) {
        if (s[i + 1] !== ')') return null;
        args.push(cur.trim());
        return { args: args.filter((a, j) => a !== '' || j === 0), rest: s.slice(i + 2) };
      }
      depth--;
    }
    if (ch === ',' && depth === 0) { args.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  return null;
}

/** Start directory argument of the *OfFileAbove functions, repo-relative; undefined when not evaluable. */
function startDir(arg: string, props: PropertyBag, here: string): string | null | undefined {
  const { value, unresolved } = expandProperties(arg.trim(), props);
  if (unresolved) return undefined;
  if (!value) return here;
  return joinRel(arg.trim().startsWith('$(') ? '' : here, value);
}

/** True for MSBuild project files NuGet restores (C#, F#, VB). */
export function isProjectFile(rel: string): boolean {
  return /\.(cs|fs|vb)proj$/i.test(rel);
}
