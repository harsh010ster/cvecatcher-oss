/**
 * SwiftPM manifests, read as text. Nothing here evaluates `Package.swift`: it is Swift code, and `swift package …`
 * would execute it (dogfood wordpress-ios, bug 1). `Package.resolved` already pins the whole graph, so a static reader
 * loses nothing.
 *
 *   - Package.resolved v1 (`object.pins[].repositoryURL`), v2 and v3 (`pins[].location`, `kind`, v3 `originHash`):
 *     one declaration per pin. A version pin gives `resolved: <version>` and `constraint: exact: "<version>"`.
 *     A branch or commit pin has no version: it gives `resolved: <revision>` (a git SHA, which the swift scheme rejects,
 *     so the asset is unresolved, never range-matched), a `branch: "…"` / `revision: "…"` constraint, and
 *     `nonRegistry: true`. Local pins (`localSourceControl`, `fileSystem`) are first-party and are not emitted.
 *     Registry pins (SE-0292, `kind: registry`) are named by their `scope.name` identity.
 *   - Package.swift (and `Package@swift-X.swift`): a static scan of `.package(…)` calls for the direct flag and the
 *     declared requirement. Comments are skipped, strings are read literally, and a requirement that is not a literal
 *     (`exact: loadSwiftLintVersion()`, a variable) gives the constraint '' (unknown). `.package(path:)` is local.
 *   - project.pbxproj: `XCRemoteSwiftPackageReference` objects (Xcode-only apps declare their packages here, and keep
 *     the lock at `*.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved`).
 * With a declaring file and its lock together (`parseSwiftPackage`), every pin is listed, a pin is `direct` when the
 * declaring file names its repository (compared with normalised identities: case, scheme and `.git` do not matter),
 * and a direct pin carries the declared requirement as its constraint.
 */
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { normalizeSwiftPackageName, swiftPackageIdentity } from './identity.js';

export class SwiftManifestError extends Error {
  constructor(readonly manifestPath: string, message: string) {
    super(`swift: ${manifestPath}: ${message}`);
    this.name = 'SwiftManifestError';
  }
}

/** A declaration plus the flag reconcile reads defensively (TODO(contract-change): nonRegistry on ManifestDeclaration). */
export type SwiftDeclaration = ManifestDeclaration & { nonRegistry?: true };

// ---------------------------------------------------------------- Package.resolved
export type SwiftPinKind = 'remoteSourceControl' | 'localSourceControl' | 'registry' | 'fileSystem';

export interface SwiftPin {
  /** SwiftPM identity as written (v2/v3 `identity`, v1 `package` lower-cased). */
  identity: string;
  kind: SwiftPinKind;
  /** Repository URL as written (credentials included if the file has them; never logged or emitted). */
  location: string;
  version?: string;
  branch?: string;
  revision?: string;
}

export interface PackageResolved {
  formatVersion: 1 | 2 | 3;
  originHash?: string;
  pins: SwiftPin[];
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === 'string' && v.trim() !== '' ? v.trim() : undefined);
const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/** Reads Package.resolved (format 1, 2 or 3). Throws SwiftManifestError on anything else. */
export function readPackageResolved(manifestPath: string, content: string): PackageResolved {
  let doc: unknown;
  try {
    doc = JSON.parse(content.replace(/^﻿/, ''));
  } catch {
    throw new SwiftManifestError(manifestPath, 'not valid JSON');
  }
  if (!isRecord(doc)) throw new SwiftManifestError(manifestPath, 'not a JSON object');
  const fv = doc.version;
  const pins: SwiftPin[] = [];
  if (fv === 1) {
    const obj = doc.object;
    if (!isRecord(obj) || !Array.isArray(obj.pins)) throw new SwiftManifestError(manifestPath, 'format 1 without object.pins');
    for (const p of obj.pins) {
      if (!isRecord(p)) continue;
      const location = str(p.repositoryURL);
      const st = isRecord(p.state) ? p.state : {};
      if (!location) continue;
      const pkg = str(p.package);
      pins.push(pinOf(pkg ? pkg.toLowerCase() : identityFromLocation(location), 'remoteSourceControl', location, st));
    }
    return { formatVersion: 1, pins };
  }
  if (fv === 2 || fv === 3) {
    if (!Array.isArray(doc.pins)) throw new SwiftManifestError(manifestPath, `format ${fv} without pins`);
    for (const p of doc.pins) {
      if (!isRecord(p)) continue;
      const kind = str(p.kind) as SwiftPinKind | undefined;
      const location = str(p.location) ?? '';
      const identity = str(p.identity) ?? identityFromLocation(location);
      if (!kind || !identity) continue;
      if (kind !== 'remoteSourceControl' && kind !== 'localSourceControl' && kind !== 'registry' && kind !== 'fileSystem') continue;
      pins.push(pinOf(identity, kind, location, isRecord(p.state) ? p.state : {}));
    }
    const originHash = str(doc.originHash);
    return { formatVersion: fv, pins, ...(originHash ? { originHash } : {}) };
  }
  throw new SwiftManifestError(manifestPath, `unsupported Package.resolved format ${JSON.stringify(fv)}`);
}

function identityFromLocation(location: string): string {
  const id = swiftPackageIdentity(location);
  return (id.slice(id.lastIndexOf('/') + 1) || id).toLowerCase();
}

function pinOf(identity: string, kind: SwiftPinKind, location: string, st: Record<string, unknown>): SwiftPin {
  const version = str(st.version), branch = str(st.branch), revision = str(st.revision);
  return {
    identity, kind, location,
    ...(version ? { version } : {}), ...(branch ? { branch } : {}), ...(revision ? { revision } : {}),
  };
}

/** The package name a pin is matched under: the repository identity, or `scope.name` for registry pins. */
export function pinName(pin: SwiftPin): string {
  return pin.kind === 'registry' ? pin.identity : swiftPackageIdentity(pin.location);
}

const q = (s: string) => `"${s}"`;

function pinDeclaration(pin: SwiftPin, manifestPath: string): SwiftDeclaration | null {
  if (pin.kind === 'localSourceControl' || pin.kind === 'fileSystem') return null;
  const name = pinName(pin);
  if (!name) return null;
  if (pin.version) return { name, constraint: `exact: ${q(pin.version)}`, resolved: pin.version, direct: false, manifestPath };
  // Branch / commit pin: no version. Keep the revision so the asset is visible (unresolved), never range-matched.
  const ref = pin.branch ? `branch: ${q(pin.branch)}` : pin.revision ? `revision: ${q(pin.revision)}` : '';
  return { name, constraint: ref, ...(pin.revision ? { resolved: pin.revision } : {}), direct: false, manifestPath, nonRegistry: true };
}

function sortDecls<T extends ManifestDeclaration>(ds: T[]): T[] {
  return ds.sort((a, b) => cmp(normalizeSwiftPackageName(a.name), normalizeSwiftPackageName(b.name)) || cmp(a.name, b.name) || cmp(a.resolved ?? '', b.resolved ?? ''));
}

/** One declaration per remote or registry pin of a Package.resolved, all `direct: false` (the lock has no graph). */
export function parsePackageResolved(manifestPath: string, content: string): SwiftDeclaration[] {
  const seen = new Set<string>();
  const out: SwiftDeclaration[] = [];
  for (const pin of readPackageResolved(manifestPath, content).pins) {
    const d = pinDeclaration(pin, manifestPath);
    if (!d) continue;
    const k = `${normalizeSwiftPackageName(d.name)}@${d.resolved ?? d.constraint}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(d);
  }
  return sortDecls(out);
}

// ---------------------------------------------------------------- Package.swift (static, never executed)

/** A dependency as declared in Package.swift or project.pbxproj. */
export interface SwiftDependencyDecl {
  /** Repository URL (remote), or `scope.name` (registry). */
  source: string;
  kind: 'remote' | 'registry';
  /** Canonical requirement ("from: \"1.2.0\"", "exact: \"2.13.6\"", "branch: \"main\"", "\"1.0.0\"..<\"2.0.0\""); '' = not a literal. */
  requirement: string;
}

/**
 * Removes `//` and `/* *\/` comments (nested block comments, as Swift allows) while keeping string literals
 * ("…", """…""", and raw #"…"#) intact. Pure text processing.
 */
export function stripSwiftComments(src: string): string {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i]!, d = src[i + 1];
    if (c === '/' && d === '/') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    if (c === '/' && d === '*') {
      let depth = 0;
      while (i < n) {
        if (src[i] === '/' && src[i + 1] === '*') { depth++; i += 2; continue; }
        if (src[i] === '*' && src[i + 1] === '/') { depth--; i += 2; if (depth === 0) break; continue; }
        i++;
      }
      out += ' ';
      continue;
    }
    if (c === '"' || (c === '#' && /^#+"/.test(src.slice(i, i + 8)))) {
      // string literal, possibly raw (#"…"#) and/or multi-line ("""…""")
      const hashes = /^#*/.exec(src.slice(i))![0];
      const triple = src.startsWith('"""', i + hashes.length);
      const open = `${hashes}${triple ? '"""' : '"'}`;
      const close = `${triple ? '"""' : '"'}${hashes}`;
      let j = i + open.length;
      while (j < n) {
        if (hashes === '' && src[j] === '\\') { j += 2; continue; }
        if (src.startsWith(close, j)) { j += close.length; break; }
        if (!triple && src[j] === '\n') break; // unterminated single-line string: stop at the line end
        j++;
      }
      out += src.slice(i, j);
      i = j;
      continue;
    }
    out += c;
    i++;
  }
  return out;
}

/** Contents of each `.package( … )` call, parentheses balanced, strings respected. */
function packageCalls(src: string): string[] {
  const out: string[] = [];
  const re = /\.package\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src))) {
    let depth = 1;
    let j = m.index + m[0].length;
    const start = j;
    let inStr = false;
    while (j < src.length && depth > 0) {
      const c = src[j]!;
      if (inStr) {
        if (c === '\\') j++;
        else if (c === '"') inStr = false;
      } else if (c === '"') inStr = true;
      else if (c === '(') depth++;
      else if (c === ')') depth--;
      j++;
    }
    if (depth === 0) out.push(src.slice(start, j - 1));
    re.lastIndex = j;
  }
  return out;
}

const LIT = '"([^"\\\\\\n]*)"';

/** Canonical requirement text for the arguments that follow `url:` / `id:` in a `.package(...)` call. */
export function canonicalRequirement(args: string): string {
  // Swift 6.1 `traits:` (and any later labelled argument) do not change the version requirement.
  const a = args.replace(/,\s*traits\s*:[\s\S]*$/, '').trim().replace(/\s+/g, ' ');
  let m: RegExpExecArray | null;
  if ((m = new RegExp(`^from\\s*:\\s*${LIT}$`).exec(a))) return `from: ${q(m[1]!)}`;
  if ((m = new RegExp(`^(?:exact\\s*:\\s*${LIT}|\\.exact\\(\\s*${LIT}\\s*\\))$`).exec(a))) return `exact: ${q(m[1] ?? m[2]!)}`;
  if ((m = new RegExp(`^(?:branch\\s*:\\s*${LIT}|\\.branch\\(\\s*${LIT}\\s*\\))$`).exec(a))) return `branch: ${q(m[1] ?? m[2]!)}`;
  if ((m = new RegExp(`^(?:revision\\s*:\\s*${LIT}|\\.revision\\(\\s*${LIT}\\s*\\))$`).exec(a))) return `revision: ${q(m[1] ?? m[2]!)}`;
  if ((m = new RegExp(`^\\.upToNextMajor\\(\\s*from\\s*:\\s*${LIT}\\s*\\)$`).exec(a))) return `from: ${q(m[1]!)}`;
  if ((m = new RegExp(`^\\.upToNextMinor\\(\\s*from\\s*:\\s*${LIT}\\s*\\)$`).exec(a))) return `.upToNextMinor(from: ${q(m[1]!)})`;
  if ((m = new RegExp(`^(?:\\.range\\()?\\s*${LIT}\\s*(\\.\\.<|\\.\\.\\.)\\s*${LIT}\\s*\\)?$`).exec(a))) return `${q(m[1]!)}${m[2]}${q(m[3]!)}`;
  return '';
}

/**
 * Remote (`url:`) and registry (`id:`) dependencies of a Package.swift, in file order, read statically.
 * `.package(path:)` and `.package(name:, path:)` are local and skipped.
 */
export function readPackageSwift(content: string): SwiftDependencyDecl[] {
  const out: SwiftDependencyDecl[] = [];
  for (const call of packageCalls(stripSwiftComments(content))) {
    const url = new RegExp(`(?:^|,)\\s*url\\s*:\\s*${LIT}\\s*(?:,([\\s\\S]*))?$`).exec(call);
    if (url) {
      out.push({ source: url[1]!, kind: 'remote', requirement: url[2] === undefined ? '' : canonicalRequirement(url[2]) });
      continue;
    }
    const id = new RegExp(`(?:^|,)\\s*id\\s*:\\s*${LIT}\\s*(?:,([\\s\\S]*))?$`).exec(call);
    if (id) out.push({ source: id[1]!, kind: 'registry', requirement: id[2] === undefined ? '' : canonicalRequirement(id[2]) });
  }
  return out;
}

// ---------------------------------------------------------------- project.pbxproj (Xcode-only apps)

/** `XCRemoteSwiftPackageReference` objects of an Xcode project file (old-style plist text). */
export function readPbxprojPackages(content: string): SwiftDependencyDecl[] {
  const out: SwiftDependencyDecl[] = [];
  const re = /isa\s*=\s*XCRemoteSwiftPackageReference\s*;/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content))) {
    // The object body runs from the "{" before isa to its matching "}".
    const open = content.lastIndexOf('{', m.index);
    let depth = 0, j = open;
    for (; j < content.length; j++) {
      if (content[j] === '{') depth++;
      else if (content[j] === '}' && --depth === 0) break;
    }
    const body = content.slice(open, j + 1);
    const val = (key: string) => {
      const v = new RegExp(`\\b${key}\\s*=\\s*("((?:[^"\\\\]|\\\\.)*)"|[^;\\s]+)\\s*;`).exec(body);
      return v ? (v[2] ?? v[1]!) : undefined;
    };
    const url = val('repositoryURL');
    if (!url) continue;
    const kind = val('kind');
    const min = val('minimumVersion'), max = val('maximumVersion'), version = val('version'), branch = val('branch'), revision = val('revision');
    let requirement = '';
    if (kind === 'upToNextMajorVersion' && min) requirement = `from: ${q(min)}`;
    else if (kind === 'upToNextMinorVersion' && min) requirement = `.upToNextMinor(from: ${q(min)})`;
    else if (kind === 'exactVersion' && version) requirement = `exact: ${q(version)}`;
    else if (kind === 'versionRange' && min && max) requirement = `${q(min)}..<${q(max)}`;
    else if (kind === 'branch' && branch) requirement = `branch: ${q(branch)}`;
    else if (kind === 'revision' && revision) requirement = `revision: ${q(revision)}`;
    out.push({ source: url, kind: 'remote', requirement });
    re.lastIndex = j;
  }
  return out;
}

// ---------------------------------------------------------------- declaring file (+ lock)

function declName(d: SwiftDependencyDecl): string {
  return d.kind === 'registry' ? d.source : swiftPackageIdentity(d.source);
}

const EXACT_RE = /^exact: "([^"]+)"$/;

/**
 * Declarations of a declaring file (Package.swift or project.pbxproj), optionally with its lock.
 *  - Without a lock: one direct declaration per remote/registry dependency; `resolved` only for `exact:` requirements.
 *  - With a lock: every pin of the lock, `direct` when declared, with the declared requirement on direct pins;
 *    declared dependencies the lock lacks are listed without `resolved`. manifestPath is the declaring file's path
 *    (as for the other adapters' manifest + lock reading) unless `reportPath` is given.
 */
export function parseSwiftPackage(
  manifestPath: string, declared: SwiftDependencyDecl[], lockfile?: { path: string; content: string },
  opts: { reportPath?: string } = {},
): SwiftDeclaration[] {
  const path = opts.reportPath ?? manifestPath;
  const byKey = new Map<string, SwiftDependencyDecl>();
  for (const d of declared) {
    const k = normalizeSwiftPackageName(declName(d));
    if (!byKey.has(k)) byKey.set(k, d);
  }
  if (!lockfile) {
    const out: SwiftDeclaration[] = [];
    for (const d of byKey.values()) {
      const exact = EXACT_RE.exec(d.requirement)?.[1];
      out.push({ name: declName(d), constraint: d.requirement, ...(exact ? { resolved: exact } : {}), direct: true, manifestPath: path });
    }
    return sortDecls(out);
  }
  const pins = parsePackageResolved(lockfile.path, lockfile.content);
  const used = new Set<string>();
  const out: SwiftDeclaration[] = pins.map((p) => {
    const k = normalizeSwiftPackageName(p.name);
    const d = byKey.get(k);
    if (!d) return { ...p, manifestPath: path };
    used.add(k);
    return { ...p, direct: true, constraint: d.requirement || p.constraint, manifestPath: path };
  });
  for (const [k, d] of byKey) {
    if (!used.has(k)) out.push({ name: declName(d), constraint: d.requirement, direct: true, manifestPath: path });
  }
  return sortDecls(out);
}

// ---------------------------------------------------------------- lockfile + sibling files (reconcile)

/** Read-only, repo-relative file access (the shape of inventory's ManifestFiles.read). */
export interface SwiftSiblingFiles {
  read(relPath: string): string | undefined;
}

const XCODEPROJ_LOCK = /^(.*?[^/]+\.xcodeproj)\/project\.xcworkspace\/xcshareddata\/swiftpm\/Package\.resolved$/;
const XCWORKSPACE_LOCK = /^((.*\/)?[^/]+\.xcworkspace)\/xcshareddata\/swiftpm\/Package\.resolved$/;

/** Every path a SwiftPM lock lives at: a package's Package.resolved, or Xcode's project / workspace lock. */
export const SWIFT_LOCKFILE_RE = /(^|\/)Package\.resolved$/;

/** Project files referenced by an .xcworkspace's contents.xcworkspacedata (`group:` / `container:` locations). */
export function workspaceProjects(workspaceDir: string, xml: string): string[] {
  const parent = workspaceDir.includes('/') ? workspaceDir.slice(0, workspaceDir.lastIndexOf('/') + 1) : '';
  const out: string[] = [];
  for (const m of xml.matchAll(/location\s*=\s*"(group|container):([^"]+\.xcodeproj)"/g)) {
    const rel = m[2]!;
    if (rel.startsWith('/') || rel.split('/').includes('..')) continue;
    out.push(`${parent}${rel}`);
  }
  return [...new Set(out)].sort();
}

/**
 * Reconcile-shaped reader for a Package.resolved at `relPath`: finds the declaring file next to it
 * (`<dir>/Package.swift`, `X.xcodeproj/project.pbxproj` for an Xcode project lock, or the projects of an
 * `.xcworkspace` lock) to set `direct`. Without one, every pin is listed with `direct: false`. manifestPath is the
 * lock's path, so pins are attributed to the lockfile that pins them (one asset per lockfile).
 */
export function parseSwiftLockfileWithFiles(relPath: string, content: string, files?: SwiftSiblingFiles): SwiftDeclaration[] {
  const declared = files ? declaringFiles(relPath, files) : null;
  if (!declared) return parsePackageResolved(relPath, content);
  return parseSwiftPackage(relPath, declared, { path: relPath, content }, { reportPath: relPath });
}

function declaringFiles(relPath: string, files: SwiftSiblingFiles): SwiftDependencyDecl[] | null {
  const read = (p: string) => {
    try { return files.read(p); } catch { return undefined; }
  };
  let m = XCODEPROJ_LOCK.exec(relPath);
  if (m) {
    const pbx = read(`${m[1]}/project.pbxproj`);
    return pbx === undefined ? null : readPbxprojPackages(pbx);
  }
  m = XCWORKSPACE_LOCK.exec(relPath);
  if (m) {
    const xml = read(`${m[1]}/contents.xcworkspacedata`);
    if (xml === undefined) return null;
    const out: SwiftDependencyDecl[] = [];
    let found = false;
    for (const proj of workspaceProjects(m[1]!, xml)) {
      const pbx = read(`${proj}/project.pbxproj`);
      if (pbx === undefined) continue;
      found = true;
      out.push(...readPbxprojPackages(pbx));
    }
    return found ? out : null;
  }
  const dir = relPath.slice(0, relPath.length - 'Package.resolved'.length);
  const swift = read(`${dir}Package.swift`);
  return swift === undefined ? null : readPackageSwift(swift);
}
