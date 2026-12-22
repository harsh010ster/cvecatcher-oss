/**
 * WP-122 (contracts v0.11 AssetLocation.line): where a direct dependency is declared, as a 1-based line per package
 * name, read from the manifest TEXT. The ecosystem parsers work on parsed documents (JSON, TOML, XML) and keep no
 * positions, so these locators are separate, small, line-oriented scanners: they only answer "on which line is the
 * declaration of <name>", never which version is used (that stays with the parsers).
 *
 * Rules shared by every locator:
 *   - the first declaration of a name wins (runtime sections are listed before development sections where a format
 *     has both, so a package declared in both points at its runtime line);
 *   - a name the scanner cannot place is simply absent (never guessed);
 *   - pure and deterministic; content is never logged.
 * Names are returned as written; callers compare with normalizeEcosystemName.
 */

import { swiftPackageIdentity } from '../swift/identity.js';

/** name -> 1-based line. */
export type DeclarationLines = Map<string, number>;

const basename = (p: string) => p.slice(p.lastIndexOf('/') + 1);
const splitLines = (content: string) => content.split(/\r?\n/);
const setFirst = (m: DeclarationLines, name: string, line: number) => {
  if (name && !m.has(name)) m.set(name, line);
};

// ---------------------------------------------------------------- JSON (package.json, composer.json, deno.json)

/** Every object key with its path and 1-based line (strings/escapes aware; tolerant of trailing garbage). */
export function jsonKeyLines(content: string, maxDepth = 3): { path: string[]; line: number }[] {
  const out: { path: string[]; line: number }[] = [];
  let i = 0;
  let line = 1;
  const n = content.length;
  const ws = () => {
    while (i < n) {
      const c = content[i]!;
      if (c === '\n') { line++; i++; } else if (c === ' ' || c === '\t' || c === '\r' || c === ',' || c === ':') i++;
      else if (c === '/' && content[i + 1] === '/') { while (i < n && content[i] !== '\n') i++; } // JSONC comments
      else if (c === '/' && content[i + 1] === '*') { i += 2; while (i < n && !(content[i] === '*' && content[i + 1] === '/')) { if (content[i] === '\n') line++; i++; } i += 2; }
      else break;
    }
  };
  const str = (): string => {
    // content[i] === '"'
    i++;
    let s = '';
    while (i < n && content[i] !== '"') {
      if (content[i] === '\\') { s += content[i + 1] ?? ''; i += 2; continue; }
      if (content[i] === '\n') line++;
      s += content[i++];
    }
    i++;
    return s;
  };
  const value = (path: string[], depth: number): void => {
    ws();
    const c = content[i];
    if (c === '{') {
      i++;
      for (;;) {
        ws();
        if (i >= n) return;
        if (content[i] === '}') { i++; return; }
        if (content[i] !== '"') { i++; continue; }
        const keyLine = line;
        const key = str();
        if (depth < maxDepth) out.push({ path: [...path, key], line: keyLine });
        ws();
        value([...path, key], depth + 1);
      }
    } else if (c === '[') {
      i++;
      for (;;) {
        ws();
        if (i >= n) return;
        if (content[i] === ']') { i++; return; }
        value(path, depth + 1);
      }
    } else if (c === '"') {
      str();
    } else {
      while (i < n && !/[\s,}\]:]/.test(content[i]!)) i++;
      if (i < n && /[^\s,}\]:]/.test(content[i]!)) i++;
    }
  };
  value([], 0);
  return out;
}

function jsonSectionLines(content: string, sections: readonly string[]): DeclarationLines {
  const keys = jsonKeyLines(content, 2).filter((k) => k.path.length === 2);
  const out: DeclarationLines = new Map();
  for (const s of sections) for (const k of keys) if (k.path[0] === s) setFirst(out, k.path[1]!, k.line);
  return out;
}

export const NPM_SECTIONS = ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies'] as const;
/** package.json; an alias ("typescript": "npm:@typescript/typescript6@^6") also declares the real package on its line. */
export function packageJsonLines(content: string): DeclarationLines {
  const out = jsonSectionLines(content, NPM_SECTIONS);
  const text = splitLines(content);
  for (const [, line] of [...out]) {
    const m = /:\s*"npm:(@?[^@"\s]+)/.exec(text[line - 1] ?? '');
    if (m) setFirst(out, m[1]!, line);
  }
  return out;
}
export const composerJsonLines = (content: string) => jsonSectionLines(content, ['require', 'require-dev']);
/** deno.json imports map: "alias": "npm:name@^1" -> name. */
export function denoJsonLines(content: string): DeclarationLines {
  const out: DeclarationLines = new Map();
  const keys = jsonKeyLines(content, 2).filter((k) => k.path.length === 2 && k.path[0] === 'imports');
  const lines = splitLines(content);
  for (const k of keys) {
    const m = /"npm:(@?[^@"\s]+)/.exec(lines[k.line - 1] ?? '');
    if (m) setFirst(out, m[1]!, k.line);
  }
  return out;
}

// ---------------------------------------------------------------- PyPI

/** The project name at the start of a PEP 508 requirement ("Django[bcrypt]>=4.2; python_version>'3'"). */
export function pep508Name(spec: string): string | undefined {
  return /^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)/.exec(spec)?.[1];
}

/** requirements*.txt / constraints: one requirement per logical line; options (-r, -e, --hash) and URLs skipped. */
export function requirementsLines(content: string): DeclarationLines {
  const out: DeclarationLines = new Map();
  const lines = splitLines(content);
  let continued = false;
  lines.forEach((raw, idx) => {
    const wasContinued = continued;
    continued = /\\\s*$/.test(raw);
    if (wasContinued) return;
    const text = raw.replace(/(^|\s)#.*$/, '').trim();
    if (!text || text.startsWith('-') || /^[a-z+]+:\/\//i.test(text)) return;
    // "name @ https://..." is a direct reference: still a declaration of name.
    const name = pep508Name(text);
    if (name) setFirst(out, name, idx + 1);
  });
  return out;
}

/** TOML scanning state: current table header (dotted, quotes removed) and whether we are inside a multi-line array. */
function tomlHeader(line: string): { name: string; array: boolean } | undefined {
  const m = /^\s*(\[\[?)\s*([^\]]+?)\s*\]\]?\s*(?:#.*)?$/.exec(line);
  if (!m) return undefined;
  return { name: m[2]!.split('.').map((s) => s.trim().replace(/^["']|["']$/g, '')).join('.'), array: m[1] === '[[' };
}
const TOML_KEY = /^\s*(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_.-]+))\s*=/;
const tomlKey = (line: string) => {
  const m = TOML_KEY.exec(line);
  return m ? (m[1] ?? m[2] ?? m[3]) : undefined;
};
/** Quoted strings on a line (TOML arrays of PEP 508 strings). */
const quoted = (line: string) => [...line.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2] ?? '');

/**
 * Generic TOML locator: in `keyTables` every `name = ...` key is a declaration (Poetry, Pipfile, Cargo); in
 * `arrayKeys` (table -> key, '*' = every key of that table) every quoted PEP 508 string inside the array is one.
 * A `[deps-table.<name>]` sub-table header declares <name> on the header line (Cargo `[dependencies.serde]`).
 */
function tomlLines(
  content: string,
  o: { keyTables?: (table: string) => boolean; arrayKeys?: (table: string, key: string) => boolean; aliasKey?: string },
): DeclarationLines {
  const out: DeclarationLines = new Map();
  const lines = splitLines(content);
  let table = '';
  let inArray = false;
  let pendingAlias: { line: number } | undefined;
  for (let idx = 0; idx < lines.length; idx++) {
    const raw = lines[idx]!;
    const line = raw.replace(/\s#.*$/, '');
    if (inArray) {
      for (const q of quoted(line)) { const nm = pep508Name(q); if (nm) setFirst(out, nm, idx + 1); }
      if (/]/.test(line.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, ''))) inArray = false;
      continue;
    }
    const h = tomlHeader(line);
    if (h) {
      table = h.name;
      pendingAlias = undefined;
      // [dependencies.serde] / [target.'cfg(unix)'.dependencies.libc]
      const parent = table.slice(0, table.lastIndexOf('.'));
      if (parent && o.keyTables?.(parent)) {
        setFirst(out, table.slice(table.lastIndexOf('.') + 1), idx + 1);
        if (o.aliasKey) pendingAlias = { line: idx + 1 };
      }
      continue;
    }
    const key = tomlKey(line);
    if (!key) continue;
    if (pendingAlias && o.aliasKey && key === o.aliasKey) {
      const real = quoted(line.slice(line.indexOf('=')))[0];
      if (real) setFirst(out, real, pendingAlias.line);
      continue;
    }
    if (o.keyTables?.(table)) {
      setFirst(out, key, idx + 1);
      // Cargo rename: `alias = { package = "real", version = "1" }` declares "real" on this line.
      if (o.aliasKey) {
        const m = new RegExp(`\\b${o.aliasKey}\\s*=\\s*["']([^"']+)["']`).exec(line);
        if (m) setFirst(out, m[1]!, idx + 1);
      }
      continue;
    }
    if (o.arrayKeys?.(table, key)) {
      const rest = line.slice(line.indexOf('=') + 1);
      if (!/^\s*\[/.test(rest)) continue;
      for (const q of quoted(rest)) { const nm = pep508Name(q); if (nm) setFirst(out, nm, idx + 1); }
      const stripped = rest.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, '');
      inArray = !/]/.test(stripped.slice(stripped.indexOf('[') + 1));
    }
  }
  return out;
}

/** pyproject.toml: PEP 621 (project.dependencies, optional-dependencies), PEP 735 groups, Poetry, PDM and uv dev groups. */
export function pyprojectLines(content: string): DeclarationLines {
  return tomlLines(content, {
    keyTables: (t) => t === 'tool.poetry.dependencies' || t === 'tool.poetry.dev-dependencies' || /^tool\.poetry\.group\.[^.]+\.dependencies$/.test(t),
    arrayKeys: (t, k) =>
      (t === 'project' && k === 'dependencies') || t === 'project.optional-dependencies' || t === 'dependency-groups'
      || (t === 'tool.uv' && (k === 'dev-dependencies' || k === 'constraint-dependencies' || k === 'override-dependencies'))
      || t === 'tool.pdm.dev-dependencies',
  });
}

/** Pipfile: [packages] before [dev-packages]. */
export function pipfileLines(content: string): DeclarationLines {
  return tomlLines(content, { keyTables: (t) => t === 'packages' || t === 'dev-packages' });
}

/** Cargo.toml: [dependencies], [dev-dependencies], [build-dependencies], target-specific and workspace tables. */
export function cargoTomlLines(content: string): DeclarationLines {
  const deps = /^(?:workspace\.|target\..+\.)?(?:dependencies|dev-dependencies|build-dependencies)$/;
  return tomlLines(content, { keyTables: (t) => deps.test(t), aliasKey: 'package' });
}

// ---------------------------------------------------------------- Go, Ruby, Elixir

/**
 * go.mod: `require mod v1` and require blocks. A `replace old => new v` target is declared on the replace line (the
 * inventory reports the replacement module; that line is where it is changed); requires are listed first and win.
 */
export function goModLines(content: string): DeclarationLines {
  const out: DeclarationLines = new Map();
  const replaced: [string, number][] = [];
  let block: 'require' | 'replace' | undefined;
  splitLines(content).forEach((raw, idx) => {
    const line = raw.replace(/\/\/.*$/, '').trim();
    if (block) {
      if (line === ')') { block = undefined; return; }
      if (block === 'require') {
        const m = /^(\S+)\s+\S+/.exec(line);
        if (m) setFirst(out, m[1]!, idx + 1);
      } else {
        const m = /=>\s*(\S+)\s+v\S+$/.exec(line);
        if (m) replaced.push([m[1]!, idx + 1]);
      }
      return;
    }
    const open = /^(require|replace)\s*\($/.exec(line);
    if (open) { block = open[1] as 'require' | 'replace'; return; }
    const m = /^require\s+(\S+)\s+\S+/.exec(line);
    if (m) { setFirst(out, m[1]!, idx + 1); return; }
    const r = /^replace\s+.*=>\s*(\S+)\s+v\S+$/.exec(line);
    if (r) replaced.push([r[1]!, idx + 1]);
  });
  for (const [mod, l] of replaced) setFirst(out, mod, l);
  return out;
}

/** Gemfile / gems.rb: `gem "name"` and `gem 'name'` (also inside group blocks). */
export function gemfileLines(content: string): DeclarationLines {
  const out: DeclarationLines = new Map();
  splitLines(content).forEach((raw, idx) => {
    const m = /^\s*gem\s*\(?\s*["']([^"']+)["']/.exec(raw);
    if (m) setFirst(out, m[1]!, idx + 1);
  });
  return out;
}

/** mix.exs: `{:name, "~> 1.0"}` tuples in deps. */
export function mixExsLines(content: string): DeclarationLines {
  const out: DeclarationLines = new Map();
  splitLines(content).forEach((raw, idx) => {
    if (/^\s*#/.test(raw)) return;
    for (const m of raw.matchAll(/\{\s*:([a-z_][a-z0-9_]*)\s*,/g)) setFirst(out, m[1]!, idx + 1);
  });
  return out;
}

// ---------------------------------------------------------------- JVM

/**
 * pom.xml: every <dependency> (dependencies before dependencyManagement) as "groupId:artifactId". The line is where the
 * version is edited: its <version> line, or the <properties> entry a `${prop}` version refers to; a dependency without
 * a version takes the line of its <dependencyManagement> entry in the same POM; else its <artifactId> line.
 */
export function pomLines(content: string): DeclarationLines {
  const lines = splitLines(content);
  const props = new Map<string, number>();
  let inProps = false;
  lines.forEach((l, idx) => {
    if (/<properties>/.test(l)) inProps = true;
    if (inProps) {
      const m = /<([A-Za-z0-9_.-]+)>[^<]*<\/\1>/.exec(l);
      if (m && !props.has(m[1]!)) props.set(m[1]!, idx + 1);
    }
    if (/<\/properties>/.test(l)) inProps = false;
  });
  const runtime: [string, number, boolean][] = [];
  const managed: [string, number, boolean][] = [];
  let managedDepth = 0;
  let dep: { g?: string; a?: string; aLine?: number; vLine?: number } | undefined;
  lines.forEach((l, idx) => {
    if (/<dependencyManagement>/.test(l)) managedDepth++;
    if (/<\/dependencyManagement>/.test(l)) managedDepth = Math.max(0, managedDepth - 1);
    if (/<dependency>/.test(l)) dep = {};
    if (dep) {
      const g = /<groupId>\s*([^<\s]+)\s*<\/groupId>/.exec(l);
      if (g) dep.g = g[1]!;
      const a = /<artifactId>\s*([^<\s]+)\s*<\/artifactId>/.exec(l);
      if (a) { dep.a = a[1]!; dep.aLine = idx + 1; }
      const v = /<version>\s*([^<]*?)\s*<\/version>/.exec(l);
      if (v) {
        const p = /^\$\{([^}]+)\}$/.exec(v[1]!);
        dep.vLine = p && props.has(p[1]!) ? props.get(p[1]!)! : idx + 1;
      }
    }
    if (/<\/dependency>/.test(l) && dep) {
      if (dep.g && dep.a) (managedDepth ? managed : runtime).push([`${dep.g}:${dep.a}`, dep.vLine ?? dep.aLine!, dep.vLine !== undefined]);
      dep = undefined;
    }
  });
  // A dependency without a <version> takes it from <dependencyManagement> in the same POM: that is where it is edited.
  const managedLine = new Map<string, number>();
  for (const [n, l, hasVersion] of managed) if (hasVersion && !managedLine.has(n)) managedLine.set(n, l);
  const out: DeclarationLines = new Map();
  for (const [n, l, hasVersion] of runtime) setFirst(out, n, hasVersion ? l : managedLine.get(n) ?? l);
  for (const [n, l] of managed) setFirst(out, n, l);
  return out;
}

/** build.gradle(.kts): "g:a:v" coordinates and map notation (group: 'g', name: 'a'). */
export function gradleBuildLines(content: string): DeclarationLines {
  const out: DeclarationLines = new Map();
  splitLines(content).forEach((raw, idx) => {
    if (/^\s*\/\//.test(raw)) return;
    for (const m of raw.matchAll(/["']([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+)(?::[^"'@]+)?(?:@[a-z]+)?["']/g)) setFirst(out, `${m[1]}:${m[2]}`, idx + 1);
    const g = /group\s*[:=]\s*["']([^"']+)["']/.exec(raw);
    const a = /name\s*[:=]\s*["']([^"']+)["']/.exec(raw);
    if (g && a) setFirst(out, `${g[1]}:${a[1]}`, idx + 1);
  });
  return out;
}

/**
 * gradle/libs.versions.toml: [libraries] entries ("g:a:v", { module = "g:a" }, { group = "g", name = "a" }). The line is
 * the library entry; a `version.ref` points at the [versions] line, which is where the version is edited.
 */
export function versionCatalogLines(content: string): DeclarationLines {
  const out: DeclarationLines = new Map();
  const lines = splitLines(content);
  const versions = new Map<string, number>();
  let table = '';
  lines.forEach((raw, idx) => {
    const h = tomlHeader(raw);
    if (h) { table = h.name; return; }
    const k = tomlKey(raw);
    if (table === 'versions' && k) versions.set(k, idx + 1);
  });
  table = '';
  lines.forEach((raw, idx) => {
    const h = tomlHeader(raw);
    if (h) { table = h.name; return; }
    if (table !== 'libraries' || !tomlKey(raw)) return;
    const rhs = raw.slice(raw.indexOf('=') + 1);
    const coord = /^\s*["']([^"':]+):([^"':]+)(?::[^"']*)?["']/.exec(rhs);
    const module = /module\s*=\s*["']([^"':]+):([^"']+)["']/.exec(rhs);
    const group = /group\s*=\s*["']([^"']+)["']/.exec(rhs);
    const name = /\bname\s*=\s*["']([^"']+)["']/.exec(rhs);
    const ga = coord ? `${coord[1]}:${coord[2]}` : module ? `${module[1]}:${module[2]}` : group && name ? `${group[1]}:${name[1]}` : undefined;
    if (!ga) return;
    const ref = /version\.ref\s*=\s*["']([^"']+)["']|version\s*=\s*\{\s*ref\s*=\s*["']([^"']+)["']/.exec(rhs);
    const refName = ref?.[1] ?? ref?.[2];
    setFirst(out, ga, refName && versions.has(refName) ? versions.get(refName)! : idx + 1);
  });
  return out;
}

// ---------------------------------------------------------------- .NET

/** *.csproj / *.fsproj / *.vbproj / Directory.Packages.props / packages.config: PackageReference, PackageVersion, package id. */
export function nugetProjectLines(content: string): DeclarationLines {
  const out: DeclarationLines = new Map();
  splitLines(content).forEach((raw, idx) => {
    const m = /<(?:PackageReference|PackageVersion|GlobalPackageReference)\b[^>]*\b(?:Include|Update)\s*=\s*["']([^"']+)["']/i.exec(raw)
      ?? /<package\b[^>]*\bid\s*=\s*["']([^"']+)["']/i.exec(raw);
    if (m) setFirst(out, m[1]!, idx + 1);
  });
  return out;
}

// ---------------------------------------------------------------- Dart, Swift

/**
 * pubspec.yaml: the keys of the top-level `dependencies`, `dev_dependencies` and `dependency_overrides` maps (runtime
 * first). Only the first indentation level below the section counts (nested keys are sources: `hosted:`, `git:`).
 */
export function pubspecLines(content: string): DeclarationLines {
  const out: DeclarationLines = new Map();
  const sections = ['dependencies', 'dev_dependencies', 'dependency_overrides'];
  const found = new Map<string, [string, number][]>();
  let section: string | undefined;
  let indent: number | undefined;
  splitLines(content).forEach((raw, idx) => {
    const line = raw.replace(/\s#.*$/, '');
    if (!line.trim() || /^\s*#/.test(line)) return;
    const top = /^([A-Za-z_][\w-]*)\s*:/.exec(line);
    if (top) { section = sections.includes(top[1]!) ? top[1] : undefined; indent = undefined; return; }
    if (!section) return;
    const m = /^(\s+)["']?([a-z_][a-z0-9_]*)["']?\s*:/.exec(line);
    if (!m) return;
    const width = m[1]!.replace(/\t/g, '  ').length;
    indent ??= width;
    if (width !== indent) return;
    const list = found.get(section) ?? [];
    list.push([m[2]!, idx + 1]);
    found.set(section, list);
  });
  for (const s of sections) for (const [name, line] of found.get(s) ?? []) setFirst(out, name, line);
  return out;
}

/**
 * Package.swift: `.package(url: "https://github.com/owner/repo.git", ...)` declares the package identity
 * (host/owner/repo, no scheme or `.git`, as Package.resolved pins are named); registry `.package(id: "scope.name", ...)`
 * declares `scope.name`. The line is the one with the url/id.
 */
export function packageSwiftLines(content: string): DeclarationLines {
  const out: DeclarationLines = new Map();
  // Comments start at `//` after whitespace (not the `//` of a URL).
  const lines = splitLines(content).map((l) => l.replace(/(^|\s)\/\/.*$/, '$1'));
  lines.forEach((line, idx) => {
    if (!/\.package\s*\(/.test(line)) return;
    // The url/id argument is on the `.package(` line or within the next few lines of a multi-line call.
    for (let j = idx; j < Math.min(lines.length, idx + 5); j++) {
      if (j > idx && /\.package\s*\(/.test(lines[j]!)) return;
      const url = /\burl\s*:\s*"([^"]+)"/.exec(lines[j]!);
      const id = /\bid\s*:\s*"([^"]+)"/.exec(lines[j]!);
      if (url) { setFirst(out, swiftPackageIdentity(url[1]!), j + 1); return; }
      if (id) { setFirst(out, id[1]!, j + 1); return; }
    }
  });
  return out;
}

// ---------------------------------------------------------------- dispatch

/** pip requirements/constraints files: requirements*.txt|in, *requirements.txt, constraints*.txt, and any .txt/.in under a requirements/ directory. */
export function isRequirementsFile(path: string): boolean {
  const f = basename(path);
  return /^requirements.*\.(txt|in)$|^constraints.*\.txt$|.*requirements\.txt$/.test(f) || /(^|\/)requirements\/[^/]+\.(txt|in)$/.test(path);
}

/** Locator for a manifest file name, or undefined when the file is not a manifest with declarations (lockfiles). */
export function lineLocatorFor(path: string): ((content: string) => DeclarationLines) | undefined {
  const f = basename(path);
  if (f === 'package.json') return packageJsonLines;
  if (f === 'deno.json' || f === 'deno.jsonc') return denoJsonLines;
  if (f === 'composer.json') return composerJsonLines;
  if (isRequirementsFile(path)) return requirementsLines;
  if (f === 'pyproject.toml') return pyprojectLines;
  if (f === 'Pipfile') return pipfileLines;
  if (f === 'Cargo.toml') return cargoTomlLines;
  if (f === 'go.mod') return goModLines;
  if (f === 'Gemfile' || f === 'gems.rb') return gemfileLines;
  if (f === 'mix.exs') return mixExsLines;
  if (f === 'pom.xml') return pomLines;
  if (f === 'build.gradle' || f === 'build.gradle.kts') return gradleBuildLines;
  if (/\.versions\.toml$/.test(f)) return versionCatalogLines;
  if (f === 'pubspec.yaml') return pubspecLines;
  if (f === 'Package.swift') return packageSwiftLines;
  if (/\.(cs|fs|vb)proj$|^Directory\.Packages\.props$|^Directory\.Build\.props$|^packages\.config$/i.test(f)) return nugetProjectLines;
  return undefined;
}

/** Lines of every direct declaration in a manifest; undefined for files that are not manifests (lockfiles, unknown). */
export function declarationLines(path: string, content: string): DeclarationLines | undefined {
  return lineLocatorFor(path)?.(content);
}
