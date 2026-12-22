/**
 * Version families: artifacts whose version comes from ONE place (a Gradle catalog `version.ref`, a
 * Gradle/Maven property, a BOM) must move together, so their fix target must be a version EVERY member publishes
 * (e.g. netty-*, jackson-*, logback-*). Renovate then bumps the shared variable once (it groups deps
 * that share a variable by itself: `sharedVariableName` becomes the group, i.e. one branch).
 *
 * Pure text analysis of build files; no build is run.
 */
import type { PackageVersion, VersionScheme } from '@cvecatcher/contracts';
import { isPrerelease } from './parent-bump.js';

export interface VersionFamily {
  /** "catalog:netty", "property:netty.version", "bom:com.fasterxml.jackson:jackson-bom". */
  key: string;
  /** groupId:artifactId of every member (sorted), the asset included. */
  members: string[];
  /** For a BOM family: the BOM coordinates (bumped instead of the member). */
  bom?: string;
}

export interface BuildFile {
  path: string;
  content: string;
}

// ---------------------------------------------------------------- Gradle version catalog

function tomlSections(text: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  let current = '';
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    if (!line) continue;
    const h = /^\[([^\]]+)\]$/.exec(line);
    if (h) { current = h[1]!.trim(); continue; }
    const arr = out.get(current) ?? [];
    arr.push(line);
    out.set(current, arr);
  }
  return out;
}

const str = (s: string, key: string) => new RegExp(`(?:^|[{,\\s])${key.replace(/\./g, '\\.')}\\s*=\\s*["']([^"']+)["']`).exec(s)?.[1];

/** alias -> { module, ref } for catalog libraries that use `version.ref`. */
export function catalogRefs(text: string): { module: string; ref: string }[] {
  const out: { module: string; ref: string }[] = [];
  for (const line of tomlSections(text).get('libraries') ?? []) {
    const eq = line.indexOf('=');
    if (eq < 0) continue;
    const value = line.slice(eq + 1);
    const module = str(value, 'module') ?? (str(value, 'group') && str(value, 'name') ? `${str(value, 'group')}:${str(value, 'name')}` : undefined);
    const ref = str(value, 'version.ref') ?? /version\s*=\s*\{\s*ref\s*=\s*["']([^"']+)["']/.exec(value)?.[1];
    if (module && ref) out.push({ module, ref });
  }
  return out;
}

// ---------------------------------------------------------------- Gradle scripts and Maven POMs

/** "g:a:$x" / "g:a:${x}" / 'g:a:${libs.versions.x.get()}' in Gradle scripts -> { module, variable }. */
export function gradleVariableRefs(text: string): { module: string; variable: string }[] {
  const out: { module: string; variable: string }[] = [];
  const re = /["']([\w.-]+):([\w.-]+):\$\{?([\w.]+)\}?["']/g;
  for (const m of text.matchAll(re)) out.push({ module: `${m[1]}:${m[2]}`, variable: m[3]! });
  // group = "g", name = "a", version = "$x" (map notation)
  const mapRe = /group\s*[:=]\s*["']([\w.-]+)["']\s*,\s*name\s*[:=]\s*["']([\w.-]+)["']\s*,\s*version\s*[:=]\s*["']\$\{?([\w.]+)\}?["']/g;
  for (const m of text.matchAll(mapRe)) out.push({ module: `${m[1]}:${m[2]}`, variable: m[3]! });
  return out;
}

interface PomDep {
  module: string;
  version?: string;
  scope?: string;
  type?: string;
}

function pomDeps(text: string): PomDep[] {
  const out: PomDep[] = [];
  for (const m of text.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const body = m[1]!;
    const tag = (t: string) => new RegExp(`<${t}>\\s*([^<]*?)\\s*</${t}>`).exec(body)?.[1];
    const g = tag('groupId');
    const a = tag('artifactId');
    if (!g || !a) continue;
    const v = tag('version');
    const scope = tag('scope');
    const type = tag('type');
    out.push({ module: `${g}:${a}`, ...(v ? { version: v } : {}), ...(scope ? { scope } : {}), ...(type ? { type } : {}) });
  }
  return out;
}

/** Gradle `platform("g:a:v")` / `enforcedPlatform(...)` and Maven `<scope>import</scope>` BOMs. */
export function bomImports(file: BuildFile): string[] {
  if (file.path.endsWith('.xml')) {
    return pomDeps(file.content)
      .filter((d) => d.scope === 'import' && (d.type ?? 'pom') === 'pom')
      .map((d) => d.module);
  }
  return [...file.content.matchAll(/(?:enforcedPlatform|platform)\s*\(\s*["']([\w.-]+):([\w.-]+)(?::[^"']*)?["']/g)].map((m) => `${m[1]}:${m[2]}`);
}

/** Members declared WITHOUT a version (version supplied by a BOM). */
function versionlessModules(file: BuildFile): string[] {
  if (file.path.endsWith('.xml')) return pomDeps(file.content).filter((d) => !d.version && d.scope !== 'import').map((d) => d.module);
  return [...file.content.matchAll(/\(\s*["']([\w.-]+):([\w.-]+)["']\s*\)/g)].map((m) => `${m[1]}:${m[2]}`);
}

const groupOf = (module: string) => module.split(':')[0]!;

/**
 * The family `asset` belongs to, if any. Precedence: catalog version.ref, script/POM property, BOM.
 * A "family" of one is not a family (null).
 */
export function detectFamily(files: readonly BuildFile[], asset: string): VersionFamily | null {
  const sorted = [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const family = (key: string, members: Iterable<string>): VersionFamily | null => {
    const m = [...new Set(members)].sort();
    return m.length > 1 && m.includes(asset) ? { key, members: m } : null;
  };

  for (const f of sorted.filter((x) => x.path.endsWith('.toml'))) {
    const refs = catalogRefs(f.content);
    const mine = refs.find((r) => r.module === asset);
    if (mine) {
      const fam = family(`catalog:${mine.ref}`, refs.filter((r) => r.ref === mine.ref).map((r) => r.module));
      if (fam) return fam;
    }
  }

  const byVar = new Map<string, Set<string>>();
  for (const f of sorted) {
    const refs = f.path.endsWith('.xml')
      ? pomDeps(f.content).flatMap((d) => {
          const v = /^\$\{([^}]+)\}$/.exec(d.version ?? '')?.[1];
          return v ? [{ module: d.module, variable: v }] : [];
        })
      : /\.gradle(\.kts)?$/.test(f.path)
        ? gradleVariableRefs(f.content)
        : [];
    for (const r of refs) {
      const s = byVar.get(r.variable) ?? new Set<string>();
      s.add(r.module);
      byVar.set(r.variable, s);
    }
  }
  for (const [variable, members] of [...byVar.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    if (!members.has(asset) || variable === 'project.version') continue;
    const fam = family(`property:${variable}`, members);
    if (fam) return fam;
  }

  for (const f of sorted) {
    for (const bom of bomImports(f).sort()) {
      const members = versionlessModules(f).filter((m) => groupOf(m) === groupOf(bom) || groupOf(m).startsWith(`${groupOf(bom)}.`));
      if (!members.includes(asset)) continue;
      return { key: `bom:${bom}`, members: [...new Set(members)].sort(), bom };
    }
  }
  return null;
}

/**
 * The lowest version >= `minimum` that every member publishes and that `isAcceptable` (not affected by the
 * advisory) - or null when the family has no common version yet.
 */
export function alignedTarget(input: {
  scheme: VersionScheme;
  minimum: string;
  memberVersions: ReadonlyMap<string, readonly PackageVersion[]>;
  isAcceptable(version: string): boolean;
}): string | null {
  const { scheme } = input;
  const sets = [...input.memberVersions.values()].map((vs) => new Set(vs.filter((v) => !v.yanked).map((v) => v.version)));
  if (!sets.length) return null;
  const common = [...sets[0]!].filter((v) => sets.every((s) => s.has(v)) && scheme.isValid(v) && !isPrerelease(v));
  return (
    common
      .filter((v) => scheme.compare(v, input.minimum) >= 0 && input.isAcceptable(v))
      .sort((a, b) => scheme.compare(a, b))[0] ?? null
  );
}
