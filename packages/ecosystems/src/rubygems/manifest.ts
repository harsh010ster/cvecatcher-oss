/**
 * Bundler manifests: Gemfile.lock (resolved versions, DEPENDENCIES = direct) and Gemfile (declared
 * requirements and groups). Pure and deterministic: declarations are sorted by name, then version.
 * Never evaluates Ruby: the Gemfile is read line by line and anything dynamic is ignored.
 */
import type { ManifestDeclaration } from '@cvecatcher/contracts';

export type GemSourceKind = 'rubygems' | 'git' | 'path';

export interface LockedGem {
  name: string;
  /** Gem version with any platform suffix removed ("1.13.4-x86_64-linux" -> "1.13.4"). */
  version: string;
  /** Platforms locked for this version, sorted ("ruby" when the spec has no suffix). */
  platforms: string[];
  source: GemSourceKind;
  /** GEM / GIT / PATH `remote:` of the section. */
  remote: string;
  /** GIT sections: `revision:`. */
  revision?: string;
  /** Requirements of this spec's own dependencies, as written (name -> "~> 2.0"). */
  dependencies: Record<string, string>;
}

export interface GemfileLock {
  gems: LockedGem[];
  /** DEPENDENCIES: name -> requirement ("" when none). `pinnedToSource` = written with `!` (git/path/other source). */
  dependencies: { name: string; requirement: string; pinnedToSource: boolean }[];
  platforms: string[];
  bundledWith?: string;
  rubyVersion?: string;
}

export class GemfileLockParseError extends Error {
  constructor(readonly path: string, readonly line: number, message: string) {
    super(`${path}:${line}: ${message}`);
    this.name = 'GemfileLockParseError';
  }
}

/** A Gemfile that cannot be read (e.g. blocks nested deeper than any real Gemfile). */
export class GemfileParseError extends Error {
  constructor(readonly path: string, readonly line: number, message: string) {
    super(`${path}:${line}: ${message}`);
    this.name = 'GemfileParseError';
  }
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const DEP_LINE = /^ {2}(?! )(\S+?)(?: \(([^)]*)\))?(!)?$/;

/**
 * Bundler::LockfileParser::NAME_VERSION, `^(?: {2}| {4}| {6})(?! )(.*?)(?: \(([^-)]*)(?:-([^)]*))?\))?(!)?$`, as a
 * linear scan: the regex backtracks quadratically on a long line of " (" without a closing parenthesis.
 * The version is everything before the first "-" (the rest is the platform). `line` has no trailing whitespace.
 */
export function nameVersion(line: string): { indent: number; name: string; version?: string; platform?: string; bang: boolean } | null {
  let indent = 0;
  while (line.charCodeAt(indent) === 32) indent++;
  if ((indent !== 2 && indent !== 4 && indent !== 6) || indent === line.length) return null;
  let body = line.slice(indent);
  if (/[\n\r\u2028\u2029]/.test(body)) return null; // the regex's "." never crossed a line terminator
  const bang = body.endsWith('!');
  if (bang) body = body.slice(0, -1);
  if (body.endsWith(')')) {
    // The earliest " (" whose text up to the final ")" holds no other ")": the lazy name group's choice.
    const lastInner = body.lastIndexOf(')', body.length - 2);
    const open = body.indexOf(' (', lastInner + 1);
    if (open >= 0) {
      const inner = body.slice(open + 2, -1);
      const dash = inner.indexOf('-');
      return { indent, name: body.slice(0, open), version: dash < 0 ? inner : inner.slice(0, dash), ...(dash < 0 ? {} : { platform: inner.slice(dash + 1) }), bang };
    }
  }
  return { indent, name: body, bang };
}

/** Parses a Gemfile.lock (Bundler 1.x - 4.x; CHECKSUMS, PLUGIN SOURCE and unknown sections are skipped). */
export function parseGemfileLock(content: string, path = 'Gemfile.lock'): GemfileLock {
  const gems = new Map<string, LockedGem>();
  const dependencies: GemfileLock['dependencies'] = [];
  const platforms: string[] = [];
  let bundledWith: string | undefined;
  let rubyVersion: string | undefined;

  let section = '';
  let source: { kind: GemSourceKind; remote: string; revision?: string } | null = null;
  let inSpecs = false;
  let current: LockedGem | null = null;

  const lines = content.replace(/^\uFEFF/, '').split(/\r?\n/);
  const platformSets = new Map<LockedGem, Set<string>>();
  lines.forEach((raw, i) => {
    // trimEnd, not replace(/\s+$/): the regex is quadratic on a long run of inner whitespace.
    const line = raw.trimEnd();
    if (line === '') return;
    if (/^[A-Z]/.test(line)) {
      section = line;
      inSpecs = false;
      current = null;
      source = section === 'GEM' ? { kind: 'rubygems', remote: '' }
        : section === 'GIT' ? { kind: 'git', remote: '' }
          : section === 'PATH' ? { kind: 'path', remote: '' }
            : null;
      return;
    }
    if (source) {
      const kv = /^ {2}(remote|revision|ref|branch|tag|glob|submodules): (.*)$/.exec(line);
      if (kv) {
        if (kv[1] === 'remote') source.remote = source.remote || kv[2]!;
        if (kv[1] === 'revision') source.revision = kv[2]!;
        return;
      }
      if (line === '  specs:') { inSpecs = true; return; }
      if (!inSpecs) return;
      const m = nameVersion(line);
      if (!m) throw new GemfileLockParseError(path, i + 1, 'unrecognised spec line');
      const indent = m.indent;
      if (indent === 4) {
        if (m.version === undefined) throw new GemfileLockParseError(path, i + 1, 'spec without a version');
        const version = m.version.trim();
        const platform = m.platform?.trim() || 'ruby';
        const key = `${source.kind}\0${m.name}\0${version}`;
        let g = gems.get(key);
        if (!g) {
          g = { name: m.name, version, platforms: [], source: source.kind, remote: source.remote, ...(source.revision ? { revision: source.revision } : {}), dependencies: Object.create(null) as Record<string, string> };
          gems.set(key, g);
          platformSets.set(g, new Set());
        }
        // A Set, not platforms.includes: 10^5 platform variants of one gem were quadratic.
        const seen = platformSets.get(g)!;
        if (!seen.has(platform)) { seen.add(platform); g.platforms.push(platform); }
        current = g;
      } else if (indent === 6 && current) {
        const dm = /^ {6}(\S+)(?: \((.*)\))?$/.exec(line);
        if (dm) (current as LockedGem).dependencies[dm[1]!] = dm[2]?.trim() ?? '';
      }
      return;
    }
    if (section === 'DEPENDENCIES') {
      const m = DEP_LINE.exec(line);
      if (m) dependencies.push({ name: m[1]!, requirement: m[2]?.trim() ?? '', pinnedToSource: m[3] === '!' });
    } else if (section === 'PLATFORMS') {
      platforms.push(line.trim());
    } else if (section === 'BUNDLED WITH') {
      bundledWith = line.trim();
    } else if (section === 'RUBY VERSION') {
      rubyVersion = line.trim();
    }
  });

  const out = [...gems.values()].map((g) => ({ ...g, platforms: [...g.platforms].sort(cmp), dependencies: { ...g.dependencies } }));
  out.sort((a, b) => cmp(a.name, b.name) || cmp(a.version, b.version) || cmp(a.source, b.source));
  dependencies.sort((a, b) => cmp(a.name, b.name));
  return {
    gems: out, dependencies, platforms: [...platforms].sort(cmp),
    ...(bundledWith ? { bundledWith } : {}), ...(rubyVersion ? { rubyVersion } : {}),
  };
}

// ---------------------------------------------------------------- Gemfile
export interface GemfileDependency {
  name: string;
  /** Requirements joined as Bundler writes them in Gemfile.lock ("~> 1.3, >= 1.3.1"); "" = any. */
  requirement: string;
  /** Bundler groups, sorted; ["default"] outside any group block. */
  groups: string[];
  /** `git:` / `github:` / `path:` gems are not resolved from the registry. */
  source: GemSourceKind;
  /** Declared in an `optional: true` group or with `optional: true`. */
  optional: boolean;
}

const STR = /^\s*(?:'([^']*)'|"([^"]*)")/;
const SYMBOLS = /:([A-Za-z_][A-Za-z0-9_]*)|'([^']*)'|"([^"]*)"/g;

function groupNames(s: string): string[] {
  const out: string[] = [];
  for (const m of s.matchAll(SYMBOLS)) out.push(m[1] ?? m[2] ?? m[3]!);
  return out;
}

const isWordChar = (c: string | undefined) => c !== undefined && /[A-Za-z0-9_]/.test(c);
const isSpace = (c: string | undefined) => c !== undefined && /\s/.test(c);

/**
 * Start of the `do` that opens a block at the end of `line` (`... do`, `... do |x|`), or -1: what `\bdo\s*(\|.*\|)?$`
 * matches, found without the regex, which backtracked quadratically on lines full of "do" or "|".
 * The leftmost such `do` is returned, as the lazy group regex chose it.
 */
export function blockDo(line: string): number {
  if (/[\n\r\u2028\u2029]/.test(line)) return -1;
  // Where the `do` may end: before trailing whitespace, or before whitespace + "|...|" reaching the end of the line.
  const ends: number[] = [];
  const doEndingAt = (end: number) => {
    let e = end;
    while (e > 0 && isSpace(line[e - 1])) e--;
    if (e >= 2 && line[e - 2] === 'd' && line[e - 1] === 'o' && !isWordChar(line[e - 3])) ends.push(e - 2);
  };
  doEndingAt(line.length);
  if (line.length >= 2 && line.endsWith('|')) {
    for (let r = line.indexOf('|'); r >= 0 && r <= line.length - 2; r = line.indexOf('|', r + 1)) doEndingAt(r);
  }
  return ends.length ? Math.min(...ends) : -1;
}

/** `group <names> do` -> the names text (what `^group\s*\(?\s*(.*?)\)?\s+do\s*(\|.*\|)?$` captured), or undefined. */
function groupBlock(line: string): string | undefined {
  if (!line.startsWith('group')) return undefined;
  const at = blockDo(line);
  if (at < 0 || !isSpace(line[at - 1])) return undefined;
  let prefix = 5;
  while (isSpace(line[prefix])) prefix++;
  if (line[prefix] === '(') prefix++;
  while (isSpace(line[prefix])) prefix++;
  let end = at;
  while (end > 0 && isSpace(line[end - 1])) end--;
  if (line[end - 1] === ')' && end - 1 >= prefix) end--;
  return end > prefix ? line.slice(prefix, end) : '';
}

/** Deeper than this, a Gemfile is not a Gemfile (real ones nest two or three blocks). */
export const MAX_GEMFILE_DEPTH = 64;

const GEM_REQ = /\s*,\s*(?:'([^']*)'|"([^"]*)")/y;
const OPT_RES = new Map<string, RegExp>();
const optRe = (k: string) => {
  let re = OPT_RES.get(k);
  if (!re) OPT_RES.set(k, (re = new RegExp(`(?:^|[,\\s])(?:${k}:|:${k}\\s*=>)\\s*([^,]+)`)));
  return re;
};

/** Reads `gem` lines and `group ... do` blocks from a Gemfile. Duplicate gems merge their groups. */
export function parseGemfile(content: string, path = 'Gemfile'): GemfileDependency[] {
  const byName = new Map<string, GemfileDependency & { groupSet: Set<string> }>();
  // Stack of open `do` blocks: group names for `group` blocks, null for anything else (platforms, source, if...).
  const stack: ({ groups: string[]; optional: boolean } | null)[] = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!.replace(/(^|\s)#.*$/, '').trim();
    if (line === '') continue;
    if (/^end\b/.test(line)) { stack.pop(); continue; }
    const push = (frame: { groups: string[]; optional: boolean } | null) => {
      if (stack.length >= MAX_GEMFILE_DEPTH) throw new GemfileParseError(path, i + 1, `blocks nested deeper than ${MAX_GEMFILE_DEPTH} levels`);
      stack.push(frame);
    };
    const g = groupBlock(line);
    if (g !== undefined) {
      const [names, ...opts] = g.split(/,\s*(?=[a-z_]+:\s)/);
      push({ groups: groupNames(names ?? ''), optional: opts.some((o) => /optional:\s*true/.test(o)) });
      continue;
    }
    if (blockDo(line) >= 0 && !/^gem\s/.test(line)) { push(null); continue; }
    const gm = /^gem\s*\(?\s*(.*)$/.exec(line);
    if (!gm) continue;
    const args = gm[1]!.replace(/\)\s*$/, '');
    const name = STR.exec(args);
    if (!name) continue; // dynamic name: ignored
    // Sticky regex from an offset: slicing `rest` per requirement copied the line each time (quadratic, WP-67).
    const reqs: string[] = [];
    let at = name[0].length;
    for (;;) {
      GEM_REQ.lastIndex = at;
      const m = GEM_REQ.exec(args);
      if (!m) break;
      reqs.push((m[1] ?? m[2]!).trim());
      at = GEM_REQ.lastIndex;
    }
    const rest = args.slice(at);
    const opt = (k: string) => optRe(k).exec(rest)?.[1]?.trim();
    const blockGroups = stack.flatMap((f) => (f ? f.groups : []));
    const inlineGroups = [opt('group'), opt('groups')].filter((x): x is string => !!x).flatMap(groupNames);
    const groups = [...new Set([...blockGroups, ...inlineGroups])];
    const source: GemSourceKind = opt('path') ? 'path' : (opt('git') || opt('github') || opt('gist') || opt('bitbucket')) ? 'git' : 'rubygems';
    const optional = stack.some((f) => f?.optional) || opt('optional') === 'true';
    const depName = name[1] ?? name[2]!;
    const requirement = reqs.map((r) => (/^[0-9]/.test(r) ? `= ${r}` : r.replace(/^(~>|>=|<=|!=|=|>|<)\s*/, '$1 '))).join(', ');
    const groupList = groups.length ? groups : ['default'];
    const prev = byName.get(depName);
    if (prev) {
      // Merged in a Set and sorted once at the end: re-sorting per duplicate line was quadratic.
      for (const x of groupList) prev.groupSet.add(x);
      prev.requirement ||= requirement;
      prev.optional &&= optional;
      if (prev.source === 'rubygems') prev.source = source;
    } else {
      byName.set(depName, { name: depName, requirement, groups: [], source, optional, groupSet: new Set(groupList) });
    }
  }
  return [...byName.values()]
    .map(({ groupSet, ...d }) => ({ ...d, groups: [...groupSet].sort(cmp) }))
    .sort((a, b) => cmp(a.name, b.name));
}

/** Groups whose gems are not installed in production (`bundle install --without development test`). */
export const DEV_GROUPS: ReadonlySet<string> = new Set(['development', 'test']);

/** True when every group of the gem is a development/test group. */
export function isDevelopmentOnly(dep: Pick<GemfileDependency, 'groups'>): boolean {
  return dep.groups.length > 0 && dep.groups.every((g) => DEV_GROUPS.has(g));
}

// ---------------------------------------------------------------- ManifestDeclaration
export const isGemfileLock = (p: string) => /(^|\/)(Gemfile|gems\.rb)\.lock$|(^|\/)gems\.locked$/.test(p);
export const isGemfile = (p: string) => /(^|\/)(Gemfile|gems\.rb)$/.test(p);

/** Constraint written for a git/path gem: never a registry version (reconcile skips declarations without `resolved`). */
function nonRegistryConstraint(g: Pick<LockedGem, 'source' | 'remote' | 'revision'>): string {
  return g.source === 'git' ? `git:${g.remote}${g.revision ? `#${g.revision}` : ''}` : `path:${g.remote}`;
}

function fromLock(manifestPath: string, lock: GemfileLock): ManifestDeclaration[] {
  const direct = new Map(lock.dependencies.map((d) => [d.name, d]));
  const out: ManifestDeclaration[] = [];
  const seen = new Set<string>();
  for (const g of lock.gems) {
    const dep = direct.get(g.name);
    const isDirect = dep !== undefined;
    const requirement = dep?.requirement;
    seen.add(g.name);
    if (g.source !== 'rubygems') {
      // Registry advisories and upgrades do not apply to a gem built from a git checkout or a local path.
      out.push({ name: g.name, constraint: nonRegistryConstraint(g), direct: isDirect, manifestPath });
      continue;
    }
    out.push({
      name: g.name,
      constraint: isDirect ? (requirement || '>= 0') : `= ${g.version}`,
      resolved: g.version,
      direct: isDirect,
      manifestPath,
    });
  }
  // Declared but absent from the lock (e.g. a platform-specific gem not locked for this platform): listed, unresolved.
  for (const [name, d] of direct) {
    if (seen.has(name)) continue;
    out.push({ name, constraint: d.requirement || '>= 0', direct: true, manifestPath });
  }
  return out.sort((a, b) => cmp(a.name, b.name) || cmp(a.resolved ?? '', b.resolved ?? ''));
}

/**
 * EcosystemAdapter.parseManifest for Bundler:
 *  - Gemfile.lock: every locked gem; DEPENDENCIES are direct (constraint = their requirement), the rest are
 *    transitive (constraint = "= version"). Platform variants collapse to one declaration per version.
 *  - Gemfile (+ optional Gemfile.lock as `lockfile`): the declared gems with versions resolved from the lock.
 * GIT / PATH gems get a `git:` / `path:` constraint and no `resolved`, so they are never matched or upgraded
 * against rubygems.org.
 */
export function parseRubyGemsManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[] {
  if (isGemfileLock(manifestPath)) return fromLock(manifestPath, parseGemfileLock(content, manifestPath));
  const declared = parseGemfile(content, manifestPath);
  if (lockfile) {
    const lock = parseGemfileLock(lockfile.content, lockfile.path);
    const locked = new Map(lock.gems.map((g) => [g.name, g]));
    return declared.map((d): ManifestDeclaration => {
      const g = locked.get(d.name);
      if (!g || g.source !== 'rubygems' || d.source !== 'rubygems') {
        return { name: d.name, constraint: g && g.source !== 'rubygems' ? nonRegistryConstraint(g) : d.requirement || '>= 0', direct: true, manifestPath };
      }
      return { name: d.name, constraint: d.requirement || '>= 0', resolved: g.version, direct: true, manifestPath };
    });
  }
  return declared.map((d) => {
    const pinned = /^= ([0-9][0-9A-Za-z.]*)$/.exec(d.requirement)?.[1];
    return { name: d.name, constraint: d.requirement || '>= 0', ...(pinned && d.source === 'rubygems' ? { resolved: pinned } : {}), direct: true, manifestPath };
  });
}

/**
 * Gemfile.lock as a dependency graph for chains (AssetLocation.introducedBy): one node per gem name and version
 * (platform variants collapsed), edges from each spec's dependencies, roots = the DEPENDENCIES section.
 */
export function gemfileLockGraph(content: string, path = 'Gemfile.lock'): { nodes: Map<string, { name: string; version: string; children: Set<string> }>; importers: { deps: { node: string }[] }[] } {
  const lock = parseGemfileLock(content, path);
  const nodes = new Map<string, { name: string; version: string; children: Set<string> }>();
  const byName = new Map<string, string[]>();
  for (const g of lock.gems) {
    const id = `${g.name}@${g.version}`;
    if (!nodes.has(id)) {
      nodes.set(id, { name: g.name, version: g.version, children: new Set() });
      byName.set(g.name, [...(byName.get(g.name) ?? []), id]);
    }
  }
  for (const g of lock.gems) {
    const n = nodes.get(`${g.name}@${g.version}`)!;
    for (const dep of Object.keys(g.dependencies)) for (const id of byName.get(dep) ?? []) n.children.add(id);
  }
  const roots = lock.dependencies.flatMap((d) => (byName.get(d.name) ?? []).map((node) => ({ node })));
  return { nodes, importers: [{ deps: roots }] };
}
