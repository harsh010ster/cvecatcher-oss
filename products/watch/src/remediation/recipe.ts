/**
 * WP-122 (contracts v0.11 FixRecipe): the concrete steps to apply a
 * FixCandidate in one repository: which file and line to edit, which command to run where, which files change.
 *
 *   - kind 'direct':   the vulnerable package is a direct dependency: upgrade it.
 *   - kind 'parent':   FixCandidate.parent is set (planRemediation found a direct-dependency version that pulls a fixed
 *                      one, a BOM bump, or a relocation): upgrade that direct dependency.
 *   - kind 'override': transitive and no parent upgrade is known: pin the package with the ecosystem's override
 *                      mechanism (snippet + command).
 * Package manager by the lockfile the asset came from (or the one next to / above its manifest, read at the scanned
 * revision). Lines come from AssetLocation.line or, for a lockfile-attributed asset or a parent, from the declaring
 * manifest through the adapter's optional `declarationLines` (ecosystems withWhereToFix). Every name and version that
 * goes into a command is shell-quoted; a value with control characters gives no recipe at all.
 * Pure apart from the optional file reads; no network.
 */
import { normalizeEcosystemName, type Asset, type Ecosystem, type FixCandidate, type FixRecipe } from '@cvecatcher/contracts';

/** Reads a repository file at the scanned revision (null = missing). Same shape as remediate.ts TargetFileReader. */
export type RecipeFileReader = (path: string) => Promise<string | null>;

/** The optional adapter methods (packages/ecosystems withWhereToFix), read structurally. */
export interface RecipeAdapterLike {
  declarationLines?(path: string, content: string): ReadonlyMap<string, number> | undefined;
  declaringManifests?(path: string): string[];
}

export interface RecipeInput {
  asset: Asset;
  /** The fix without its recipe. */
  fix: FixCandidate;
  adapter?: RecipeAdapterLike | null;
  read?: RecipeFileReader;
  /**
   * Repository files known to exist (the latest SBOM's manifest paths). Lockfiles and declaring manifests are looked up
   * here, never probed with reads (each read is a Git host API call). Absent = nothing known: defaults apply
   * (npm for package.json, pip for requirements, the first declaring manifest).
   */
  files?: ReadonlySet<string>;
}

type Manager =
  | 'npm' | 'pnpm' | 'yarn' | 'bun' | 'deno'
  | 'pip' | 'poetry' | 'uv' | 'pdm' | 'pipenv'
  | 'maven' | 'gradle' | 'go' | 'cargo' | 'bundler' | 'composer' | 'nuget' | 'mix';

const base = (p: string) => p.slice(p.lastIndexOf('/') + 1);
const dirOf = (p: string) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '');
const join = (dir: string, f: string) => (dir ? `${dir}/${f}` : f);
const parents = (dir: string): string[] => {
  const out = [dir];
  while (dir) { dir = dirOf(dir); out.push(dir); }
  return out;
};
const unique = (xs: (string | undefined)[]) => [...new Set(xs.filter((x): x is string => !!x))];

/** POSIX shell quoting: plain words stay as written, anything else is single-quoted. */
export function shq(s: string): string {
  return /^[A-Za-z0-9@%+=:,./_~^-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`;
}
// eslint-disable-next-line no-control-regex
const UNSAFE = /[\u0000-\u001f\u007f]/;

const LOCK_MANAGER: Record<string, Manager> = {
  'package-lock.json': 'npm', 'npm-shrinkwrap.json': 'npm', 'pnpm-lock.yaml': 'pnpm', 'yarn.lock': 'yarn', 'bun.lock': 'bun', 'bun.lockb': 'bun',
  'deno.lock': 'deno', 'poetry.lock': 'poetry', 'uv.lock': 'uv', 'pdm.lock': 'pdm', 'Pipfile.lock': 'pipenv', 'Cargo.lock': 'cargo',
  'Gemfile.lock': 'bundler', 'gems.locked': 'bundler', 'composer.lock': 'composer', 'packages.lock.json': 'nuget', 'mix.lock': 'mix',
  'gradle.lockfile': 'gradle', 'go.sum': 'go',
};
const NPM_LOCKS = ['pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb', 'package-lock.json', 'npm-shrinkwrap.json'];
const PY_LOCKS = ['poetry.lock', 'uv.lock', 'pdm.lock', 'Pipfile.lock'];

const MANIFESTS: Partial<Record<Ecosystem, string[]>> = {
  npm: ['package.json'], pypi: ['pyproject.toml'], cargo: ['Cargo.toml'], rubygems: ['Gemfile'], composer: ['composer.json'], hex: ['mix.exs'], go: ['go.mod'],
};

interface Context {
  eco: Ecosystem;
  manager: Manager;
  /** The file a person edits (declaring manifest), repo-relative. */
  file: string;
  /** The lockfile that changes, when known. */
  lockfile?: string;
  read: (p: string) => Promise<string | null>;
}


/** The manifest that declares the asset (the asset's own path when it is one) and the lockfile next to or above it. */
async function locate(i: RecipeInput, eco: Ecosystem): Promise<Context | undefined> {
  const path = i.asset.location.manifestPath;
  if (!path) return undefined;
  const f = base(path);
  const reader = async (p: string) => {
    if (!i.read) return null;
    try { return await i.read(p); } catch { return null; }
  };
  const exists = (p: string) => i.files?.has(p) === true;
  const lockManager = LOCK_MANAGER[f];
  const isLock = lockManager !== undefined && !(eco === 'nuget' && f !== 'packages.lock.json');
  let file = path;
  if (isLock) {
    const candidates = i.adapter?.declaringManifests?.(path) ?? MANIFESTS[eco]?.map((m) => join(dirOf(path), m)) ?? [];
    let chosen: string | undefined;
    for (const c of candidates) if (exists(c)) { chosen = c; break; }
    file = chosen ?? candidates[0] ?? path;
  }
  const dir = dirOf(file);
  const lockIn = async (names: readonly string[], dirs: readonly string[]): Promise<string | undefined> => {
    for (const d of dirs) for (const n of names) if (exists(join(d, n))) return join(d, n);
    return undefined;
  };
  let manager: Manager | undefined;
  let lockfile: string | undefined = isLock ? path : undefined;
  switch (eco) {
    case 'npm': {
      if (isLock) manager = lockManager;
      else {
        lockfile = await lockIn(NPM_LOCKS, parents(dir));
        manager = lockfile ? LOCK_MANAGER[base(lockfile)] : f === 'deno.json' || f === 'deno.jsonc' ? 'deno' : 'npm';
      }
      break;
    }
    case 'pypi': {
      if (isLock) { manager = lockManager; break; }
      if (/^requirements.*\.(txt|in)$|requirements\.txt$|^constraints.*\.txt$/.test(f) || /(^|\/)requirements\/[^/]+\.(txt|in)$/.test(file)) { manager = 'pip'; break; }
      if (f === 'Pipfile') { manager = 'pipenv'; lockfile = await lockIn(['Pipfile.lock'], [dir]); break; }
      lockfile = await lockIn(PY_LOCKS, [dir]);
      if (lockfile) manager = LOCK_MANAGER[base(lockfile)];
      else {
        const text = f === 'pyproject.toml' ? await reader(file) : null;
        manager = text && /^\[tool\.poetry/m.test(text) ? 'poetry' : text && /^\[tool\.pdm/m.test(text) ? 'pdm' : text && /^\[tool\.uv/m.test(text) ? 'uv' : 'pip';
      }
      break;
    }
    case 'maven':
      manager = /\.gradle(\.kts)?$|\.versions\.toml$|gradle\.lockfile$|\.txt$/.test(f) ? 'gradle' : f === 'pom.xml' ? 'maven' : undefined;
      if (manager === 'gradle' && !lockfile) {
        const moduleDir = /\.versions\.toml$/.test(f) ? dirOf(dir) : dir;
        lockfile = await lockIn(['gradle.lockfile'], [moduleDir]);
      }
      break;
    case 'go': manager = 'go'; lockfile ??= join(dir, 'go.sum'); if (file === path && f === 'go.sum') file = join(dir, 'go.mod'); break;
    case 'cargo': manager = 'cargo'; lockfile ??= await lockIn(['Cargo.lock'], parents(dir)); break;
    case 'rubygems': manager = 'bundler'; lockfile ??= await lockIn(['Gemfile.lock', 'gems.locked'], [dir]); break;
    case 'composer': manager = 'composer'; lockfile ??= await lockIn(['composer.lock'], [dir]); break;
    case 'nuget': manager = 'nuget'; lockfile ??= await lockIn(['packages.lock.json'], [dir]); break;
    case 'hex': manager = 'mix'; lockfile ??= await lockIn(['mix.lock'], [dir]); break;
    default: manager = undefined;
  }
  if (!manager) return undefined;
  return { eco, manager, file, ...(lockfile ? { lockfile } : {}), read: reader };
}

/** 1-based line of `name` in `file`, from the asset when it already knows it, else from the adapter's locator. */
async function lineOf(i: RecipeInput, c: Context, name: string): Promise<number | undefined> {
  if (c.file === i.asset.location.manifestPath && normalizeEcosystemName(c.eco, name) === normalizeEcosystemName(c.eco, i.asset.name) && i.asset.location.line) {
    return i.asset.location.line;
  }
  const locate = i.adapter?.declarationLines;
  if (!locate) return undefined;
  const text = await c.read(c.file);
  if (text === null) return undefined;
  try {
    const lines = locate.call(i.adapter, c.file, text);
    if (!lines) return undefined;
    const want = normalizeEcosystemName(c.eco, name);
    for (const [n, l] of lines) if (normalizeEcosystemName(c.eco, n) === want) return l;
  } catch {
    return undefined;
  }
  return undefined;
}

const ver = (eco: Ecosystem, v: string) => (eco === 'go' ? `v${v.replace(/^v/, '')}` : v);

/** Command(s) that move direct dependency `name` to `target` with this manager. */
function directCommands(c: Context, name: string, target: string, within: boolean, scope: Asset['location']['scope']): { commands: string[]; snippet?: FixRecipe['snippet']; manifestChanges: boolean } {
  const dev = scope === 'development';
  const at = `${name}@${target}`;
  const file = base(c.file);
  switch (c.manager) {
    case 'npm': return { commands: [`npm install ${dev ? '--save-dev ' : scope === 'optional' ? '--save-optional ' : ''}${shq(at)}`], manifestChanges: true };
    case 'pnpm': return { commands: [`pnpm add ${dev ? '--save-dev ' : scope === 'optional' ? '--save-optional ' : ''}${shq(at)}`], manifestChanges: true };
    case 'yarn': return { commands: [`yarn add ${dev ? '--dev ' : scope === 'optional' ? '--optional ' : ''}${shq(at)}`], manifestChanges: true };
    case 'bun': return { commands: [`bun add ${dev ? '--dev ' : scope === 'optional' ? '--optional ' : ''}${shq(at)}`], manifestChanges: true };
    case 'deno': return { commands: [`deno add ${dev ? '--dev ' : ''}${shq(`npm:${at}`)}`], manifestChanges: true };
    case 'pip':
      return within
        ? { commands: [`pip install --upgrade ${shq(`${name}==${target}`)}`], manifestChanges: false }
        : { commands: [`pip install -r ${shq(file)}`], snippet: { file: c.file, language: 'text', text: `${name}==${target}` }, manifestChanges: true };
    case 'poetry': return within ? { commands: [`poetry update ${shq(name)}`], manifestChanges: false } : { commands: [`poetry add ${dev ? '--group dev ' : ''}${shq(`${name}>=${target}`)}`], manifestChanges: true };
    case 'uv': return within ? { commands: [`uv lock --upgrade-package ${shq(name)}`], manifestChanges: false } : { commands: [`uv add ${dev ? '--dev ' : ''}${shq(`${name}>=${target}`)}`], manifestChanges: true };
    case 'pdm': return within ? { commands: [`pdm update ${shq(name)}`], manifestChanges: false } : { commands: [`pdm add ${dev ? '--dev ' : ''}${shq(`${name}>=${target}`)}`], manifestChanges: true };
    case 'pipenv': return within ? { commands: [`pipenv update ${shq(name)}`], manifestChanges: false } : { commands: [`pipenv install ${dev ? '--dev ' : ''}${shq(`${name}>=${target}`)}`], manifestChanges: true };
    case 'maven': {
      const [g, a] = name.split(':');
      return {
        commands: [`mvn versions:use-dep-version -Dincludes=${shq(name)} -DdepVersion=${shq(target)} -DforceVersion=true -DgenerateBackupPoms=false`],
        snippet: { file: c.file, language: 'xml', text: `<dependency>\n  <groupId>${g}</groupId>\n  <artifactId>${a}</artifactId>\n  <version>${target}</version>\n</dependency>` },
        manifestChanges: true,
      };
    }
    case 'gradle': {
      const catalog = /\.versions\.toml$/.test(file);
      return {
        commands: c.lockfile ? ['./gradlew dependencies --write-locks'] : [],
        snippet: catalog
          ? { file: c.file, language: 'toml', text: `"${name}:${target}"` }
          : { file: c.file, language: file.endsWith('.kts') ? 'kotlin' : 'groovy', text: `implementation("${name}:${target}")` },
        manifestChanges: true,
      };
    }
    case 'go': return { commands: [`go get ${shq(`${name}@${ver('go', target)}`)}`, 'go mod tidy'], manifestChanges: true };
    case 'cargo':
      return within
        ? { commands: [`cargo update -p ${shq(name)} --precise ${shq(target)}`], manifestChanges: false }
        : { commands: [`cargo add ${dev ? '--dev ' : scope === 'build' ? '--build ' : ''}${shq(at)}`], manifestChanges: true };
    case 'bundler':
      return within
        ? { commands: [`bundle update --conservative ${shq(name)}`], manifestChanges: false }
        : { commands: [`bundle update --conservative ${shq(name)}`], snippet: { file: c.file, language: 'ruby', text: `gem "${name}", ">= ${target}"` }, manifestChanges: true };
    case 'composer':
      return within
        ? { commands: [`composer update ${shq(name)} --with-dependencies`], manifestChanges: false }
        : { commands: [`composer require ${dev ? '--dev ' : ''}${shq(`${name}:^${target}`)}`], manifestChanges: true };
    case 'nuget': {
      if (file === 'packages.config') return { commands: [`nuget update packages.config -Id ${shq(name)} -Version ${shq(target)}`], manifestChanges: true };
      const project = /\.(cs|fs|vb)proj$/i.test(file) ? `${shq(file)} ` : '';
      return { commands: [`dotnet add ${project}package ${shq(name)} --version ${shq(target)}`, ...(c.lockfile ? ['dotnet restore --force-evaluate'] : [])], manifestChanges: true };
    }
    case 'mix':
      return within
        ? { commands: [`mix deps.update ${shq(name)}`], manifestChanges: false }
        : { commands: ['mix deps.get'], snippet: { file: c.file, language: 'elixir', text: `{:${name}, "~> ${target}"}` }, manifestChanges: true };
  }
}

/** Snippet + command that pin transitive `name` to `target` without a direct dependency on it. */
function overrideSteps(c: Context, name: string, target: string): { commands: string[]; snippet?: FixRecipe['snippet']; changes: (string | undefined)[] } {
  const json = (o: unknown) => JSON.stringify(o, null, 2);
  const pkgJson = c.lockfile ? join(dirOf(c.lockfile), 'package.json') : c.file;
  switch (c.manager) {
    case 'npm': return { snippet: { file: pkgJson, language: 'json', text: json({ overrides: { [name]: target } }) }, commands: ['npm install'], changes: [pkgJson, c.lockfile] };
    case 'pnpm': return { snippet: { file: pkgJson, language: 'json', text: json({ pnpm: { overrides: { [name]: target } } }) }, commands: ['pnpm install'], changes: [pkgJson, c.lockfile] };
    case 'yarn': return { snippet: { file: pkgJson, language: 'json', text: json({ resolutions: { [name]: target } }) }, commands: ['yarn install'], changes: [pkgJson, c.lockfile] };
    case 'bun': return { snippet: { file: pkgJson, language: 'json', text: json({ overrides: { [name]: target } }) }, commands: ['bun install'], changes: [pkgJson, c.lockfile] };
    case 'deno': return { commands: [`deno add ${shq(`npm:${name}@${target}`)}`], changes: [c.file, c.lockfile] };
    case 'pip': {
      const constraints = join(dirOf(c.file), 'constraints.txt');
      return { snippet: { file: constraints, language: 'text', text: `${name}>=${target}` }, commands: [`pip install -r ${shq(base(c.file))} -c constraints.txt`], changes: [constraints] };
    }
    case 'poetry': return { commands: [`poetry add ${shq(`${name}>=${target}`)}`], changes: [c.file, c.lockfile] };
    case 'uv': return { snippet: { file: c.file, language: 'toml', text: `[tool.uv]\nconstraint-dependencies = ["${name}>=${target}"]` }, commands: ['uv lock'], changes: [c.file, c.lockfile] };
    case 'pdm': return { snippet: { file: c.file, language: 'toml', text: `[tool.pdm.resolution.overrides]\n${name} = ">=${target}"` }, commands: ['pdm lock'], changes: [c.file, c.lockfile] };
    case 'pipenv': return { commands: [`pipenv install ${shq(`${name}>=${target}`)}`], changes: [c.file, c.lockfile] };
    case 'maven': {
      const [g, a] = name.split(':');
      return {
        snippet: { file: c.file, language: 'xml', text: `<dependencyManagement>\n  <dependencies>\n    <dependency>\n      <groupId>${g}</groupId>\n      <artifactId>${a}</artifactId>\n      <version>${target}</version>\n    </dependency>\n  </dependencies>\n</dependencyManagement>` },
        commands: [], changes: [c.file],
      };
    }
    case 'gradle': {
      const build = /\.gradle(\.kts)?$/.test(c.file) ? c.file : join(dirOf(c.file).replace(/(^|\/)gradle$/, ''), 'build.gradle.kts');
      return {
        snippet: { file: build, language: build.endsWith('.kts') ? 'kotlin' : 'groovy', text: `dependencies {\n    constraints {\n        implementation("${name}:${target}")\n    }\n}` },
        commands: c.lockfile ? ['./gradlew dependencies --write-locks'] : [], changes: [build, c.lockfile],
      };
    }
    case 'go': return { commands: [`go get ${shq(`${name}@${ver('go', target)}`)}`, 'go mod tidy'], changes: [c.file, c.lockfile] };
    case 'cargo': return { commands: [`cargo update -p ${shq(name)} --precise ${shq(target)}`], changes: [c.lockfile] };
    case 'bundler': return { commands: [`bundle update --conservative ${shq(name)}`], changes: [c.lockfile] };
    case 'composer': return { commands: [`composer update ${shq(name)} --with-dependencies`], changes: [c.lockfile] };
    case 'nuget': {
      const project = /\.(cs|fs|vb)proj$/i.test(c.file) ? `${shq(base(c.file))} ` : '';
      return { commands: [`dotnet add ${project}package ${shq(name)} --version ${shq(target)}`, ...(c.lockfile ? ['dotnet restore --force-evaluate'] : [])], changes: [c.file, c.lockfile] };
    }
    case 'mix': return { snippet: { file: c.file, language: 'elixir', text: `{:${name}, "~> ${target}", override: true}` }, commands: ['mix deps.get'], changes: [c.file, c.lockfile] };
  }
}

/** The recipe for a fix, or undefined when the ecosystem/manager is unknown or a value is unsafe for a command. */
export async function buildFixRecipe(i: RecipeInput): Promise<FixRecipe | undefined> {
  const eco = i.asset.ecosystem;
  if (!eco) return undefined;
  const values = [i.asset.name, i.fix.targetVersion, i.fix.parent?.name ?? '', i.fix.parent?.targetVersion ?? '', i.asset.location.manifestPath ?? ''];
  if (values.some((v) => UNSAFE.test(v))) return undefined;
  const c = await locate(i, eco);
  if (!c) return undefined;
  const workingDir = dirOf(c.file);
  const within = i.fix.withinConstraint;

  if (i.fix.parent) {
    const p = i.fix.parent;
    const steps = directCommands(c, p.name, p.targetVersion, within, i.asset.location.direct && i.asset.name === p.name ? i.asset.location.scope : undefined);
    const line = await lineOf(i, c, p.name);
    return {
      kind: 'parent', file: c.file, ...(line ? { line } : {}),
      parent: { name: p.name, fromVersion: p.currentVersion, toVersion: p.targetVersion },
      commands: steps.commands, workingDir, ...(steps.snippet ? { snippet: steps.snippet } : {}),
      changes: unique([steps.manifestChanges ? c.file : undefined, c.lockfile]), withinRange: within,
    };
  }
  if (i.asset.location.direct) {
    const steps = directCommands(c, i.asset.name, i.fix.targetVersion, within, i.asset.location.scope);
    const line = await lineOf(i, c, i.asset.name);
    return {
      kind: 'direct', file: c.file, ...(line ? { line } : {}),
      commands: steps.commands, workingDir, ...(steps.snippet ? { snippet: steps.snippet } : {}),
      changes: unique([steps.manifestChanges ? c.file : undefined, c.lockfile]), withinRange: within,
    };
  }
  // Transitive without a parent upgrade: pin it. The card links to the direct dependency that brings it in.
  const steps = overrideSteps(c, i.asset.name, i.fix.targetVersion);
  const via = i.asset.location.introducedBy?.[0]?.[0];
  const viaName = via ? via.slice(0, via.lastIndexOf('@') > 0 ? via.lastIndexOf('@') : via.length) : undefined;
  const line = viaName ? await lineOf(i, c, viaName) : undefined;
  return {
    kind: 'override', file: c.file, ...(line ? { line } : {}),
    commands: steps.commands, workingDir: steps.snippet ? dirOf(steps.snippet.file) : workingDir, ...(steps.snippet ? { snippet: steps.snippet } : {}),
    changes: unique(steps.changes), withinRange: false,
  };
}
