/**
 * Checkout-wide, static evaluation of NuGet direct dependencies per project (no MSBuild, no restore).
 *
 * For every *.csproj / *.fsproj / *.vbproj, mirrors what the .NET SDK imports around a project:
 *   Directory.Build.props (nearest above, plus what it Imports, e.g. GetPathOfFileAbove chains)
 *   -> Directory.Packages.props (nearest above, plus its Imports)   [central package management, CPM]
 *   -> the project file (plus its explicit Imports)
 *   -> Directory.Build.targets (nearest above, plus its Imports).
 * Properties are evaluated first over all files (last definition wins), then items, as MSBuild's two passes do.
 * Versions: VersionOverride, else (CPM) the central PackageVersion, else the reference's own Version.
 * GlobalPackageReference entries apply to every project under the Directory.Packages.props.
 * Conditions are not evaluated (all items count). Anything we cannot evaluate statically is reported as a gap.
 */
import { exactNuGetVersion, isPackagesConfig, normalizeNuGetId } from './manifest.js';
import {
  applyProperties, dirOf, expandProperties, findAbove, isProjectFile, isTrue, joinRel, parseMsBuildFile, PropertyBag, resolveImport,
  type MsBuildFile, type MsBuildItem,
} from './msbuild.js';

/** Repo-relative file: *.csproj/*.fsproj/*.vbproj, *.props, *.targets, packages.lock.json, packages.config, global.json. */
export interface NuGetFile { relPath: string; content: string }

/** sdk.version of a global.json, if readable. */
function globalJsonSdk(content: string | undefined): string | undefined {
  if (content === undefined) return undefined;
  try {
    const j = JSON.parse(content.replace(/^\uFEFF/, '').replace(/^\s*\/\/.*$/gm, '')) as { sdk?: { version?: unknown } };
    return typeof j.sdk?.version === 'string' ? j.sdk.version : undefined;
  } catch {
    return undefined;
  }
}

export interface NuGetDirectPackage {
  name: string;
  /** Range as written (after property expansion); "" when no version could be found. */
  constraint: string;
  /** Exact version when the range pins one (bare version or [x]). */
  version?: string;
  /** File whose edit changes the version: Directory.Packages.props under CPM, else the declaring file. */
  versionSource: string;
  /** File declaring the PackageReference (the project, or a Directory.Build.props for inherited references). */
  declaredIn: string;
  /** PrivateAssets=all (analyzers, build tools) or a test project: never shipped. */
  development: boolean;
  /** PrivateAssets=all: does not flow to projects that reference this one. */
  privateAssetsAll: boolean;
}

export interface NuGetProject {
  path: string;
  targetFrameworks: string[];
  cpm: boolean;
  /** Governing Directory.Packages.props, if any. */
  packagesProps?: string;
  /** packages.lock.json next to the project, if committed. */
  lockfile?: string;
  /** IsTestProject or references Microsoft.NET.Test.Sdk. */
  testProject: boolean;
  /** <Project Sdk="..."> of the project file (e.g. Microsoft.NET.Sdk.Web). */
  sdk?: string;
  /** FrameworkReference items (e.g. Microsoft.AspNetCore.App). */
  frameworkReferences: string[];
  /** .NET SDK version pinned by the nearest global.json (sdk.version), if any. */
  sdkVersion?: string;
  packages: NuGetDirectPackage[];
  projectReferences: string[];
}

export interface NuGetCheckout {
  projects: NuGetProject[];
  /** packages.config files (legacy, not evaluated here: parse them with parseNuGetManifest). */
  packagesConfigs: string[];
  gaps: string[];
}

const TEST_SDK = 'microsoft.net.test.sdk';

interface Evaluated { path: string; file: MsBuildFile }

export function evaluateNuGetCheckout(input: { files: readonly NuGetFile[] }): NuGetCheckout {
  const byPath = new Map(input.files.map((f) => [f.relPath, f.content]));
  const { projects, gaps } = evaluate([...byPath.keys()].filter(isProjectFile).sort(), (rel) => byPath.get(rel));
  const packagesConfigs = [...byPath.keys()].filter(isPackagesConfig).sort();
  return { projects, packagesConfigs, gaps };
}

/**
 * One project, with the surrounding files read on demand (Directory.Build.props/.targets and
 * Directory.Packages.props above it, their Imports, global.json, the sibling packages.lock.json). `read` returns undefined
 * for a missing file; it must confine reads to the checkout (inventory's repoFiles does).
 */
export function evaluateNuGetProject(input: { path: string; read: (relPath: string) => string | undefined }): { project: NuGetProject; gaps: string[] } {
  const { projects, gaps } = evaluate([input.path], input.read);
  return { project: projects[0]!, gaps };
}

function evaluate(projectPaths: readonly string[], readFile: (rel: string) => string | undefined): { projects: NuGetProject[]; gaps: string[] } {
  const contents = new Map<string, string | undefined>();
  const read = (rel: string): string | undefined => {
    if (!contents.has(rel)) contents.set(rel, readFile(rel));
    return contents.get(rel);
  };
  const exists = (rel: string) => read(rel) !== undefined;
  const parsed = new Map<string, MsBuildFile | null>();
  const gaps = new Set<string>();
  const load = (rel: string): MsBuildFile | null => {
    if (!parsed.has(rel)) {
      try {
        parsed.set(rel, parseMsBuildFile(read(rel) ?? ''));
      } catch {
        gaps.add(`${rel}: not well-formed XML, its NuGet references were not read`);
        parsed.set(rel, null);
      }
    }
    return parsed.get(rel)!;
  };

  const projects: NuGetProject[] = [];
  for (const path of projectPaths) {
    const dir = dirOf(path);
    const name = path.slice(dir ? dir.length + 1 : 0).replace(/\.[^.]+$/, '');
    const props = new PropertyBag({
      MSBuildProjectDirectory: dir, MSBuildProjectName: name, MSBuildProjectFile: path.slice(dir ? dir.length + 1 : 0), Configuration: 'Debug',
    });
    const order: Evaluated[] = [];
    const seen = new Set<string>();
    // Imports that could not be evaluated, per importing file; turned into gaps once the project is known (below).
    const unresolvedImports = new Map<string, string[]>();
    // Pass 1 (properties) happens while walking, so later Import paths can use earlier properties.
    const visit = (rel: string) => {
      if (seen.has(rel)) return;
      seen.add(rel);
      const file = load(rel);
      if (!file) return;
      for (const imp of file.imports) {
        const target = resolveImport(imp.project, rel, props, exists);
        if (target) visit(target);
        else if (!/^\s*\$\(MSBuild(Extensions|Sdks)Path|Sdk\.(props|targets)$|^\s*\$\(MSBuildBinPath|\$\(VSToolsPath\)|\$\(MSBuildToolsPath\)/i.test(imp.project)
          && !/GetPathOfFileAbove|GetDirectoryNameOfFileAbove/i.test(imp.project) && !isRestoredPackageImport(imp.project)) {
          unresolvedImports.set(rel, [...(unresolvedImports.get(rel) ?? []), imp.project]);
        }
      }
      props.set('MSBuildThisFileDirectory', dirOf(rel) ? `${dirOf(rel)}/` : '');
      applyProperties(file, props);
      order.push({ path: rel, file });
    };
    const dbp = findAbove(dir, 'Directory.Build.props', exists);
    if (dbp) visit(dbp);
    const dpp = findAbove(dir, 'Directory.Packages.props', exists);
    if (dpp) visit(dpp);
    visit(path);
    const dbt = findAbove(dir, 'Directory.Build.targets', exists);
    if (dbt) visit(dbt);

    // Pass 2: items with the final property values.
    const cpm = isTrue(props.get('ManagePackageVersionsCentrally'));
    const central = new Map<string, { version: string; source: string }>();
    const globals: { item: MsBuildItem; source: string }[] = [];
    const refs = new Map<string, { item: MsBuildItem; source: string; version?: string; versionFrom?: string }>();
    const projectRefs = new Set<string>();
    const frameworkRefs = new Set<string>();
    for (const { path: src, file } of order) {
      // Reserved per-file property: item paths in an imported file are written relative to that file.
      props.set('MSBuildThisFileDirectory', dirOf(src) ? `${dirOf(src)}/` : '');
      for (const it of file.items) {
        const key = normalizeNuGetId(expandProperties(it.id, props).value);
        if (it.kind === 'PackageVersion') {
          if (it.op === 'Remove') central.delete(key);
          else if (it.version !== undefined && (it.op === 'Include' || central.has(key))) central.set(key, { version: expandProperties(it.version, props).value, source: src });
        } else if (it.kind === 'GlobalPackageReference') {
          if (it.op === 'Include') globals.push({ item: it, source: src });
        } else if (it.kind === 'FrameworkReference') {
          if (it.op === 'Include') frameworkRefs.add(expandProperties(it.id, props).value);
        } else if (it.kind === 'ProjectReference') {
          if (it.op !== 'Include') continue;
          const { value, unresolved } = expandProperties(it.id, props);
          // Item paths are relative to the project directory; $(MSBuild...Directory) prefixes expand to repo-relative ones.
          const target = unresolved ? null : joinRel(it.id.trim().startsWith('$(') ? '' : dir, value);
          if (target && exists(target)) projectRefs.add(target);
        } else if (it.kind === 'PackageReference') {
          if (it.op === 'Remove') { refs.delete(key); continue; }
          if (it.op === 'Update') {
            const prev = refs.get(key);
            if (prev && (it.version ?? it.versionOverride) !== undefined) {
              prev.version = it.versionOverride ?? it.version;
              prev.versionFrom = src;
            }
            continue;
          }
          refs.set(key, { item: it, source: src, ...(it.version !== undefined ? { version: it.version, versionFrom: src } : {}) });
        }
      }
    }
    // A project restored from packages.config (legacy format, no PackageReference) takes its NuGet packages only
    // from that file, which is read on its own; an Import cannot add packages to it, so an unevaluated one is no gap
    // (nuget-openlivewriter: 9 such projects, 2-3 build-settings imports each, were one gap line per import).
    const packagesConfigProject = !refs.size && !globals.length
      && [joinRel(dir, 'packages.config'), joinRel(dir, `packages.${name}.config`)].some((p) => p !== null && exists(p));
    if (!packagesConfigProject) {
      for (const [rel, imports] of unresolvedImports) {
        const uniq = [...new Set(imports)];
        gaps.add(uniq.length === 1
          ? `${rel}: Import "${uniq[0]}" could not be evaluated statically; NuGet references it adds are not seen`
          : `${rel}: ${uniq.length} Imports could not be evaluated statically (${uniq.map((i) => `"${i}"`).join(', ')}); NuGet references they add are not seen`);
      }
    }
    const testProject = isTrue(props.get('IsTestProject')) || refs.has(TEST_SDK);
    const packages: NuGetDirectPackage[] = [];
    const add = (id: string, raw: string | undefined, versionSource: string, declaredIn: string, privateAssets?: string) => {
      const { value, unresolved } = raw === undefined ? { value: '', unresolved: false } : expandProperties(raw, props);
      if (unresolved) gaps.add(`${path}: ${id} version "${raw}" uses properties that cannot be evaluated statically`);
      const constraint = unresolved ? '' : value;
      const version = exactNuGetVersion(constraint);
      const privateAssetsAll = (privateAssets ?? '').toLowerCase().split(';').map((x) => x.trim()).includes('all');
      packages.push({ name: id, constraint, ...(version ? { version } : {}), versionSource, declaredIn, development: testProject || privateAssetsAll, privateAssetsAll });
    };
    for (const [key, r] of refs) {
      const id = expandProperties(r.item.id, props).value;
      if (r.item.versionOverride !== undefined) add(id, r.item.versionOverride, r.source, r.source, r.item.privateAssets);
      else if (cpm && central.has(key)) add(id, central.get(key)!.version, central.get(key)!.source, r.source, r.item.privateAssets);
      else if (r.version !== undefined) add(id, r.version, r.versionFrom ?? r.source, r.source, r.item.privateAssets);
      else {
        gaps.add(`${path}: PackageReference ${id} has no version${cpm ? ' and no central PackageVersion' : ' (central package management is off)'}`);
        add(id, undefined, r.source, r.source, r.item.privateAssets);
      }
    }
    if (cpm) {
      for (const g of globals) {
        const key = normalizeNuGetId(g.item.id);
        if (refs.has(key)) continue;
        add(g.item.id, g.item.version, g.source, g.source, 'all');
      }
    }
    packages.sort((a, b) => cmp(normalizeNuGetId(a.name), normalizeNuGetId(b.name)));
    const tfms = (props.get('TargetFrameworks') || props.get('TargetFramework') || '').split(';').map((s) => s.trim()).filter((s) => s && !s.includes('$('));
    const lock = joinRel(dir, 'packages.lock.json');
    const sdk = load(path)?.sdk;
    const globalJson = findAbove(dir, 'global.json', exists);
    const sdkVersion = globalJson ? globalJsonSdk(read(globalJson)) : undefined;
    projects.push({
      path, targetFrameworks: [...new Set(tfms)], cpm, ...(dpp ? { packagesProps: dpp } : {}), ...(lock && exists(lock) ? { lockfile: lock } : {}),
      testProject, ...(sdk ? { sdk } : {}), frameworkReferences: [...frameworkRefs].sort(), ...(sdkVersion ? { sdkVersion } : {}),
      packages, projectReferences: [...projectRefs].sort(),
    });
  }
  return { projects, gaps: [...gaps].sort() };
}

/**
 * An Import of a restored package's own build file (`..\packages\<Id>.<Version>\build\<Id>.targets`, written
 * by packages.config restore; `$(NuGetPackageRoot)` / `$(Pkg<Id>)` for PackageReference) belongs to a package that is
 * already inventoried from the project's references. It is not in the checkout before restore, and is never a source
 * of NuGet references, so it is not a gap.
 */
export function isRestoredPackageImport(project: string): boolean {
  return /(^|[\\/)])packages[\\/][^\\/]+?\.\d+(\.\d+){1,3}(-[^\\/]+)?[\\/]build(Transitive|Multitargeting)?[\\/]/i.test(project)
    || /\$\((NuGetPackageRoot|Pkg[A-Za-z0-9_]+)\)/.test(project);
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
