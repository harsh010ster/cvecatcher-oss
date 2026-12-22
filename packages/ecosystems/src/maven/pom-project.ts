import { EffectivePomBuilder, readRawPom, repositoryPomSource, type EffectivePom, type PomSource, type RawPom } from './pom-model.js';
import { MAVEN_CENTRAL } from './adapter.js';
import { declaredRepositoriesHttp, pomRepositories } from './repositories.js';
import { resolveMavenTree, type MavenGraphDeps, type Requirement } from './resolve.js';
import { multiRepositoryPomSource } from './sbt.js';

export interface MavenPomFile {
  /** Repo-relative path of a pom.xml. */
  relPath: string;
  content: string;
}

export interface MavenResolvedPackage {
  name: string;
  version: string;
  direct: boolean;
  scope: 'runtime' | 'development';
  /** The pom.xml (module) whose build uses this package. */
  manifestPath: string;
  via: string[];
  /** The chain Maven mediation selected a transitive package through (see ResolvedMavenPackage). */
  introducedBy?: string[][];
}

export interface MavenProjectResolver {
  /** Resolves every pom.xml of one checkout (a reactor: sibling modules are resolved locally, never fetched). */
  resolvePoms(files: MavenPomFile[]): Promise<{ packages: MavenResolvedPackage[]; gaps: string[] }>;
}

export interface MavenProjectResolverDeps extends MavenGraphDeps {
  /** POM source for parents and BOMs. Default: the Maven repository at `mavenRepo` (Maven Central) over `http`. */
  poms?: PomSource;
  /** Backoff sleep for repository retries (tests inject a no-op). */
  sleep?: (ms: number) => Promise<void>;
}

const BAD = /\$\{|^[[(]|@[A-Za-z0-9_.-]+@/;

/**
 * Static Maven resolution for pom.xml projects: effective POM (parent chain, properties, BOM imports) from the
 * repository, then the transitive tree with Maven's nearest-wins semantics (resolveMavenTree). The build (mvn/mvnw,
 * extensions, plugins) is never executed. Everything that is not seen is returned in `gaps`, never guessed.
 */
export function createMavenProjectResolver(deps: MavenProjectResolverDeps): MavenProjectResolver {
  return {
    async resolvePoms(files) {
      const gaps: string[] = [];
      const raws = new Map<string, RawPom>();
      for (const f of [...files].sort((a, b) => (a.relPath < b.relPath ? -1 : 1))) {
        try {
          raws.set(f.relPath, readRawPom(f.content, f.relPath));
        } catch (e) {
          gaps.push(`${f.relPath}: not a readable POM (${e instanceof Error ? e.message : 'error'})`);
        }
      }
      // Public <repositories> (Google Maven for Android/Firebase builds, Apache snapshots, ...) are read after
      // Maven Central for parent/BOM POMs, maven-metadata.xml and artifacts deps.dev does not know. Others are a gap.
      const declared = pomRepositories(raws);
      for (const s of declared.skipped) gaps.push(`${s.relPath}: repository at ${s.host} is not a public repository and was not contacted; artifacts published only there could not be resolved`);
      const opts = {
        ...(deps.logger ? { logger: deps.logger } : {}), ...(deps.timeoutMs ? { timeoutMs: deps.timeoutMs } : {}), ...(deps.sleep ? { sleep: deps.sleep } : {}),
      };
      const poms = deps.poms ?? (declared.repositories.length
        ? multiRepositoryPomSource({ http: deps.http, repositories: [deps.mavenRepo ?? MAVEN_CENTRAL, ...declared.repositories], ...opts })
        : repositoryPomSource({ http: deps.http, ...(deps.mavenRepo ? { repositoryUrl: deps.mavenRepo } : {}), ...opts }));
      const treeDeps: MavenGraphDeps = declared.repositories.length ? { ...deps, http: declaredRepositoriesHttp(deps.http, declared.repositories, deps) } : deps;
      const builder = new EffectivePomBuilder({ source: poms, local: raws });
      const models = new Map<string, EffectivePom>();
      for (const [rel, raw] of raws) models.set(rel, await builder.forLocal(rel, raw));

      // Reactor modules: their compile/runtime dependencies stand in for deps.dev requirements.
      const local = new Map<string, Requirement[]>();
      const isLocal = (name: string) => [...models.values()].some((m) => m.name === name);
      for (const m of models.values()) {
        local.set(m.name, m.dependencies.flatMap((d): Requirement[] => {
          const scope = (d.scope ?? 'compile').toLowerCase();
          if ((scope !== 'compile' && scope !== 'runtime') || d.optional || d.type === 'pom') return [];
          if (isLocal(d.name)) return [{ name: d.name, version: 'reactor', scope, exclusions: d.exclusions }];
          if (!d.version || BAD.test(d.version)) return [];
          return [{ name: d.name, version: d.version, scope, exclusions: d.exclusions }];
        }));
      }

      const packages: MavenResolvedPackage[] = [];
      for (const [rel, m] of models) {
        const where = (g: string) => `${rel}: ${g}`;
        gaps.push(...m.gaps.map(where));
        if (m.profileDependencies) gaps.push(where('dependencies declared in <profiles> are not evaluated'));
        const directs = m.dependencies.map((d) => ({
          name: d.name, version: local.has(d.name) ? 'reactor' : d.version ?? '', exclusions: d.exclusions, ...(d.scope ? { scope: d.scope } : {}),
        }));
        const res = await resolveMavenTree({ directs, managed: m.managed, local }, treeDeps);
        gaps.push(...res.gaps.map(where));
        for (const p of res.packages) packages.push({ ...p, manifestPath: rel });
      }
      packages.sort((a, b) => (a.manifestPath < b.manifestPath ? -1 : a.manifestPath > b.manifestPath ? 1 : a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      return { packages, gaps: [...new Set(gaps)].sort() };
    },
  };
}
