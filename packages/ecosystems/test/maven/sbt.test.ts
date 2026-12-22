import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  createSbtProjectResolver, parseSbtBuild, pluginVersionHeuristic, publicRepositoryUrl, scalaBinaryVersion, withRepositoryFallback,
} from '../../src/maven/sbt.js';

// Plain numeric comparison is enough for these fixtures (the real worker passes the Maven VersionScheme).
const cmp = (a: string, b: string) => {
  const pa = a.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
  const pb = b.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  return 0;
};

const DD = 'https://api.deps.dev/v3/systems/maven/packages';
const CENTRAL = 'https://repo1.maven.org/maven2';
const reqUrl = (name: string, version: string) => `GET ${DD}/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}:requirements`;
const requirements = (deps: [string, string, string?][]) => ({
  maven: { dependencies: deps.map(([name, v, scope]) => ({ name, resolvedName: name, resolvedVersion: v, scope: scope ?? 'compile' })) },
});
const pom = (g: string, a: string, v: string, deps: [string, string, string, string?][] = []) => `<project><groupId>${g}</groupId><artifactId>${a}</artifactId><version>${v}</version><dependencies>${
  deps.map(([dg, da, dv, scope]) => `<dependency><groupId>${dg}</groupId><artifactId>${da}</artifactId><version>${dv}</version>${scope ? `<scope>${scope}</scope>` : ''}</dependency>`).join('')
}</dependencies></project>`;
const pomUrl = (repo: string, g: string, a: string, v: string) => `GET ${repo}/${g.replace(/\./g, '/')}/${a}/${v}/${a}-${v}.pom`;

// Trimmed from lichess-org/lila (dogfood round 2, a test scan of lila): Scala 3 indentation syntax, objects,
// %% suffixes, % Test / "provided" / "compile", classifier, multi-line vals, list-map, BuildInfo version, resolvers.
const DEPENDENCIES = `import sbt.*, Keys.*

object Dependencies:
  val arch = if System.getProperty("os.arch").toLowerCase.startsWith("aarch") then "aarch_64" else "x86_64"
  val (os, notifier) =
    if System.getProperty("os.name").toLowerCase.startsWith("mac") then ("osx", "kqueue")
    else ("linux", "epoll")

  val jitpack = "jitpack".at("https://jitpack.io")
  val lilaMaven = "lila-maven".at("https://raw.githubusercontent.com/lichess-org/lila-maven/master")

  val cats = "org.typelevel" %% "cats-core" % "2.13.0"
  val compression = "com.github.lichess-org" % "compression" % "3.2.1"
  val caffeine = "com.github.ben-manes.caffeine" % "caffeine" % "3.3.1" % "compile"
  val nettyTransport =
    ("io.netty" % s"netty-transport-native-$notifier" % "4.2.21.Final").classifier(s"$os-$arch")
  val lilaSearch = ("com.github.lichess-org.lila-search" %% "client" % "3.6.2")
  val munit = "org.scalameta" %% "munit" % "1.3.6" % Test
  val probabilisticDataStructures =
    "com.github.lenguyenthanh" % "scala-probabilistic-data-structures" % "0.0.2"
  /* a block comment with "fake" % "coordinates" % "1.0" */
  // val old = "org.old" % "old" % "0.1"

  object tests:
    val bundle = Seq(munit)

  object chess:
    val version = "18.1.0"
    val org = "com.github.lichess-org.scalachess"
    val core = org %% "scalachess" % version
    val testKit = org %% "scalachess-test-kit" % version % Test
    def bundle = Seq(core, testKit)

  object flexmark:
    val version = "0.64.8"
    val bundle =
      ("com.vladsch.flexmark" % "flexmark" % version) ::
        List("ext-tables", "html2md-converter")
          .map { ext =>
            "com.vladsch.flexmark" % s"flexmark-$ext" % version
          }

  object macwire:
    val version = "2.6.7"
    val macros = "com.softwaremill.macwire" %% "macros" % version % "provided"

  object play:
    import lichess.play.sbt.BuildInfo.version as playVersion
    val liplay = "com.github.lichess-org.liplay"
    val api = liplay %% "play" % playVersion
    val json = "org.playframework" %% "play-json" % "3.0.6"
`;

const BUILD_SETTINGS = `import sbt.*, Keys.*

object BuildSettings:
  import Dependencies.*
  val globalScalaVersion = "3.10.1"
  def buildSettings =
    Seq(
      resolvers ++= Seq(jitpack, lilaMaven, Resolver.sonatypeCentralSnapshots),
      scalaVersion := globalScalaVersion,
      organization := "org.lichess"
    )
  lazy val defaultLibs: Seq[ModuleID] = Seq(cats, play.api, chess.core)
  def module(name: String, deps: Seq[sbt.ClasspathDep[sbt.ProjectReference]], libs: Seq[ModuleID]) =
    Project(name, file("modules/" + name))
      .dependsOn(deps*)
      .settings(libraryDependencies ++= defaultLibs ++ libs, buildSettings)
`;

const BUILD_SBT = `import BuildSettings.*
import Dependencies.*

lazy val root = Project("lila", file(".")).settings(buildSettings)

libraryDependencies ++= chess.bundle ++ Seq(
  play.json, compression, caffeine, nettyTransport, macwire.macros
) ++ tests.bundle

lazy val core = module("core", Seq(), Seq(lilaSearch) ++ flexmark.bundle)
lazy val memo = module("memo", Seq(core), Seq(probabilisticDataStructures, "org.example" %% "inline-lib" % "1.0.0"))
Test / libraryDependencies += "org.example" % "test-only" % "2.0.0"
dependencyOverrides += "io.netty" % "netty-codec-http" % "4.2.17.Final"
`;

const PLUGINS = `resolvers += "jitpack".at("https://jitpack.io")
addSbtPlugin("com.github.lichess-org.liplay" % "sbt-plugin" % "3.2.0")
addSbtPlugin("com.github.sbt" % "sbt-native-packager" % "1.13.0")
`;

const LILA = [
  { relPath: 'build.sbt', content: BUILD_SBT },
  { relPath: 'project/BuildSettings.scala', content: BUILD_SETTINGS },
  { relPath: 'project/Dependencies.scala', content: DEPENDENCIES },
  { relPath: 'project/plugins.sbt', content: PLUGINS },
];

describe('parseSbtBuild (dogfood lila: sbt builds were invisible, 0/37 Maven findings)', () => {
  const m = parseSbtBuild(LILA);

  it('reads every declared coordinate with the Scala binary suffix, configuration and declaring file', () => {
    expect(m.scalaVersion).toBe('3.10.1');
    expect(m.dependencies.map((d) => `${d.name}@${d.version} ${d.scope}${d.configuration ? ` ${d.configuration}` : ''} ${d.manifestPath}`)).toEqual([
      'com.github.ben-manes.caffeine:caffeine@3.3.1 runtime compile project/Dependencies.scala',
      'com.github.lenguyenthanh:scala-probabilistic-data-structures@0.0.2 runtime project/Dependencies.scala',
      'com.github.lichess-org.lila-search:client_3@3.6.2 runtime project/Dependencies.scala',
      'com.github.lichess-org.liplay:play_3@3.2.0 runtime project/Dependencies.scala',
      'com.github.lichess-org.scalachess:scalachess-test-kit_3@18.1.0 development test project/Dependencies.scala',
      'com.github.lichess-org.scalachess:scalachess_3@18.1.0 runtime project/Dependencies.scala',
      'com.github.lichess-org:compression@3.2.1 runtime project/Dependencies.scala',
      'com.softwaremill.macwire:macros_3@2.6.7 development provided project/Dependencies.scala',
      'com.vladsch.flexmark:flexmark@0.64.8 runtime project/Dependencies.scala',
      'com.vladsch.flexmark:flexmark-ext-tables@0.64.8 runtime project/Dependencies.scala',
      'com.vladsch.flexmark:flexmark-html2md-converter@0.64.8 runtime project/Dependencies.scala',
      'org.example:inline-lib_3@1.0.0 runtime build.sbt',
      'org.example:test-only@2.0.0 development test build.sbt',
      'org.playframework:play-json_3@3.0.6 runtime project/Dependencies.scala',
      'org.scalameta:munit_3@1.3.6 development test project/Dependencies.scala',
      'org.typelevel:cats-core_3@2.13.0 runtime project/Dependencies.scala',
    ]);
  });

  it('reads overrides, resolvers and plugins; OS-dependent names and BuildInfo versions are gaps or labelled assumptions', () => {
    expect(m.overrides.map((d) => `${d.name}@${d.version}`)).toEqual(['io.netty:netty-codec-http@4.2.17.Final']);
    expect(m.resolvers).toEqual(['https://jitpack.io', 'https://raw.githubusercontent.com/lichess-org/lila-maven/master', 'https://central.sonatype.com/repository/maven-snapshots']);
    expect(m.plugins).toEqual([{ name: 'com.github.lichess-org.liplay:sbt-plugin', version: '3.2.0' }, { name: 'com.github.sbt:sbt-native-packager', version: '1.13.0' }]);
    expect(m.gaps).toEqual([
      'assumed: com.github.lichess-org.liplay:play_3 version 3.2.0 taken from sbt plugin com.github.lichess-org.liplay:sbt-plugin (its BuildInfo.version is compiled into the plugin)',
      "project/Dependencies.scala: a module's group or artifact is not statically known (notifier is not a statically known value)",
    ]);
  });

  it('is deterministic and independent of file order', () => {
    expect(parseSbtBuild([...LILA].reverse())).toEqual(m);
  });

  it('applies Scala suffixes: 2.13 builds, CrossVersion.full / for3Use2_13, %%% for the JVM with a gap', () => {
    const b = parseSbtBuild([{ relPath: 'build.sbt', content: `
ThisBuild / scalaVersion := "2.13.16"
val v = "1.0"
libraryDependencies ++= Seq(
  "org.a" %% "x" % v,
  ("org.a" %% "y" % v).cross(CrossVersion.full),
  "org.a" %%% "z" % v,
  "org.a" % "plain" % v exclude("org.b", "c"),
)
libraryDependencies += ("org.a" %% "scala2" % "2.0").cross(CrossVersion.for3Use2_13)
` }]);
    expect(b.dependencies.map((d) => d.name)).toEqual(['org.a:plain', 'org.a:scala2_2.13', 'org.a:x_2.13', 'org.a:y_2.13.16', 'org.a:z_2.13']);
    expect(b.gaps).toContain('%%% (Scala.js / Scala Native) dependencies are inventoried for the JVM platform only');
    const s3 = parseSbtBuild([{ relPath: 'build.sbt', content: 'scalaVersion := "3.3.4"\nlibraryDependencies += ("org.a" %% "old" % "1.0").cross(CrossVersion.for3Use2_13)\n' }]);
    expect(s3.dependencies.map((d) => d.name)).toEqual(['org.a:old_2.13']);
    expect(['3.10.1', '2.13.16', '2.12.20', 'x'].map(scalaBinaryVersion)).toEqual(['3', '2.13', '2.12', undefined]);
  });

  it('reports %% without a known scalaVersion and unknown versions as gaps instead of guessing', () => {
    const b = parseSbtBuild([{ relPath: 'build.sbt', content: 'libraryDependencies += "org.a" %% "x" % "1.0"\nlibraryDependencies += "org.a" % "y" % sys.props("v")\n' }]);
    expect(b.dependencies).toEqual([]);
    expect(b.gaps).toEqual([
      'build.sbt: org.a:x uses %% but scalaVersion is not known',
      'build.sbt: org.a:y has no statically known version (sys expression)',
    ]);
  });

  it('labels the BuildInfo heuristic only when exactly one plugin shares the groupId', () => {
    expect(pluginVersionHeuristic('g', [{ name: 'g:p', version: '1' }])).toEqual({ name: 'g:p', version: '1' });
    expect(pluginVersionHeuristic('g', [{ name: 'g:p', version: '1' }, { name: 'g:q', version: '2' }])).toBeUndefined();
    const b = parseSbtBuild([{ relPath: 'build.sbt', content: 'import other.sbt.BuildInfo.version as v\nscalaVersion := "3.3.4"\nlibraryDependencies += "org.x" %% "lib" % v\n' }]);
    expect(b.dependencies).toEqual([]);
    expect(b.gaps).toEqual(['build.sbt: org.x:lib_3 has no statically known version (v (imported from other.sbt.BuildInfo.version))']);
  });
});

describe('repositories', () => {
  it('allows public https repositories only; credentials, plain http and unknown hosts are refused', () => {
    expect(publicRepositoryUrl('https://jitpack.io/')).toBe('https://jitpack.io');
    expect(publicRepositoryUrl('https://repo.clojars.org')).toBe('https://repo.clojars.org');
    expect(publicRepositoryUrl('http://jitpack.io')).toBeUndefined();
    expect(publicRepositoryUrl('https://user:secret@jitpack.io')).toBeUndefined();
    expect(publicRepositoryUrl('https://nexus.corp.example/repo')).toBeUndefined();
    expect(publicRepositoryUrl('https://nexus.corp.example/repo', ['nexus.corp.example'])).toBe('https://nexus.corp.example/repo');
    expect(publicRepositoryUrl('s3://bucket/repo')).toBeUndefined();
  });

  it('answers deps.dev 404s from the first repository that has the POM, and never uses the :dependencies graph', async () => {
    const http = new RecordedHttpClient({
      [reqUrl('com.github.x:lib', '1.0')]: { status: 404, body: '{}' },
      [pomUrl(CENTRAL, 'com.github.x', 'lib', '1.0')]: { status: 404, body: '' },
      [pomUrl('https://jitpack.io', 'com.github.x', 'lib', '1.0')]: { body: pom('com.github.x', 'lib', '1.0', [['io.netty', 'netty-codec-http', '4.2.6.Final'], ['org.scala-lang', 'scala3-compiler_3', '3.3.3', 'provided']]) },
    });
    const fb = withRepositoryFallback({ http, repositories: [CENTRAL, 'https://jitpack.io'] });
    const graph = await fb.http.request({ method: 'GET', url: `${DD}/${encodeURIComponent('com.github.x:lib')}/versions/1.0:dependencies` });
    expect(graph.status).toBe(404);
    const res = await fb.http.request({ method: 'GET', url: reqUrl('com.github.x:lib', '1.0').slice(4) });
    const body = JSON.parse(new TextDecoder().decode(res.body)) as { maven: { dependencies: { name: string; resolvedVersion: string; scope: string }[] } };
    expect(body.maven.dependencies.map((d) => `${d.name}@${d.resolvedVersion} ${d.scope}`)).toEqual(['io.netty:netty-codec-http@4.2.6.Final compile', 'org.scala-lang:scala3-compiler_3@3.3.3 provided']);
    expect(fb.originOf('com.github.x:lib', '1.0')).toBe('https://jitpack.io');
    expect(http.requests.some((r) => r.endsWith(':dependencies'))).toBe(false);
  });
});

describe('createSbtProjectResolver', () => {
  const files = [{ relPath: 'build.sbt', content: `
scalaVersion := "3.3.4"
resolvers += "jitpack".at("https://jitpack.io")
resolvers += "corp".at("https://deploy:hunter2@nexus.corp.example/releases")
libraryDependencies ++= Seq(
  "com.github.lichess-org.liplay" %% "play-netty-server" % "3.2.0",
  "org.playframework" %% "play-json" % "3.0.6",
  "org.scalameta" %% "munit" % "1.0.0" % Test,
)
dependencyOverrides += "com.fasterxml.jackson.core" % "jackson-databind" % "2.14.0"
` }];
  const http = new RecordedHttpClient({
    // jitpack-only artifact: deps.dev has nothing, its POM comes from jitpack (provided deps dropped).
    [reqUrl('com.github.lichess-org.liplay:play-netty-server_3', '3.2.0')]: { status: 404, body: '{}' },
    [pomUrl(CENTRAL, 'com.github.lichess-org.liplay', 'play-netty-server_3', '3.2.0')]: { status: 404, body: '' },
    [pomUrl('https://jitpack.io', 'com.github.lichess-org.liplay', 'play-netty-server_3', '3.2.0')]: {
      body: pom('com.github.lichess-org.liplay', 'play-netty-server_3', '3.2.0', [['com.typesafe.netty', 'netty-reactive-streams-http', '3.1.0-M1'], ['org.scala-lang', 'scala3-compiler_3', '3.3.3', 'provided']]),
    },
    [reqUrl('com.typesafe.netty:netty-reactive-streams-http', '3.1.0-M1')]: { body: requirements([['io.netty:netty-codec-http', '4.2.6.Final']]) },
    [reqUrl('io.netty:netty-codec-http', '4.2.6.Final')]: { body: requirements([]) },
    [reqUrl('org.playframework:play-json_3', '3.0.6')]: { body: requirements([['com.fasterxml.jackson.core:jackson-databind', '2.14.3'], ['org.scala-lang:scala3-library_3', '3.3.1']]) },
    [reqUrl('com.fasterxml.jackson.core:jackson-databind', '2.14.3')]: { body: requirements([]) },
    [reqUrl('org.scala-lang:scala3-library_3', '3.3.1')]: { body: requirements([]) },
    [reqUrl('org.scala-lang:scala3-library_3', '3.3.4')]: { body: requirements([]) },
    [reqUrl('org.scalameta:munit_3', '1.0.0')]: { body: requirements([['junit:junit', '4.13.2']]) },
    [reqUrl('junit:junit', '4.13.2')]: { body: requirements([]) },
  });

  it('resolves transitively without sbt: jitpack POMs, forced overrides and Scala library, scopes and attribution', async () => {
    const res = await createSbtProjectResolver({ http, compare: cmp, concurrency: 1 }).resolveSbt(files);
    expect(res.packages.map((p) => `${p.name}@${p.version} ${p.scope}${p.direct ? ' direct' : ''}${p.configuration ? ` ${p.configuration}` : ''}${p.repositoryUrl ? ` ${p.repositoryUrl}` : ''}`)).toEqual([
      'com.fasterxml.jackson.core:jackson-databind@2.14.0 runtime compile', // dependencyOverrides lowers it (force)
      'com.github.lichess-org.liplay:play-netty-server_3@3.2.0 runtime direct compile https://jitpack.io',
      'com.typesafe.netty:netty-reactive-streams-http@3.1.0-M1 runtime compile',
      'io.netty:netty-codec-http@4.2.6.Final runtime compile',
      'junit:junit@4.13.2 development test',
      'org.playframework:play-json_3@3.0.6 runtime direct compile',
      'org.scala-lang:scala3-library_3@3.3.4 runtime direct compile', // forced to scalaVersion
      'org.scalameta:munit_3@1.0.0 development direct test',
    ]);
    expect(res.packages.every((p) => p.manifestPath === 'build.sbt')).toBe(true);
    // private resolver: a gap, never contacted, credentials never echoed
    expect(res.gaps).toEqual(['resolver https://nexus.corp.example/releases is not a known public repository; artifacts only published there are not resolved']);
    expect(http.requests.some((r) => r.includes('corp.example'))).toBe(false);
    expect(http.requests.some((r) => r.includes('scala3-compiler'))).toBe(false);
  });

  it('returns gaps only when nothing is declared', async () => {
    const res = await createSbtProjectResolver({ http: new RecordedHttpClient({}), compare: cmp }).resolveSbt([{ relPath: 'build.sbt', content: 'name := "x"\n' }]);
    expect(res).toEqual({ packages: [], gaps: [] });
  });
});
