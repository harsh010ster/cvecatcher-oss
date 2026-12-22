import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  clojureLibName, configurationScopeOf, createClojureProjectResolver, parseDepsEdn, parseProjectClj, readEdn, readEdnAll, resolveToolsDeps,
} from '../../src/maven/deps-edn.js';
import { withRepositoryFallback } from '../../src/maven/sbt.js';

const cmp = (a: string, b: string) => {
  const pa = a.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
  const pb = b.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  return 0;
};
const DD = 'https://api.deps.dev/v3/systems/maven/packages';
const CENTRAL = 'https://repo1.maven.org/maven2';
const reqUrl = (name: string, version: string) => `GET ${DD}/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}:requirements`;
const requirements = (deps: ([string, string] | [string, string, string[]])[]) => ({
  maven: { dependencies: deps.map(([name, v, ex]) => ({ name, resolvedName: name, resolvedVersion: v, scope: 'compile', ...(ex ? { exclusions: ex } : {}) })) },
});
const pomUrl = (repo: string, g: string, a: string, v: string) => `GET ${repo}/${g.replace(/\./g, '/')}/${a}/${v}/${a}-${v}.pom`;

describe('EDN reader (never evaluates)', () => {
  it('reads comments, commas, discards, metadata, sets, namespaced maps, regexes, chars and tagged literals', () => {
    const v = readEdn(`{:a 1, ; comment
      :b #_ :ignored "kept" :c #_#_ :x "y" :d
      :e ^:meta ^{:doc "x"} [1 2] :f #{:s} :g #:mvn{:version "1"} :h #"re[gex]" :i \\a :j #inst "2026-01-01" :k nil :l true}`);
    expect(v).toEqual({ t: 'map', entries: [
      [{ t: 'kw', v: 'a' }, { t: 'num', v: '1' }],
      [{ t: 'kw', v: 'b' }, { t: 'str', v: 'kept' }],
      [{ t: 'kw', v: 'c' }, { t: 'kw', v: 'd' }],
      [{ t: 'kw', v: 'e' }, { t: 'vec', items: [{ t: 'num', v: '1' }, { t: 'num', v: '2' }] }],
      [{ t: 'kw', v: 'f' }, { t: 'set', items: [{ t: 'kw', v: 's' }] }],
      [{ t: 'kw', v: 'g' }, { t: 'map', entries: [[{ t: 'kw', v: 'mvn/version' }, { t: 'str', v: '1' }]] }],
      [{ t: 'kw', v: 'h' }, { t: 'regex', v: 're[gex]' }],
      [{ t: 'kw', v: 'i' }, { t: 'char', v: 'a' }],
      [{ t: 'kw', v: 'j' }, { t: 'tagged', tag: 'inst', value: { t: 'str', v: '2026-01-01' } }],
      [{ t: 'kw', v: 'k' }, { t: 'nil' }],
      [{ t: 'kw', v: 'l' }, { t: 'bool', v: true }],
    ] });
  });

  it('rejects read-eval and malformed input', () => {
    expect(() => readEdn('{:a #=(java.lang.System/exit 1)}')).toThrow(/read-eval/);
    expect(() => readEdn('{:a 1')).toThrow(/unterminated/);
    expect(() => readEdn('{:a}')).toThrow(/odd number/);
    expect(readEdnAll('(defproject x "1") (println ~foo)')).toHaveLength(2);
  });
});

// Shapes from metabase's root deps.edn (a test scan of metabase): metadata before a coordinate map (cdxgen lost 78 of
// 162 coordinates there), stacked #_ discards, git and :local/root deps, :extension "pom", aliases, :mvn/repos.
const DEPS_EDN = `;; -*- comment-column: 80; -*-
{:deps
 {amalloy/ring-gzip-middleware {:mvn/version "0.1.4"}              ; a comment
  buddy/buddy-core              {:mvn/version "1.12.0-430"
                                 :exclusions  [commons-codec/commons-codec
                                               org.bouncycastle/bcprov-jdk18on]}
  com.h2database/h2             ^:antq/exclude                      ; pinned on purpose
  {:mvn/version "2.1.214"}
  io.opentelemetry/opentelemetry-api {:mvn/version "1.62.0"}
  medley                        {:mvn/version "1.4.0"}
  net.redhogs.cronparser/cron-parser-core$jar {:mvn/version "3.5"}
  org.graalvm.polyglot/js-community {:mvn/version "24.2.1" :extension "pom"}
  io.github.eerohele/pp         {:git/tag "v2024.11.13" #_#_:git/url "https://example.invalid" :git/sha "abc1234"}
  metabase/drivers              {:local/root "modules/drivers"}}

 :mvn/repos
 {"opensaml" {:url "https://build.shibboleth.net/nexus/content/repositories/releases/"}
  "private"  {:url "https://s3.amazonaws.com/some-bucket"}}

 :aliases
 {:dev   {:extra-deps {io.undertow/undertow-core {:mvn/version "2.3.10.Final"}}}
  :test  {:extra-deps {com.cognitect/test-runner {:git/url "https://github.com/cognitect-labs/test-runner.git" :sha "209b"}}}
  :build {:deps {io.github.clojure/tools.build {:mvn/version "0.10.5"}}}
  :ee    {:extra-paths ["enterprise/backend/src"]
          :extra-deps {com.onelogin/java-saml {:mvn/version "2.9.0"}}
          :override-deps {com.h2database/h2 {:mvn/version "2.2.224"}}}
  :empty {:main-opts ["-m" "x"]}}}
`;

describe('parseDepsEdn', () => {
  it('reads :deps (metadata does not shift pairs), aliases as configurations and :mvn/repos', () => {
    const m = parseDepsEdn('deps.edn', DEPS_EDN);
    expect(m.gaps).toEqual([]);
    expect(m.configurations.map((c) => `${c.name}:${c.scope}:${c.deps.length}:${c.overrides.length}`)).toEqual(['default:runtime:9:0', ':dev:development:1:0', ':test:development:1:0', ':build:build:1:0', ':ee:development:1:1']);
    const def = m.configurations[0]!.deps;
    expect(def.map((d) => `${d.name}@${d.version ?? (d.git ? 'git' : d.localRoot !== undefined ? `local:${d.localRoot}` : '?')}${d.pom ? ' pom' : ''}`)).toEqual([
      'amalloy:ring-gzip-middleware@0.1.4', 'buddy:buddy-core@1.12.0-430', 'com.h2database:h2@2.1.214', 'io.opentelemetry:opentelemetry-api@1.62.0',
      'medley:medley@1.4.0', 'net.redhogs.cronparser:cron-parser-core@3.5', 'org.graalvm.polyglot:js-community@24.2.1 pom', 'io.github.eerohele:pp@git', 'metabase:drivers@local:modules/drivers',
    ]);
    expect(def[1]!.exclusions).toEqual([['commons-codec', 'commons-codec'], ['org.bouncycastle', 'bcprov-jdk18on']]);
    expect(m.repositories.map((r) => r.name)).toEqual(['opensaml', 'private']);
    // production aliases lift an alias to runtime
    expect(parseDepsEdn('deps.edn', DEPS_EDN, [':ee']).configurations.find((c) => c.name === ':ee')!.scope).toBe('runtime');
  });

  it("does not repeat cdxgen's metadata shift (dogfood metabase 5.2 minimal repro)", () => {
    const m = parseDepsEdn('deps.edn', '{:deps {a/a {:mvn/version "1"} b/b ^:m {:mvn/version "2"} c/c {:mvn/version "3"} d/d ^:x {:mvn/version "4"} e/e {:mvn/version "5"}}}');
    expect(m.configurations[0]!.deps.map((d) => `${d.name}@${d.version}`)).toEqual(['a:a@1', 'b:b@2', 'c:c@3', 'd:d@4', 'e:e@5']);
  });

  it('maps lib symbols and alias names', () => {
    expect(['medley', 'org.clojure/clojure', 'g/a$native-linux'].map(clojureLibName)).toEqual(['medley:medley', 'org.clojure:clojure', 'g:a']);
    expect([':test', ':dev', ':build', ':build-dev', ':cljs', 'default'].map((a) => configurationScopeOf(a))).toEqual(['development', 'development', 'build', 'build', 'development', 'runtime']);
  });

  it('reports unreadable files as gaps', () => {
    expect(parseDepsEdn('x/deps.edn', '{:deps {a/a').gaps[0]).toMatch(/^x\/deps\.edn: not readable as EDN/);
    expect(parseDepsEdn('x/deps.edn', '{:deps {a/a #=(eval)}}').gaps[0]).toMatch(/read-eval/);
  });
});

describe('parseProjectClj (Leiningen, read without evaluation)', () => {
  it('reads dependencies, test scope, profiles and repositories; ~ unquote becomes a gap', () => {
    const m = parseProjectClj('project.clj', `(def version "1.0")
(defproject my/app "0.1.0-SNAPSHOT"
  :description "x"
  :repositories [["jitpack" "https://jitpack.io"] ["corp" {:url "https://nexus.corp.example/repo"}]]
  :managed-dependencies [[com.fasterxml.jackson.core/jackson-databind "2.18.0"]]
  :dependencies [[org.clojure/clojure "1.12.0"]
                 [ring/ring-core "1.12.2" :exclusions [commons-io]]
                 [com.fasterxml.jackson.core/jackson-databind]
                 [midje "1.10.9" :scope "test"]
                 [computed/lib ~version]]
  :profiles {:dev {:dependencies [[nrepl "1.3.0"]]}
             :uberjar {:dependencies [[org.slf4j/slf4j-simple "2.0.16"]]}
             :ci ~(merge {} {})})`);
    expect(m.configurations.map((c) => `${c.name}:${c.scope}:${c.deps.map((d) => `${d.name}@${d.version ?? '-'}`).join(',')}`)).toEqual([
      'default:runtime:org.clojure:clojure@1.12.0,ring:ring-core@1.12.2,com.fasterxml.jackson.core:jackson-databind@-,computed:lib@-',
      ':test:development:midje:midje@1.10.9',
      ':dev:development:nrepl:nrepl@1.3.0',
      ':uberjar:runtime:org.slf4j:slf4j-simple@2.0.16',
    ]);
    expect(m.configurations[0]!.defaults.map((d) => `${d.name}@${d.version}`)).toEqual(['com.fasterxml.jackson.core:jackson-databind@2.18.0']);
    expect(m.configurations[0]!.deps[1]!.exclusions).toEqual([['commons-io', 'commons-io']]);
    expect(m.repositories).toEqual([{ name: 'jitpack', url: 'https://jitpack.io' }, { name: 'corp', url: 'https://nexus.corp.example/repo' }]);
    expect(m.gaps).toEqual(['project.clj profile :ci: computed with ~ (code); not read', 'project.clj: computed:lib version is computed with ~ (code); not read'].sort());
  });
});

describe('resolveToolsDeps (tools.deps selection without the Clojure CLI)', () => {
  const dep = (name: string, version: string, extra: { excludes?: [string, string | undefined][]; scope?: 'runtime' | 'development' } = {}) =>
    ({ name, version, configuration: 'default', kind: 'dependency' as const, excludes: extra.excludes ?? [], scope: extra.scope ?? 'runtime' as const, source: 'inline' as const });

  it('pins top-level deps (even older), picks the newest otherwise, drops orphans and applies exclusions per first path', async () => {
    const http = new RecordedHttpClient({
      // honeysql pinned at the top even though toucan2 wants a newer one (metabase's security pin pattern, in reverse)
      [reqUrl('a:toucan2', '1.0')]: { body: requirements([['a:honeysql', '2.7.0'], ['a:old-core', '1.0']]) },
      [reqUrl('a:honeysql', '2.6.0')]: { body: requirements([]) },
      // old-core 1.0 loses to 2.0 (via other): its child "orphan" must disappear
      [reqUrl('a:other', '1.0')]: { body: requirements([['a:old-core', '2.0']]) },
      [reqUrl('a:old-core', '1.0')]: { body: requirements([['a:orphan', '1.0']]) },
      [reqUrl('a:old-core', '2.0')]: { body: requirements([['a:json', '2.17.2']]) },
      [reqUrl('a:json', '2.17.2')]: { body: requirements([]) },
      // identity excludes json and is declared first: shared child azure-core is expanded once, with that exclusion
      [reqUrl('a:identity', '1.0')]: { body: requirements([['a:azure-core', '1.5']]) },
      [reqUrl('a:http', '1.0')]: { body: requirements([['a:azure-core', '1.5']]) },
      [reqUrl('a:azure-core', '1.5')]: { body: requirements([['a:jackson', '2.17.2']]) },
    });
    const res = await resolveToolsDeps([
      dep('a:identity', '1.0', { excludes: [['a', 'jackson']] }), dep('a:http', '1.0'), dep('a:toucan2', '1.0'), dep('a:honeysql', '2.6.0'), dep('a:other', '1.0', { excludes: [['a', 'json']] }),
    ], new Map(), { http, compare: cmp });
    expect(res.packages.map((p) => `${p.name}@${p.version}${p.direct ? ' direct' : ''} via=${p.via.join('+')}`)).toEqual([
      'a:azure-core@1.5 via=a:http+a:identity',
      'a:honeysql@2.6.0 direct via=a:toucan2',
      'a:http@1.0 direct via=',
      'a:identity@1.0 direct via=',
      'a:json@2.17.2 via=a:toucan2', // old-core 2.0 is selected; toucan2's path does not exclude json
      'a:old-core@2.0 via=a:other+a:toucan2',
      'a:other@1.0 direct via=',
      'a:toucan2@1.0 direct via=',
    ]);
    expect(res.gaps).toEqual([]);
  });

  it(':override-deps force a version; floating versions are gaps', async () => {
    const http = new RecordedHttpClient({
      [reqUrl('a:lib', '1.0')]: { body: requirements([['a:h2', '2.1.214']]) },
      [reqUrl('a:h2', '2.2.224')]: { body: requirements([]) },
    });
    const res = await resolveToolsDeps([dep('a:lib', '1.0'), dep('a:antq', 'RELEASE')], new Map([['a:h2', '2.2.224']]), { http, compare: cmp });
    expect(res.packages.map((p) => `${p.name}@${p.version}`)).toEqual(['a:h2@2.2.224', 'a:lib@1.0']);
    expect(res.gaps).toEqual(['a:antq uses the floating version RELEASE; not resolved']);
  });
});

describe('createClojureProjectResolver', () => {
  const http = new RecordedHttpClient({
    [reqUrl('amalloy:ring-gzip-middleware', '0.1.4')]: { body: requirements([]) },
    [reqUrl('buddy:buddy-core', '1.12.0-430')]: { body: requirements([['org.bouncycastle:bcprov-jdk18on', '1.78'], ['cheshire:cheshire', '5.13.0']]) },
    [reqUrl('com.h2database:h2', '2.1.214')]: { body: requirements([]) },
    [reqUrl('io.opentelemetry:opentelemetry-api', '1.62.0')]: { body: requirements([]) },
    [reqUrl('net.redhogs.cronparser:cron-parser-core', '3.5')]: { body: requirements([]) },
    [reqUrl('org.graalvm.polyglot:js-community', '24.2.1')]: { body: requirements([['org.graalvm.js:js-language', '24.2.1']]) },
    [reqUrl('org.graalvm.js:js-language', '24.2.1')]: { body: requirements([]) },
    // Clojars-only artifacts: deps.dev 404, Central 404, Clojars POM.
    [reqUrl('medley:medley', '1.4.0')]: { status: 404, body: '{}' },
    [pomUrl(CENTRAL, 'medley', 'medley', '1.4.0')]: { status: 404, body: '' },
    [pomUrl('https://repo.clojars.org', 'medley', 'medley', '1.4.0')]: { body: '<project><groupId>medley</groupId><artifactId>medley</artifactId><version>1.4.0</version><dependencies><dependency><groupId>org.clojure</groupId><artifactId>clojure</artifactId><version>1.10.3</version><scope>provided</scope></dependency></dependencies></project>' },
    [reqUrl('cheshire:cheshire', '5.13.0')]: { status: 404, body: '{}' },
    [pomUrl(CENTRAL, 'cheshire', 'cheshire', '5.13.0')]: { status: 404, body: '' },
    [pomUrl('https://repo.clojars.org', 'cheshire', 'cheshire', '5.13.0')]: { body: '<project><groupId>cheshire</groupId><artifactId>cheshire</artifactId><version>5.13.0</version></project>' },
    [reqUrl('io.undertow:undertow-core', '2.3.10.Final')]: { body: requirements([['org.jboss.xnio:xnio-api', '3.8.8.Final']]) },
    [reqUrl('org.jboss.xnio:xnio-api', '3.8.8.Final')]: { body: requirements([]) },
    [reqUrl('io.github.clojure:tools.build', '0.10.5')]: { body: requirements([['org.codehaus.plexus:plexus-utils', '3.4.1'], ['buddy:buddy-core', '1.12.0-430']]) },
    [reqUrl('org.codehaus.plexus:plexus-utils', '3.4.1')]: { body: requirements([]) },
    [reqUrl('org.bouncycastle:bcprov-jdk18on', '1.78')]: { body: requirements([]) },
    [reqUrl('com.onelogin:java-saml', '2.9.0')]: { body: requirements([['com.h2database:h2', '2.0.0']]) },
    [reqUrl('com.h2database:h2', '2.2.224')]: { body: requirements([]) },
    // drivers file
    [reqUrl('org.postgresql:postgresql', '42.7.4')]: { body: requirements([]) },
  });

  it('resolves each file standalone: runtime basis, aliases with scope/configuration, Clojars repository, gaps', async () => {
    const res = await createClojureProjectResolver({ http, compare: cmp, concurrency: 1 }).resolveClojure([
      { relPath: 'deps.edn', content: DEPS_EDN },
      { relPath: 'modules/drivers/deps.edn', content: '{:deps {org.postgresql/postgresql {:mvn/version "42.7.4"}}}' },
    ]);
    expect(res.packages.map((p) => `${p.manifestPath} ${p.name}@${p.version} ${p.scope}${p.direct ? ' direct' : ''}${p.configuration ? ` ${p.configuration}` : ''}${p.repositoryUrl ? ` ${p.repositoryUrl}` : ''}`)).toEqual([
      'deps.edn amalloy:ring-gzip-middleware@0.1.4 runtime direct',
      'deps.edn buddy:buddy-core@1.12.0-430 runtime direct',
      'deps.edn cheshire:cheshire@5.13.0 runtime https://repo.clojars.org',
      'deps.edn com.h2database:h2@2.1.214 runtime direct', // the runtime basis keeps the pin; :ee's override is development only
      'deps.edn com.onelogin:java-saml@2.9.0 development direct :ee',
      'deps.edn io.github.clojure:tools.build@0.10.5 build direct :build',
      'deps.edn io.opentelemetry:opentelemetry-api@1.62.0 runtime direct',
      'deps.edn io.undertow:undertow-core@2.3.10.Final development direct :dev',
      'deps.edn medley:medley@1.4.0 runtime direct https://repo.clojars.org',
      'deps.edn net.redhogs.cronparser:cron-parser-core@3.5 runtime direct',
      // :build uses :deps (replaces the basis): buddy-core comes in without the root's exclusions, as with tools.deps
      'deps.edn org.bouncycastle:bcprov-jdk18on@1.78 build :build',
      'deps.edn org.codehaus.plexus:plexus-utils@3.4.1 build :build',
      'deps.edn org.graalvm.js:js-language@24.2.1 runtime', // the pom-only aggregator itself is not a package
      'deps.edn org.jboss.xnio:xnio-api@3.8.8.Final development :dev',
      'modules/drivers/deps.edn org.postgresql:postgresql@42.7.4 runtime direct',
    ]);
    expect(res.gaps).toEqual([
      'deps.edn alias :test: git dependency com.cognitect:test-runner is not resolved',
      'deps.edn: git dependency io.github.eerohele:pp is not resolved',
      'deps.edn: repository "private" (https://s3.amazonaws.com/some-bucket) is not a known public repository; artifacts only published there are not resolved',
    ]);
    // bcprov is excluded under buddy-core in the runtime basis (only the :build basis has it)
    expect(res.packages.filter((p) => p.name === 'org.bouncycastle:bcprov-jdk18on').map((p) => p.scope)).toEqual(['build']);
    expect(http.requests.some((r) => r.includes('s3.amazonaws.com'))).toBe(false);
  });

  it('reports :local/root outside the scanned files', async () => {
    const res = await createClojureProjectResolver({ http: new RecordedHttpClient({}), compare: cmp }).resolveClojure([{ relPath: 'app/deps.edn', content: '{:deps {x/y {:local/root "../../elsewhere"}}}' }]);
    expect(res).toEqual({ packages: [], gaps: ['app/deps.edn: :local/root ../../elsewhere is outside the scanned files; its dependencies are not resolved'] });
  });

  it('shares one fallback client per repository list (HTTP cache)', async () => {
    const fb = withRepositoryFallback({ http, repositories: [CENTRAL, 'https://repo.clojars.org'] });
    await fb.http.request({ method: 'GET', url: reqUrl('medley:medley', '1.4.0').slice(4) });
    await fb.http.request({ method: 'GET', url: reqUrl('medley:medley', '1.4.0').slice(4) });
    expect(fb.originOf('medley:medley', '1.4.0')).toBe('https://repo.clojars.org');
  });
});
