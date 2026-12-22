# dubbo: notes

Upstream: apache/dubbo `7281223125f4746e4625017d1a30f057c38adb83` (the WP-70 differential pilot commit), shallow
read-only clone. Stack: a 121-pom Maven reactor (`dubbo-parent`), CI-friendly `${revision}` = `3.3.8-SNAPSHOT`
(flatten-maven-plugin), every module importing the reactor's own `dubbo-dependencies-bom` (`${project.version}`), no
lockfile. Maven and `mvnw` were never run.

Regression case for WP-70 bugs **B3** (reactor BOM looked up in Maven Central: every BOM-managed version, e.g.
nacos-client 2.5.2, fastjson2, grpc, was missing in all 120 poms) and **B4** (dependencyManagement exclusions not
applied to transitive occurrences: logback-classic / logback-core reported in modules where Maven excludes them).

## What is in the case
- `repo/`: the 121 `pom.xml` files only (no source code, no wrapper). None is under a `src/` directory.
- `cdxgen.json`: an empty CycloneDX BOM, the same as webgoat's recording. cdxgen never inventories Maven (it would run
  `./mvnw`), and the checkout has no other manifests, so cdxgen contributes no components. cdxgen was not run for
  this case.
- `case.json`: `resolveTransitive` (no `checkFixes`: 2964 findings would need thousands of fix-lookup recordings).
- `http.json.gz`: **747 recorded requests** (628 deps.dev `:requirements`, 119 Maven Central POMs and
  `maven-metadata.xml`), all HTTP 200. Replay check (scratch run counting requests against the recording): **0 unrecorded**.
- `osv/Maven.zip`: 586 OSV records for the 423 artifact names of the reconciled SBOM (`osv_subset.py`).

## Pinned result
7426 Maven assets (642 distinct coordinates, attributed per module `pom.xml`), **2964 findings** (561 dev-only). The 11
coverage gaps are all "dependencies declared in `<profiles>` are not evaluated", and there are **no BOM gaps**
(before B3: 120 "BOM org.apache.dubbo:dubbo-dependencies-bom:3.3.8-SNAPSHOT could not be read").

By hand:
- **B3:** `dubbo-registry/dubbo-registry-nacos/pom.xml` has `com.alibaba.nacos:nacos-client@2.5.2`, direct.
  `dubbo-dependencies-bom` sets `nacos_version` 2.5.2, and the module declares nacos-client without a version.
  fastjson2 is 2.0.66 everywhere (`fastjson2_version`).
- **B4:** the `-compatible` and demo modules have no logback-classic, logback-core or log4j-to-slf4j. The checkout's BOM
  and `dubbo-spring-boot-compatible/pom.xml` manage `spring-boot-starter-logging` with those exclusions.
  `spring-boot-starter-logging` itself is present.

## Ground truth
| Source | Scope | Result |
|---|---|---|
| osv-scanner 2.7.1, default (deps.dev data source), `scan source -r .` | 46 manifests | Fails on nearly every module ("version Maven:org.apache.dubbo:dubbo-common[3.3.8-SNAPSHOT]: not found"). 3 packages with a version. Same failure as WP-70. |
| osv-scanner 2.7.1, `--data-source native --maven-registry <local helper>` | 19 modules fully resolved | **1308 / 1342** package@versions identical. Findings: **754 agree, 0 only ours, 44 only osv-scanner** |
| By hand (B3/B4 targets above, the other modules) | all | as described above |

The native run used a scratch helper, not committed. It was a local Maven registry that served the reactor's own POMs
as flatten-maven-plugin would publish them (`${revision}` substituted) and proxied everything else to Maven Central.
osv-scanner then resolved 19 modules completely with its own resolver. The other modules still failed, because dubbo
declares the Apache snapshots repository, which osv-scanner queries for reactor SNAPSHOTs (404).

Differences on the 19 modules, all explained:
- **logback-classic / logback-core / log4j-to-slf4j / log4j-over-slf4j / spring-boot-starter-logging (only
  osv-scanner, 16 package rows, all 44 finding rows).** These are managed exclusions. Maven (maven-resolver's
  ClassicDependencyManager) applies a managed entry's exclusions to every transitive occurrence: the checkout's BOM
  excludes logback-classic and log4j-to-slf4j from spring-boot-starter-logging, and `dubbo-demo-spring-boot` manages
  spring-boot-starter without spring-boot-starter-logging. osv-scanner 2.7.1 does not apply them transitively, so this
  is an osv-scanner limitation (it is WP-70's B4 shape).
- **fastjson2 2.0.62 (osv-scanner) vs 2.0.66 (ours), 18 modules.** The checkout's `dubbo-dependencies-bom` manages
  2.0.66, and Maven pins every transitive occurrence to the managed version. Neither version has an advisory in the subset.
- **guava's listenablefuture / j2objc-annotations / error_prone_annotations in `dubbo-maven-plugin` (only ours, 3 rows,
  dev).** These are children of guava 33.6.0-jre under maven-core (provided scope). Inconclusive, low impact, no advisory.

The remaining 96 modules can't be compared with osv-scanner: it fails on the reactor SNAPSHOT dependencies even with
the helper. For those, the B3/B4 checks above and agreement on the 19 modules are the evidence.

## Where to fix

`test/golden/where-to-fix.test.ts` pins the Maven mediation chain of `jackson-core@2.13.5` in `dubbo-cluster/pom.xml` (micrometer-tracing-integration-test > wavefront-internal-reporter-java > jackson-dataformat-yaml). Direct dependencies inherited from a parent POM carry no line in the module pom.xml (they are not declared there). expected.json is unchanged.

## Where it is declared

`test/golden/declared-in.test.ts`: a module that inherits a dependency from its parent POM now names it: `com.google.protobuf:protobuf-java-util@4.35.0` in `dubbo-demo/dubbo-demo-spring-boot-idl/dubbo-demo-spring-boot-idl-consumer/pom.xml` is declared at `dubbo-demo/dubbo-demo-spring-boot-idl/pom.xml` line 82 (no finding on it; it pins the parent-POM lookup). Direct dependencies without a line of their own that now name their declaring manifest and line (`AssetLocation.declaredIn`): maven 722 of 731. expected.json does not pin declaredIn or chains and is unchanged.
