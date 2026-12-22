/**
 * Manifest census. Every manifest/lockfile no SBOM component came from becomes a named coverage gap
 * (dogfood round 2: lila sbt, metabase deps.edn, pandoc cabal, r-renv renv.lock, immich Podfile.lock, wordpress-ios
 * Package.resolved were all silent).
 */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { Asset, Sbom } from '@cvecatcher/contracts';
import { CENSUS_RULES, censusGaps, dockerfileImages, manifestCensus } from '../src/census.js';
import { CDXGEN_EXCLUDED_TYPES } from '../src/sources.js';

const dirs: string[] = [];
afterEach(async () => {
  await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
});
async function tree(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'vc-census-'));
  dirs.push(root);
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(dirname(join(root, rel)), { recursive: true });
    await writeFile(join(root, rel), content);
  }
  return root;
}
const asset = (ecosystem: Asset['ecosystem'], name: string, manifestPath: string): Asset => ({
  id: `${name}@${manifestPath}`, tenantId: 't', kind: 'package', ecosystem, name, version: '1.0.0', purl: `pkg:x/${name}@1.0.0`,
  location: { targetId: 'tg', manifestPath, direct: true },
});
const sbom = (components: Asset[] = []): Sbom => ({
  id: 's', tenantId: 't', targetId: 'tg', format: 'cyclonedx-1.6', generatedAt: '2026-11-28T00:00:00Z', generator: { name: 'cdxgen', version: '12.9.2' }, sourceRevision: 'abc', components,
});
const gapsFor = async (files: Record<string, string>, components: Asset[] = [], o: { excluded?: (p: string) => boolean; alreadyReported?: Set<string> } = {}) =>
  censusGaps(await manifestCensus(sbom(components), { root: await tree(files), ...o }));

const RENV = JSON.stringify({ R: { Version: '4.4.1' }, Packages: { cli: {}, glue: {}, rlang: {} } });
const RESOLVED_V3 = JSON.stringify({ pins: [{ identity: 'a', location: 'https://github.com/a/a', state: { version: '1.0.0' } }, { identity: 'b', location: 'https://github.com/b/b', state: { branch: 'master', revision: 'f'.repeat(40) } }], version: 3 });
const RESOLVED_V1 = JSON.stringify({ object: { pins: [{ package: 'A', repositoryURL: 'https://github.com/a/a', state: { version: '1.0.0' } }] }, version: 1 });
const PODFILE_LOCK = 'PODS:\n  - Flutter (1.0.0)\n  - bonsoir_darwin (0.0.1):\n    - Flutter\n    - FlutterMacOS\n\nDEPENDENCIES:\n  - Flutter (from `Flutter`)\n';
const PUBSPEC_LOCK = 'packages:\n  http:\n    dependency: "direct main"\n    version: "0.13.2"\n  archive:\n    dependency: transitive\n    version: "3.3.7"\nsdks:\n  dart: ">=3.0.0"\n';

describe('manifestCensus', () => {
  it('names the unsupported manifests of the acceptance repos, with entry counts where cheap', async () => {
    expect(await gapsFor({
      'build.sbt': 'name := "lila"', // lila
      'project/build.properties': 'sbt.version=1.10.0',
      'deps.edn': '{:deps {}}', // metabase
      'modules/drivers/x/deps.edn': '{}',
      'pandoc.cabal': 'name: pandoc', // pandoc
      'stack.yaml': 'resolver: lts-24.66',
      'renv.lock': RENV, // r-renv
      'website/renv.lock': RENV,
      'mobile/ios/Podfile.lock': PODFILE_LOCK, // immich
      'mobile/pubspec.lock': PUBSPEC_LOCK,
      'Modules/Package.resolved': RESOLVED_V3, // wordpress-ios
      'BuildTools/Package.resolved': RESOLVED_V1,
      'Modules/Package.swift': '.package(url: "https://github.com/a/a", from: "1.0.0")',
      'web/bun.lockb': '\u0000binary',
      'Dockerfile': 'FROM node:22 AS build\nFROM build AS test\nFROM gcr.io/distroless/nodejs22@sha256:abc\n',
    })).toEqual([
      '2 files: BuildTools/Package.resolved, Modules/Package.resolved: SwiftPM pins are not inventoried yet (3 entries)',
      '2 files: deps.edn, modules/drivers/x/deps.edn: Clojure deps.edn dependencies are not inventoried yet',
      '2 files: renv.lock, website/renv.lock: R (CRAN) dependencies are not inventoried yet (6 entries)',
      'Dockerfile: container base images are not inventoried yet (2 entries)',
      'build.sbt: sbt builds are not inventoried yet',
      'mobile/ios/Podfile.lock: CocoaPods pods are not inventoried yet (2 entries)',
      'mobile/pubspec.lock: Dart/Flutter (Pub) packages are not inventoried yet (2 entries)',
      'pandoc.cabal: Haskell (Cabal) packages are not inventoried yet',
      'stack.yaml: Haskell Stack builds are not inventoried yet',
      'web/bun.lockb: binary bun.lockb lockfiles are not read (only package.json ranges are known; bun >= 1.2 can write a text bun.lock)',
    ]);
  });

  it('a manifest a component came from is not a gap; supported lockfiles count any component in their tree', async () => {
    const files = {
      'cabal.project.freeze': 'constraints: any.aeson ==2.2.3.0,\n             any.text ==2.1\n',
      'Gemfile.lock': 'GEM\n  specs:\n    rake (13.2.1)\n    json (2.21.2)\n\nDEPENDENCIES\n  rake\n',
      'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/a': {} } }),
      'web/Cargo.lock': '[[package]]\nname = "a"\n',
    };
    // Nothing inventoried: every one of them is a gap.
    expect(await gapsFor(files)).toEqual([
      'Gemfile.lock: no gems were inventoried from this lockfile (2 entries)',
      'cabal.project.freeze: Haskell (Hackage) pins are not inventoried yet (2 entries)',
      'package-lock.json: no npm packages were inventoried from this lockfile (1 entry)',
      'web/Cargo.lock: no crates were inventoried from this lockfile (1 entry)',
    ]);
    // cdxgen read the freeze (pkg:hackage attributed to it), npm packages went to a workspace package.json, gems to the lock.
    expect(await gapsFor(files, [
      asset(undefined, 'aeson', 'cabal.project.freeze'), asset('npm', 'a', 'packages/x/package.json'), asset('rubygems', 'rake', 'Gemfile.lock'),
      asset('cargo', 'a', 'web/Cargo.lock'),
    ])).toEqual([]);
    // A crate elsewhere does not cover web/Cargo.lock.
    expect(await gapsFor({ 'web/Cargo.lock': '[[package]]\nname = "a"\n' }, [asset('cargo', 'a', 'cli/Cargo.lock')])).toEqual(['web/Cargo.lock: no crates were inventoried from this lockfile (1 entry)']);
  });

  it('is not fooled by look-alikes and empty files', async () => {
    expect(await gapsFor({
      'debian/DESCRIPTION': 'Some text without a package field', // not an R package
      'Package.swift': '// swift-tools-version:5.9\nlet package = Package(name: "x")', // no dependencies
      'renv.lock': JSON.stringify({ Packages: {} }),
      'go.mod': 'module x\n\ngo 1.22\n', // grafana pkg/infra/slugify: no requirements
      'site/bun.lockb': 'bin', 'site/bun.lock': '{}', // bun.lock next to it is read
      'Dockerfile': 'FROM scratch\nCOPY x /x\n',
    })).toEqual([]);
    expect(await gapsFor({ 'pkg/DESCRIPTION': 'Package: datamations\nImports: dplyr\n' })).toEqual(['pkg/DESCRIPTION: R package dependencies (DESCRIPTION) are not inventoried yet']);
    expect(await gapsFor({ 'Package.swift': '.package(url: "https://github.com/a/a", from: "1.0.0")' })).toEqual([
      'Package.swift: SwiftPM manifest without Package.resolved; Swift dependencies are not inventoried',
    ]);
  });

  it('uses the reconcile walk: skip dirs and exclusions apply, build/ is walked, already-reported files are not repeated', async () => {
    const files = { 'node_modules/x/renv.lock': RENV, 'fixtures/a/build.sbt': '', 'pkg/build/wire/build.sbt': '', 'x/renv.lock': RENV };
    expect(await gapsFor(files, [], { excluded: (p) => p.startsWith('fixtures/'), alreadyReported: new Set(['x/renv.lock']) })).toEqual([
      'pkg/build/wire/build.sbt: sbt builds are not inventoried yet',
    ]);
  });

  it('summarises more than three files of one kind in one line, deterministically', async () => {
    const files = Object.fromEntries(['a', 'b', 'c', 'd', 'e'].map((d) => [`${d}/deps.edn`, '{}']));
    const gaps = await gapsFor(files);
    expect(gaps).toEqual(['5 files: a/deps.edn, b/deps.edn, c/deps.edn, ...: Clojure deps.edn dependencies are not inventoried yet']);
  });

  it('every cdxgen-excluded type has a static reader or a census rule (lila: "the exclusion list must have a gap for every entry")', () => {
    const staticReaders = new Set(['maven', 'gradle', 'go']); // reconcile + Gradle/Maven static resolution
    const noCdxgenType = new Set(['r']); // cdxgen 12.9.2 has no R type; renv.lock/DESCRIPTION rules carry the gap
    for (const t of CDXGEN_EXCLUDED_TYPES) {
      if (staticReaders.has(t) || noCdxgenType.has(t)) continue;
      expect(CENSUS_RULES.some((r) => r.cdxgenType === t), `census rule for cdxgen type ${t}`).toBe(true);
    }
    expect(CENSUS_RULES.some((r) => r.key === 'renv.lock') && CENSUS_RULES.some((r) => r.key === 'DESCRIPTION')).toBe(true);
    expect(new Set(CENSUS_RULES.map((r) => r.key)).size).toBe(CENSUS_RULES.length);
  });

  it('dockerfileImages: external FROM images only', () => {
    expect(dockerfileImages('ARG BASE=node:22\nFROM --platform=$BUILDPLATFORM ${BASE} AS deps\nFROM deps AS build\nfrom python:3.12-slim as py\nFROM scratch\nFROM alpine:3.20\n'))
      .toEqual(['${BASE}', 'alpine:3.20', 'python:3.12-slim']);
  });
});
