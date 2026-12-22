import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Advisory, AffectedRange, Logger, RangeEvent } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LODASH } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  canonicalRequirement, isFetchableIdentity, normalizeSwiftPackageName, parseGitRefAdvertisement, parsePackageResolved,
  parseSwiftLockfileWithFiles, readPackageResolved, readPackageSwift, readPbxprojPackages, sameSwiftPackage, stripSwiftComments,
  SwiftAdapter, SwiftManifestError, swiftPackageIdentity, swiftTagVersion, SWIFT_LOCKFILE_RE, SWIFT_USER_AGENT, tagsToVersions,
  workspaceProjects,
} from '../../src/swift/index.js';
import { RegistryResponseError } from '../../src/maven/index.js';
// The real swift scheme (WP-52 owns both files). Imported by path: @cvecatcher/ecosystems does not depend on
// @cvecatcher/matching, and the shared package.json is not in this work package's paths.
import * as M from '../../../matching/src/schemes/swift.js';

const fx = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');
const scheme = new M.SwiftVersionScheme();
type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];
const refs = (id: string) => `GET https://${id}.git/info/refs?service=git-upload-pack`;

/** Real ref advertisements from github.com (2026-11-28), trimmed to HEAD and tags (pkt-line framing kept). */
const REFS: Recordings = {
  [refs('github.com/weichsel/ZIPFoundation')]: { body: fx('refs-weichsel_ZIPFoundation.txt') },
  [refs('github.com/apple/swift-nio')]: { body: fx('refs-apple_swift-nio.txt') },
  [refs('github.com/scinfu/SwiftSoup')]: { body: fx('refs-scinfu_SwiftSoup.txt') },
  [refs('github.com/nobody/missing')]: { status: 401, body: '' },
  [refs('github.com/nobody/boom')]: { status: 503, body: '' },
  [refs('github.com/nobody/html')]: { body: '<!doctype html><title>Sign in</title>' },
};
const adapter = (rec: Recordings = REFS) => new SwiftAdapter({ http: new RecordedHttpClient(rec), scheme });

const swiftAdv = (id: string, pkg: string, events: RangeEvent[], extra: Partial<AffectedRange> = {}): Advisory => ({
  ...ADV_LODASH, id, aliases: [], kev: undefined, epss: undefined, cvss: [],
  affected: [{ ecosystem: 'swift', packageName: pkg, ranges: [{ type: 'SEMVER', events }], origin: id, ...extra }],
});
// Ground truth from the OSV SwiftURL dump (2026-11-28), see packages/matching/test/schemes/swift.osv-fixtures.json.
const ZIP = swiftAdv('GHSA-c2cc-3569-6jh2', 'github.com/weichsel/ZIPFoundation', [{ introduced: '0' }, { fixed: '0.9.18' }]);
const NIO_7FJ7 = swiftAdv('GHSA-7fj7-39wj-c64f', 'github.com/apple/swift-nio', [{ introduced: '0' }, { fixed: '2.29.1' }]);
const NIO_RJ37 = swiftAdv('GHSA-rj37-6j9x-74q6', 'github.com/apple/swift-nio', [{ introduced: '0' }, { fixed: '2.100.0' }]);

ecosystemAdapterConformance('swift (recorded git tags: ZIPFoundation)', () => adapter(), {
  packageName: 'https://github.com/weichsel/ZIPFoundation', vulnerable: '0.9.17', expectedFix: '0.9.18', advisory: ZIP,
});
ecosystemAdapterConformance('swift (recorded git tags: swift-nio, URL with .git)', () => adapter(), {
  packageName: 'https://github.com/apple/swift-nio.git', vulnerable: '2.29.0', expectedFix: '2.29.1', advisory: NIO_7FJ7,
});

// ---------------------------------------------------------------- identity helpers agree with the scheme's
describe('identity helpers (duplicated from matching) agree with the scheme', () => {
  const names = [
    'https://github.com/scinfu/SwiftSoup.git', 'git@github.com:automattic/SVProgressHUD.git', 'ssh://git@github.com:22/a/b.git',
    'https://user:tok@gitlab.example.com:443/g/s/r.git/', 'http://www.github.com/a/b?x#y', 'CocoaMQTT', 'swift-crypto',
    'github.com/weichsel/ZIPFoundation', 'git+https://github.com/a/b.git', 'mona.linkedlist',
  ];
  it.each(names)('%s', (n) => {
    expect(swiftPackageIdentity(n)).toBe(M.swiftPackageIdentity(n));
    expect(normalizeSwiftPackageName(n)).toBe(M.normalizeSwiftPackageName(n));
  });
  it.each(['1.2.3', 'v1.2', '5', '01.2.3', '1.0.0-beta.1', '1.0.0+b', 'release-1', '1.2.3.4', '3ea497b14ecebb789831b038fcbb770b99a0b19e', 'v', '1.0.0-rc.01'])(
    'tag %s', (t) => {
      expect(swiftTagVersion(t)).toBe(M.formatSwiftVersion(t));
    },
  );
  it('fetchable identities are host/path only', () => {
    expect(isFetchableIdentity('github.com/a/b')).toBe(true);
    expect(isFetchableIdentity('gitlab.example.com:8443/g/s/r')).toBe(true);
    for (const bad of ['mona.linkedlist', 'github.com', 'github.com/../x', 'localhost/a', 'github.com/a b', 'github.com/a%2F..', '-x.com/a']) {
      expect(isFetchableIdentity(bad)).toBe(false);
    }
  });
});

// ---------------------------------------------------------------- Package.resolved
describe('Package.resolved', () => {
  it('reads format 1 (object.pins, repositoryURL), branch pins without version', () => {
    const d = parsePackageResolved('Package.resolved', fx('v1.Package.resolved'));
    expect(d).toEqual([
      { name: 'github.com/apple/swift-nio', constraint: 'exact: "2.29.0"', resolved: '2.29.0', direct: false, manifestPath: 'Package.resolved' },
      {
        name: 'github.com/johnxnguyen/Down', constraint: 'branch: "master"', resolved: 'e754ab1c80920dd51a8e08290c912ac1c2ac8b58',
        direct: false, manifestPath: 'Package.resolved', nonRegistry: true,
      },
      { name: 'github.com/weichsel/ZIPFoundation', constraint: 'exact: "0.9.17"', resolved: '0.9.17', direct: false, manifestPath: 'Package.resolved' },
    ]);
    expect(readPackageResolved('p', fx('v1.Package.resolved')).formatVersion).toBe(1);
  });
  it('reads format 2: registry pins by scope.name, local pins skipped, commit pins, credentials stripped', () => {
    const d = parsePackageResolved('App/Package.resolved', fx('v2.Package.resolved'));
    expect(d.map((x) => [x.name, x.resolved, x.constraint])).toEqual([
      ['github.com/acme/PrivateKit', '3.1.0', 'exact: "3.1.0"'],
      ['github.com/erikdoe/ocmock', '2c0bfd373289f4a7716db5d6db471640f91a6507', 'revision: "2c0bfd373289f4a7716db5d6db471640f91a6507"'],
      ['github.com/scinfu/SwiftSoup', '2.13.6', 'exact: "2.13.6"'],
      ['mona.linkedlist', '1.2.0', 'exact: "1.2.0"'],
    ]);
    expect(JSON.stringify(d)).not.toContain('SECRET');
    expect(JSON.stringify(d)).not.toContain('/Users/');
  });
  it('a revision is never a valid version (unresolved downstream)', () => {
    const d = parsePackageResolved('p/Package.resolved', fx('v1.Package.resolved'));
    expect(d.filter((x) => !scheme.isValid(x.resolved!)).map((x) => x.name)).toEqual(['github.com/johnxnguyen/Down']);
  });
  it('rejects what is not a Package.resolved', () => {
    expect(() => parsePackageResolved('Package.resolved', 'nope')).toThrow(SwiftManifestError);
    expect(() => parsePackageResolved('Package.resolved', '[]')).toThrow(SwiftManifestError);
    expect(() => parsePackageResolved('Package.resolved', '{"version": 4, "pins": []}')).toThrow(/format 4/);
    expect(() => parsePackageResolved('Package.resolved', '{"version": 1}')).toThrow(SwiftManifestError);
  });
  it('tolerates a BOM and odd entries', () => {
    const d = parsePackageResolved('Package.resolved', `\uFEFF{"version":2,"pins":[null,{"kind":"nope"},{"identity":"x","kind":"remoteSourceControl","location":"https://github.com/o/x","state":{"version":"1.0.0"}}]}`);
    expect(d.map((x) => x.name)).toEqual(['github.com/o/x']);
  });
  it('is the lock path pattern for packages and Xcode projects', () => {
    for (const p of ['Package.resolved', 'Modules/Package.resolved', 'App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved', 'A.xcworkspace/xcshareddata/swiftpm/Package.resolved']) {
      expect(SWIFT_LOCKFILE_RE.test(p)).toBe(true);
    }
    expect(SWIFT_LOCKFILE_RE.test('Package.swift')).toBe(false);
  });
});

// ---------------------------------------------------------------- Package.swift (static)
describe('Package.swift (never executed)', () => {
  it('reads remote and registry dependencies with canonical requirements; path deps are local', () => {
    const src = `// swift-tools-version: 6.1
import PackageDescription
let v = "1.0.0"
let package = Package(
  name: "X",
  dependencies: [
    .package(path: "../Local"),
    .package(url: "https://github.com/a/from.git", from: "1.2.0"),
    .package(url: "https://github.com/a/exact", exact: "2.0.0"),
    .package(url: "https://github.com/a/exact2", .exact("2.1.0")),
    .package(url: "https://github.com/a/major", .upToNextMajor(from: "3.0.0")),
    .package(url: "https://github.com/a/minor", .upToNextMinor(from: "3.1.0")),
    .package(url: "https://github.com/a/range", "1.0.0"..<"2.0.0"),
    .package(url: "https://github.com/a/closed", "1.0.0"..."1.4.0"),
    .package(url: "https://github.com/a/rangefn", .range("1.0.0"..<"2.0.0")),
    .package(url: "https://github.com/a/branch", branch: "main"),
    .package(url: "https://github.com/a/rev", revision: "2c0bfd373289f4a7716db5d6db471640f91a6507"),
    .package(name: "Legacy", url: "https://github.com/a/legacy.git", from: "0.1.0"),
    .package(url: "https://github.com/a/var", from: v),
    .package(url: "https://github.com/a/fn", exact: loadVersion()),
    .package(url: "https://github.com/a/traits", from: "1.0.0", traits: ["X", .defaults]),
    .package(id: "mona.linkedlist", from: "1.2.0"),
    // .package(url: "https://github.com/a/commented", from: "9.9.9"),
    /* .package(url: "https://github.com/a/block", from: "9.9.9"), /* nested */ */
  ]
)
let s = "// not a comment .package(url: \\"https://github.com/a/instring\\", from: \\"1.0.0\\")"
`;
    expect(readPackageSwift(src)).toEqual([
      { source: 'https://github.com/a/from.git', kind: 'remote', requirement: 'from: "1.2.0"' },
      { source: 'https://github.com/a/exact', kind: 'remote', requirement: 'exact: "2.0.0"' },
      { source: 'https://github.com/a/exact2', kind: 'remote', requirement: 'exact: "2.1.0"' },
      { source: 'https://github.com/a/major', kind: 'remote', requirement: 'from: "3.0.0"' },
      { source: 'https://github.com/a/minor', kind: 'remote', requirement: '.upToNextMinor(from: "3.1.0")' },
      { source: 'https://github.com/a/range', kind: 'remote', requirement: '"1.0.0"..<"2.0.0"' },
      { source: 'https://github.com/a/closed', kind: 'remote', requirement: '"1.0.0"..."1.4.0"' },
      { source: 'https://github.com/a/rangefn', kind: 'remote', requirement: '"1.0.0"..<"2.0.0"' },
      { source: 'https://github.com/a/branch', kind: 'remote', requirement: 'branch: "main"' },
      { source: 'https://github.com/a/rev', kind: 'remote', requirement: 'revision: "2c0bfd373289f4a7716db5d6db471640f91a6507"' },
      { source: 'https://github.com/a/legacy.git', kind: 'remote', requirement: 'from: "0.1.0"' },
      { source: 'https://github.com/a/var', kind: 'remote', requirement: '' },
      { source: 'https://github.com/a/fn', kind: 'remote', requirement: '' },
      { source: 'https://github.com/a/traits', kind: 'remote', requirement: 'from: "1.0.0"' },
      { source: 'mona.linkedlist', kind: 'registry', requirement: 'from: "1.2.0"' },
    ]);
  });
  it('every canonical requirement is one the swift scheme can read', () => {
    for (const r of ['from: "1.2.0"', 'exact: "2.0.0"', '.upToNextMinor(from: "3.1.0")', '"1.0.0"..<"2.0.0"', '"1.0.0"..."1.4.0"', 'branch: "main"', 'revision: "abc"']) {
      expect(M.parseSwiftRequirement(r)).not.toBeNull();
    }
    expect(canonicalRequirement('  from:\n   "1.0.0"  ')).toBe('from: "1.0.0"');
  });
  it('comment stripping keeps strings, raw strings and multi-line strings', () => {
    expect(stripSwiftComments('a // x\nb /* y */ c')).toBe('a \nb   c');
    expect(stripSwiftComments('let s = "http://x" // c')).toBe('let s = "http://x" ');
    expect(stripSwiftComments('let r = #"a "// b"#')).toBe('let r = #"a "// b"#');
    expect(stripSwiftComments('let m = """\n// kept\n"""')).toBe('let m = """\n// kept\n"""');
  });
  it('adapter: Package.swift alone gives direct declarations; exact pins resolve', () => {
    const d = adapter().parseManifest('Package.swift', fx('wordpress-ios/Package.swift'));
    expect(d).toEqual([
      { name: 'github.com/scinfu/SwiftSoup', constraint: 'exact: "2.13.6"', resolved: '2.13.6', direct: true, manifestPath: 'Package.swift' },
    ]);
  });
  it('a non-literal requirement stays unknown (BuildTools: exact: loadSwiftLintVersion())', () => {
    const d = adapter().parseManifest('BuildTools/Package.swift', fx('wordpress-ios/BuildTools/Package.swift'), {
      path: 'BuildTools/Package.resolved', content: fx('wordpress-ios/BuildTools/Package.resolved'),
    });
    expect(d).toEqual([{
      name: 'github.com/SimplyDanny/SwiftLintPlugins', constraint: 'exact: "0.63.3"', resolved: '0.63.3', direct: true, manifestPath: 'BuildTools/Package.swift',
    }]);
  });
  it('version-specific manifests are accepted; other files are not', () => {
    expect(adapter().parseManifest('Package@swift-5.9.swift', '.package(url: "https://github.com/a/b", from: "1.0.0")')).toHaveLength(1);
    expect(() => adapter().parseManifest('Podfile.lock', '')).toThrow(/unsupported manifest/);
  });
});

// ---------------------------------------------------------------- Xcode projects
describe('Xcode projects (project.pbxproj, workspace locks)', () => {
  const pbx = fx('XcodeApp/App.xcodeproj/project.pbxproj');
  const lock = 'XcodeApp/App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved';
  const wsLock = 'XcodeApp/App.xcworkspace/xcshareddata/swiftpm/Package.resolved';
  const files = { read: (p: string) => { try { return fx(p); } catch { return undefined; } } };

  it('reads XCRemoteSwiftPackageReference requirements of every kind', () => {
    expect(readPbxprojPackages(pbx)).toEqual([
      { source: 'https://github.com/weichsel/ZIPFoundation', kind: 'remote', requirement: 'from: "0.9.17"' },
      { source: 'https://github.com/apple/swift-nio.git', kind: 'remote', requirement: '.upToNextMinor(from: "2.29.0")' },
      { source: 'https://github.com/scinfu/SwiftSoup', kind: 'remote', requirement: 'exact: "2.13.6"' },
      { source: 'https://github.com/johnxnguyen/Down', kind: 'remote', requirement: 'branch: "master"' },
      { source: 'https://github.com/kean/Pulse', kind: 'remote', requirement: '"5.0.0"..<"6.0.0"' },
    ]);
  });
  it('the project lock gets direct flags from project.pbxproj (reconcile reader)', () => {
    const d = parseSwiftLockfileWithFiles(lock, fx(lock), files);
    expect(d.map((x) => [x.name, x.resolved, x.direct, x.constraint])).toEqual([
      ['github.com/apple/swift-atomics', '1.2.0', false, 'exact: "1.2.0"'],
      ['github.com/apple/swift-nio', '2.29.0', true, '.upToNextMinor(from: "2.29.0")'],
      ['github.com/johnxnguyen/Down', 'e754ab1c80920dd51a8e08290c912ac1c2ac8b58', true, 'branch: "master"'],
      ['github.com/kean/Pulse', '5.1.4', true, '"5.0.0"..<"6.0.0"'],
      ['github.com/scinfu/SwiftSoup', '2.13.6', true, 'exact: "2.13.6"'],
      ['github.com/weichsel/ZIPFoundation', '0.9.17', true, 'from: "0.9.17"'],
    ]);
    expect(new Set(d.map((x) => x.manifestPath))).toEqual(new Set([lock]));
  });
  it('the adapter reads project.pbxproj with its lock', () => {
    const d = adapter().parseManifest('XcodeApp/App.xcodeproj/project.pbxproj', pbx, { path: lock, content: fx(lock) });
    expect(d.filter((x) => x.direct)).toHaveLength(5);
    expect(d).toHaveLength(6);
  });
  it('a workspace lock reads the projects the workspace references (never outside the repo)', () => {
    expect(workspaceProjects('XcodeApp/App.xcworkspace', fx('XcodeApp/App.xcworkspace/contents.xcworkspacedata'))).toEqual(['XcodeApp/App.xcodeproj']);
    const d = parseSwiftLockfileWithFiles(wsLock, fx(wsLock), files);
    expect(d.filter((x) => x.direct)).toHaveLength(5);
  });
  it('without sibling files every pin is transitive', () => {
    expect(parseSwiftLockfileWithFiles(lock, fx(lock)).every((x) => !x.direct)).toBe(true);
    expect(parseSwiftLockfileWithFiles(lock, fx(lock), { read: () => undefined }).every((x) => !x.direct)).toBe(true);
    expect(parseSwiftLockfileWithFiles(lock, fx(lock), { read: () => { throw new Error('io'); } }).every((x) => !x.direct)).toBe(true);
  });
});

// ---------------------------------------------------------------- acceptance: WordPress-iOS (dogfood 2026-11-28)
describe('acceptance: wordpress-mobile/WordPress-iOS @22a391a8', () => {
  const LOCKS = ['Package.resolved', 'Modules/Package.resolved', 'BuildTools/Package.resolved'];
  const files = { read: (p: string) => { try { return fx(`wordpress-ios/${p}`); } catch { return undefined; } } };
  const rows = LOCKS.flatMap((p) => parseSwiftLockfileWithFiles(p, fx(`wordpress-ios/${p}`), files));
  const key = (d: { name: string; resolved?: string }) => `${normalizeSwiftPackageName(d.name)}@${d.resolved}`;

  it('79 (manifest, package) rows: root 39, Modules 39, BuildTools 1', () => {
    expect(rows).toHaveLength(79);
    expect(LOCKS.map((p) => rows.filter((r) => r.manifestPath === p).length)).toEqual([39, 39, 1]);
  });
  it('43 unique package@version: 36 versioned + 7 revision-pinned (named)', () => {
    const unique = new Map(rows.map((r) => [key(r), r]));
    expect(unique.size).toBe(43);
    const versioned = [...unique.values()].filter((r) => scheme.isValid(r.resolved!));
    const pinned = [...unique.values()].filter((r) => !scheme.isValid(r.resolved!));
    expect(versioned).toHaveLength(36);
    expect(pinned.map((r) => `${r.name} ${r.constraint}`).sort()).toEqual([
      'github.com/Automattic/Gridicons-iOS branch: "develop"',
      'github.com/Automattic/Gridicons-iOS branch: "develop"',
      'github.com/Automattic/color-studio revision: "bf141adc75e2769eb469a3e095bdc93dc30be8de"',
      'github.com/automattic/SVProgressHUD branch: "master"',
      'github.com/erikdoe/ocmock revision: "2c0bfd373289f4a7716db5d6db471640f91a6507"',
      'github.com/johnxnguyen/Down branch: "master"',
      'github.com/wordpress-mobile/NSURL-IDN revision: "b34794c9a3f32312e1593d4a3d120572afa0d010"',
    ]);
    expect(pinned.every((r) => (r as { nonRegistry?: boolean }).nonRegistry === true)).toBe(true);
  });
  it('SwiftSoup with and without .git is one package; the lockfiles disagree on sentry-cocoa and TOCropViewController', () => {
    const soup = rows.filter((r) => sameSwiftPackage(r.name, 'github.com/scinfu/SwiftSoup'));
    expect(soup.map((r) => r.resolved)).toEqual(['2.13.6', '2.13.6']);
    const sentry = (p: string) => rows.find((r) => r.manifestPath === p && r.name === 'github.com/getsentry/sentry-cocoa')!.resolved;
    expect([sentry('Package.resolved'), sentry('Modules/Package.resolved')]).toEqual(['9.22.0', '9.4.0']);
  });
  it('direct flags from the static Package.swift scan: Modules 29 direct, root 1 (SwiftSoup), BuildTools 1', () => {
    expect(LOCKS.map((p) => rows.filter((r) => r.manifestPath === p && r.direct).length)).toEqual([1, 29, 1]);
    const zip = rows.find((r) => r.manifestPath === 'Modules/Package.resolved' && r.name === 'github.com/weichsel/ZIPFoundation')!;
    expect(zip).toMatchObject({ resolved: '0.9.20', direct: true, constraint: 'from: "0.9.19"' });
    expect(scheme.satisfies(zip.resolved!, zip.constraint)).toBe(true);
    const sentry = rows.find((r) => r.manifestPath === 'Modules/Package.resolved' && r.name === 'github.com/getsentry/sentry-cocoa')!;
    expect(sentry.direct).toBe(false); // via Automattic-Tracks-iOS
  });
  it('every declared requirement satisfies its pinned version', () => {
    for (const r of rows) {
      if (!r.direct || !r.constraint || !scheme.isValid(r.resolved!)) continue;
      expect([r.name, r.constraint, r.resolved, scheme.satisfies(r.resolved!, r.constraint)]).toEqual([r.name, r.constraint, r.resolved, true]);
    }
  });
  it('0 findings against the whole recorded OSV SwiftURL corpus (= osv-scanner), positive controls fire', () => {
    interface OsvRec { id: string; affected: { package: { name: string }; ranges?: AffectedRange['ranges']; versions?: string[] }[] }
    const corpus = JSON.parse(readFileSync(new URL('../../../matching/test/schemes/swift.osv-fixtures.json', import.meta.url), 'utf8')) as OsvRec[];
    const hits = (name: string, version: string) => corpus
      .filter((r) => r.affected.some((a) => sameSwiftPackage(a.package.name, name)
        && scheme.isAffected(version, { ranges: a.ranges ?? [], ...(a.versions ? { versions: a.versions } : {}) })))
      .map((r) => r.id).sort();
    const findings = rows.filter((r) => scheme.isValid(r.resolved!)).flatMap((r) => hits(r.name, r.resolved!).map((id) => `${r.name}@${r.resolved} ${id}`));
    expect(findings).toEqual([]);
    expect(hits('https://github.com/weichsel/ZIPFoundation', '0.9.17')).toEqual(['GHSA-c2cc-3569-6jh2']);
    expect(hits('https://github.com/apple/swift-nio', '2.29.0')).toHaveLength(4);
    expect(hits('https://github.com/Weichsel/zipfoundation.git', '0.9.17')).toEqual(['GHSA-c2cc-3569-6jh2']);
  });
  it('SwiftAdapter.parseLockfile (reconcile hook) gives the same rows', () => {
    const a = adapter();
    expect(LOCKS.flatMap((p) => a.parseLockfile(p, fx(`wordpress-ios/${p}`), files))).toEqual(rows);
  });
  it('is deterministic', () => {
    const again = LOCKS.flatMap((p) => parseSwiftLockfileWithFiles(p, fx(`wordpress-ios/${p}`), files));
    expect(JSON.stringify(again)).toBe(JSON.stringify(rows));
  });
});

// ---------------------------------------------------------------- registry I/O (git smart HTTP)
describe('git ref advertisement', () => {
  it('parses pkt-lines, peels annotated tags, ignores branches', () => {
    const tags = parseGitRefAdvertisement(fx('refs-weichsel_ZIPFoundation.txt'));
    expect(tags.map((t) => t.tag)).toContain('0.9.18');
    expect(tags.every((t) => /^[0-9a-f]{40}$/.test(t.commit))).toBe(true);
    expect(tags.some((t) => t.tag.endsWith('^{}'))).toBe(false);
  });
  it('builds and reads a synthetic advertisement', () => {
    const pkt = (s: string) => `${(s.length + 4).toString(16).padStart(4, '0')}${s}`;
    const a = 'a'.repeat(40), b = 'b'.repeat(40), c = 'c'.repeat(40);
    const body = pkt('# service=git-upload-pack\n') + '0000' + pkt(`${a} HEAD\0multi_ack symref=HEAD:refs/heads/main\n`)
      + pkt(`${a} refs/heads/main\n`) + pkt(`${b} refs/tags/v1.0\n`) + pkt(`${c} refs/tags/v1.0^{}\n`) + pkt(`${a} refs/tags/1.1.0\n`) + '0000';
    expect(parseGitRefAdvertisement(body)).toEqual([{ tag: '1.1.0', commit: a }, { tag: 'v1.0', commit: c }]);
    expect(() => parseGitRefAdvertisement('<html>')).toThrow();
    expect(() => parseGitRefAdvertisement('00ffshort')).toThrow();
  });
  it('tags read as SwiftPM versions: v and two-part tags, @swift- tags dropped, plain tag preferred', () => {
    const t = (tag: string) => ({ tag, commit: '0'.repeat(40) });
    const out = tagsToVersions([t('v1.0.0'), t('1.0.0'), t('2.10'), t('1.0.0@swift-5'), t('nightly'), t('v2.0.0-beta.1'), t('2.9.1')], (a, b) => scheme.compare(a, b));
    expect(out.map((x) => [x.version, x.tag])).toEqual([['1.0.0', '1.0.0'], ['2.0.0-beta.1', 'v2.0.0-beta.1'], ['2.9.1', '2.9.1'], ['2.10.0', '2.10']]);
  });
});

describe('SwiftAdapter.listVersions', () => {
  it('lists the tags as canonical versions, ascending, with one request to the repository', async () => {
    const http = new RecordedHttpClient(REFS);
    const versions = await new SwiftAdapter({ http, scheme }).listVersions('https://github.com/weichsel/ZIPFoundation.git');
    expect(versions.map((v) => v.version)).toEqual(Array.from({ length: 22 }, (_, i) => `0.9.${i}`));
    expect(http.requests).toEqual([refs('github.com/weichsel/ZIPFoundation')]);
  });
  it('two-part tags are padded (SwiftSoup 2.10 -> 2.10.0) and sort numerically', async () => {
    const v = (await adapter().listVersions('github.com/scinfu/SwiftSoup')).map((x) => x.version);
    expect(v).toContain('2.10.0');
    expect(v.indexOf('2.9.6')).toBeLessThan(v.indexOf('2.10.0'));
    expect(v[v.length - 1]).toBe('2.14.5');
  });
  it('sends a generic User-Agent only', async () => {
    const seen: Record<string, string>[] = [];
    const http = { request: async (r: { headers?: Record<string, string> }) => { seen.push(r.headers ?? {}); return { status: 401, headers: {}, body: new Uint8Array() }; } };
    await new SwiftAdapter({ http, scheme }).listVersions('github.com/nobody/missing');
    expect(seen[0]!['user-agent']).toBe(SWIFT_USER_AGENT);
    expect(Object.keys(seen[0]!).sort()).toEqual(['accept', 'user-agent']);
  });
  it('missing or private repository: []; server error: RegistryResponseError; HTML: []', async () => {
    expect(await adapter().listVersions('github.com/nobody/missing')).toEqual([]);
    await expect(adapter().listVersions('github.com/nobody/boom')).rejects.toBeInstanceOf(RegistryResponseError);
    expect(await adapter().listVersions('github.com/nobody/html')).toEqual([]);
  });
  it('registry identities and unsafe names make no request', async () => {
    const http = new RecordedHttpClient({});
    const a = new SwiftAdapter({ http, scheme });
    expect(await a.listVersions('mona.linkedlist')).toEqual([]);
    expect(await a.listVersions('https://github.com/../../etc/passwd')).toEqual([]);
    expect(http.requests).toEqual([]);
  });
  it('credentials in a location never reach the request URL', async () => {
    const urls: string[] = [];
    const http = { request: async (r: { url: string }) => { urls.push(r.url); return { status: 404, headers: {}, body: new Uint8Array() }; } };
    await new SwiftAdapter({ http, scheme }).listVersions('https://x-access-token:ghs_SECRET123@github.com/acme/PrivateKit.git');
    expect(urls).toEqual(['https://github.com/acme/PrivateKit.git/info/refs?service=git-upload-pack']);
  });
  it('refsUrl routes through a mirror', async () => {
    const http = new RecordedHttpClient({ 'GET https://mirror.example/github.com/weichsel/ZIPFoundation': { body: fx('refs-weichsel_ZIPFoundation.txt') } });
    const a = new SwiftAdapter({ http, scheme, refsUrl: (id) => `https://mirror.example/${id}` });
    expect((await a.listVersions('github.com/weichsel/ZIPFoundation')).length).toBe(22);
  });
});

describe('SwiftAdapter.minimalSafeUpgrade', () => {
  const now = '2026-11-28T00:00:00Z';
  it('ZIPFoundation 0.9.17 -> 0.9.18, a patch inside from: "0.9.17"', async () => {
    const fix = await adapter().minimalSafeUpgrade({ packageName: 'github.com/weichsel/ZIPFoundation', currentVersion: '0.9.17', constraint: 'from: "0.9.17"', advisory: ZIP, otherAdvisories: [], now });
    expect(fix).toMatchObject({ targetVersion: '0.9.18', bump: 'patch', withinConstraint: true, remainingAdvisories: [], foundAt: now });
    expect(fix!.fixedVersions[0]).toBe('0.9.18');
  });
  it('prefers a target free of the other advisories (swift-nio 2.29.0 -> 2.100.0), names them otherwise', async () => {
    const clean = await adapter().minimalSafeUpgrade({ packageName: 'https://github.com/apple/swift-nio.git', currentVersion: '2.29.0', constraint: 'from: "2.29.0"', advisory: NIO_7FJ7, otherAdvisories: [NIO_RJ37], now });
    expect(clean).toMatchObject({ targetVersion: '2.100.0', bump: 'minor', withinConstraint: true, remainingAdvisories: [] });
    const tight = await adapter().minimalSafeUpgrade({ packageName: 'github.com/apple/swift-nio', currentVersion: '2.29.0', constraint: '.upToNextMinor(from: "2.29.0")', advisory: NIO_7FJ7, otherAdvisories: [NIO_RJ37], now });
    expect(tight).toMatchObject({ targetVersion: '2.100.0', withinConstraint: false });
  });
  it('skips pre-releases for a stable current version (swift-nio 2.0.0-convergence.*)', async () => {
    const adv = swiftAdv('X-1', 'github.com/apple/swift-nio', [{ introduced: '1.0.0' }, { fixed: '2.0.0-convergence.2' }]);
    const fix = await adapter().minimalSafeUpgrade({ packageName: 'github.com/apple/swift-nio', currentVersion: '1.14.4', advisory: adv, otherAdvisories: [], now });
    expect(fix!.targetVersion).toBe('2.0.0');
    expect(fix!.bump).toBe('major');
  });
  it('advisory names match through the OSV alias table and case', async () => {
    const adv = swiftAdv('X-2', 'github.com/WEICHSEL/zipfoundation', [{ introduced: '0' }, { fixed: '0.9.18' }]);
    const fix = await adapter().minimalSafeUpgrade({ packageName: 'https://github.com/weichsel/ZIPFoundation', currentVersion: '0.9.10', advisory: adv, otherAdvisories: [], now });
    expect(fix!.targetVersion).toBe('0.9.18');
  });
  it('a branch/commit pin has no upgrade; no fix published gives null', async () => {
    expect(await adapter().minimalSafeUpgrade({ packageName: 'github.com/weichsel/ZIPFoundation', currentVersion: '3ea497b14ecebb789831b038fcbb770b99a0b19e', advisory: ZIP, otherAdvisories: [], now })).toBeNull();
    const open = swiftAdv('X-3', 'github.com/weichsel/ZIPFoundation', [{ introduced: '0' }]);
    expect(await adapter().minimalSafeUpgrade({ packageName: 'github.com/weichsel/ZIPFoundation', currentVersion: '0.9.17', advisory: open, otherAdvisories: [], now })).toBeNull();
  });
});

describe('SwiftAdapter.releaseNotes', () => {
  const logger: Logger = { debug: () => undefined, info: () => undefined, warn: () => undefined, error: () => undefined, child: () => logger };
  it('reads GitHub releases between two versions for github.com packages', async () => {
    const http = new RecordedHttpClient({
      'GET https://api.github.com/repos/weichsel/ZIPFoundation/releases?per_page=100&page=1': {
        body: JSON.stringify([
          { tag_name: '0.9.19', name: '0.9.19', body: 'Later' },
          { tag_name: '0.9.18', name: '0.9.18', body: 'Fix path traversal' },
          { tag_name: '0.9.17', name: '0.9.17', body: 'Old' },
        ]),
      },
    });
    const notes = await new SwiftAdapter({ http, scheme, logger }).releaseNotes('https://github.com/weichsel/ZIPFoundation.git', '0.9.17', '0.9.18');
    expect(notes).toContain('Fix path traversal');
    expect(notes).not.toContain('Old');
    expect(notes).not.toContain('Later');
  });
  it('is empty for other hosts and on errors', async () => {
    expect(await adapter({}).releaseNotes('gitlab.com/a/b', '1.0.0', '1.1.0')).toBe('');
    const http = { request: async () => { throw new Error('offline'); } };
    expect(await new SwiftAdapter({ http, scheme }).releaseNotes('github.com/a/b', '1.0.0', '1.1.0')).toBe('');
  });
});
