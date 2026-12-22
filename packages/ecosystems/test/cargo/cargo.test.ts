import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Advisory, RangeEvent } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LODASH } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  CARGO_USER_AGENT, CargoAdapter, CargoManifestError, crateIndexPath, parseCargoLock, parseCargoToml, parseCrateIndex,
} from '../../src/cargo/index.js';
import { RegistryResponseError } from '../../src/maven/index.js';
// The real cargo scheme (WP-34 owns both files). Imported by path: @cvecatcher/ecosystems does not depend on
// @cvecatcher/matching, and the shared package.json is not in this work package's paths.
import { CargoVersionScheme } from '../../../matching/src/schemes/cargo.js';

const fx = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');
const NOW = '2026-11-28T00:00:00Z';
const I = 'https://index.crates.io';
type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];
const scheme = new CargoVersionScheme();

/** Real sparse-index files (2026-11-28), trimmed to name / vers / yanked / pubtime. */
const INDEX: Recordings = {
  [`GET ${I}/by/te/bytes`]: { body: fx('index-bytes.jsonl') },
  [`GET ${I}/qu/ic/quick-xml`]: { body: fx('index-quick-xml.jsonl') },
  [`GET ${I}/me/mm/memmap2`]: { body: fx('index-memmap2.jsonl') },
  [`GET ${I}/3/s/syn`]: { body: fx('index-syn.jsonl') },
  [`GET ${I}/2/cc`]: { body: fx('index-cc.jsonl') },
  [`GET ${I}/1/a`]: { body: fx('index-a.jsonl') },
  [`GET ${I}/ze/ro/zeroize`]: { body: fx('index-zeroize.jsonl') },
  [`GET ${I}/no/-s/no-such-crate-xyz`]: { status: 404, body: '' },
  [`GET ${I}/bo/om/boom`]: { status: 503, body: '' },
};
const adapter = (rec: Recordings = INDEX) => new CargoAdapter({ http: new RecordedHttpClient(rec), scheme });

const cargoAdv = (id: string, pkg: string, events: RangeEvent[], aliases: string[] = []): Advisory => ({
  ...ADV_LODASH, id, aliases, kev: undefined, epss: undefined, cvss: [],
  affected: [{ ecosystem: 'cargo', packageName: pkg, ranges: [{ type: 'SEMVER', events }], origin: id }],
});
// Ground truth from the alacritty dogfood (crates.io OSV dump, 2026-11-28).
const BYTES = cargoAdv('CVE-2026-25541', 'bytes', [{ introduced: '1.2.1' }, { fixed: '1.11.1' }], ['RUSTSEC-2026-0007', 'GHSA-434x-w66g-qw3r']);
const QUICK_XML_0194 = cargoAdv('RUSTSEC-2026-0194', 'quick-xml', [{ introduced: '0.0.0-0' }, { fixed: '0.41.0' }]);
const QUICK_XML_0195 = cargoAdv('RUSTSEC-2026-0195', 'quick-xml', [{ introduced: '0.0.0-0' }, { fixed: '0.41.0' }]);
const MEMMAP2 = cargoAdv('RUSTSEC-2026-0186', 'memmap2', [{ introduced: '0.0.0-0' }, { fixed: '0.9.11' }]);
const UNMAINTAINED = cargoAdv('RUSTSEC-2024-0449', 'unsafe-libyaml', [{ introduced: '0.0.0-0' }]);

ecosystemAdapterConformance('cargo (recorded crates.io sparse index)', () => adapter(), {
  packageName: 'bytes', vulnerable: '1.10.1', expectedFix: '1.11.1', advisory: BYTES,
});
ecosystemAdapterConformance('cargo (0.x: quick-xml)', () => adapter(), {
  packageName: 'quick-xml', vulnerable: '0.37.5', expectedFix: '0.41.0', advisory: QUICK_XML_0194,
});

describe('crateIndexPath', () => {
  it.each([
    ['a', '1/a'], ['cc', '2/cc'], ['syn', '3/s/syn'], ['serde', 'se/rd/serde'], ['quick-xml', 'qu/ic/quick-xml'],
    ['Inflector', 'in/fl/inflector'], ['x11rb', 'x1/1r/x11rb'], ['a_b', '3/a/a_b'],
  ])('%s -> %s', (name, path) => {
    expect(crateIndexPath(name)).toBe(path);
  });
  it('rejects names that are not crate names (no path traversal)', () => {
    for (const n of ['', '../etc', 'a/b', 'a b', '-x', '_ab', '1ab', 'é']) expect(() => crateIndexPath(n)).toThrow();
  });
});

describe('CargoAdapter.listVersions', () => {
  it('lists every version with publish time and yanked flags, in index order', async () => {
    const http = new RecordedHttpClient(INDEX);
    const versions = await new CargoAdapter({ http, scheme }).listVersions('bytes');
    expect(versions).toHaveLength(60);
    expect(versions[0]).toEqual({ version: '0.0.1', publishedAt: expect.any(String) });
    expect(versions.find((v) => v.version === '1.6.0')).toEqual({ version: '1.6.0', publishedAt: '2024-03-22T19:56:22Z', yanked: true });
    expect(versions.filter((v) => v.yanked).map((v) => v.version)).toEqual(['0.5.0', '0.5.1', '0.5.2', '1.6.0']);
    expect(http.requests).toEqual([`GET ${I}/by/te/bytes`]);
  });
  it('uses the 1-, 2-, 3- and 4+-character index layouts', async () => {
    const a = adapter();
    expect((await a.listVersions('a')).length).toBe(2);
    expect((await a.listVersions('cc')).length).toBe(235);
    expect((await a.listVersions('syn')).length).toBe(363);
    expect((await a.listVersions('zeroize')).filter((v) => v.yanked).length).toBe(27);
  });
  it('sends a generic User-Agent and no credentials', async () => {
    const seen: Record<string, string>[] = [];
    const http = { request: async (r: { headers?: Record<string, string> }) => { seen.push(r.headers ?? {}); return { status: 200, headers: {}, body: new TextEncoder().encode('') }; } };
    await new CargoAdapter({ http, scheme }).listVersions('serde');
    expect(seen).toEqual([{ 'user-agent': CARGO_USER_AGENT }]);
  });
  it('returns [] for unknown crates and throws RegistryResponseError on server errors', async () => {
    const a = adapter();
    expect(await a.listVersions('no-such-crate-xyz')).toEqual([]);
    await expect(a.listVersions('boom')).rejects.toBeInstanceOf(RegistryResponseError);
  });
  it('honours indexUrl (mirror) and tolerates malformed and duplicate lines', async () => {
    const http = new RecordedHttpClient({
      'GET https://mirror.internal/index/se/rd/serde': { body: '{"name":"serde","vers":"1.0.0"}\nnot json\n{"name":"serde","vers":"1.0.0"}\n{"vers":7}\n{"name":"serde","vers":"1.0.1","yanked":false}\n' },
    });
    const a = new CargoAdapter({ http, scheme, indexUrl: 'https://mirror.internal/index/' });
    expect(await a.listVersions('serde')).toEqual([{ version: '1.0.0' }, { version: '1.0.1' }]);
    expect(await a.releaseNotes('serde', '1.0.0', '1.0.1')).toBe('');
  });
  it('parseCrateIndex keeps index order and is deterministic', () => {
    const text = fx('index-memmap2.jsonl');
    expect(parseCrateIndex(text)).toEqual(parseCrateIndex(text));
    expect(parseCrateIndex(text).map((v) => v.version).slice(0, 3)).toEqual(['0.1.0', '0.2.0', '0.2.1']);
  });
});

describe('CargoAdapter.minimalSafeUpgrade', () => {
  const base = { otherAdvisories: [] as Advisory[], now: NOW };
  it('bytes 1.10.1 -> 1.11.1 (minor) and quick-xml 0.37.5 -> 0.41.0 (major: 0.x minor is breaking)', async () => {
    const a = adapter();
    const bytes = await a.minimalSafeUpgrade({ ...base, packageName: 'bytes', currentVersion: '1.10.1', constraint: '1.10', advisory: BYTES });
    expect(bytes).toMatchObject({ targetVersion: '1.11.1', bump: 'minor', withinConstraint: true, remainingAdvisories: [], foundAt: NOW });
    expect(bytes!.fixedVersions[0]).toBe('1.11.1');
    const qx = await a.minimalSafeUpgrade({ ...base, packageName: 'quick-xml', currentVersion: '0.37.5', constraint: '0.37', advisory: QUICK_XML_0194, otherAdvisories: [QUICK_XML_0195] });
    expect(qx).toMatchObject({ targetVersion: '0.41.0', bump: 'major', withinConstraint: false, remainingAdvisories: [] });
  });
  it('memmap2 0.9.8 -> 0.9.11 (patch, inside "0.9")', async () => {
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'memmap2', currentVersion: '0.9.8', constraint: '0.9', advisory: MEMMAP2 });
    expect(fix).toMatchObject({ targetVersion: '0.9.11', bump: 'patch', withinConstraint: true });
  });
  it('skips yanked versions (bytes 1.6.0 is yanked)', async () => {
    const adv = cargoAdv('X-1', 'bytes', [{ introduced: '1.0.0' }, { fixed: '1.6.0' }]);
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'bytes', currentVersion: '1.5.0', advisory: adv });
    expect(fix?.targetVersion).toBe('1.6.1');
    expect(fix?.fixedVersions).not.toContain('1.6.0');
  });
  it('prefers a version without remaining advisories and inside the requirement', async () => {
    const early = cargoAdv('X-early', 'bytes', [{ introduced: '1.0.0' }, { fixed: '1.4.0' }]);
    const later = cargoAdv('X-later', 'bytes', [{ introduced: '1.4.0' }, { fixed: '1.5.0' }]);
    const fix = await adapter().minimalSafeUpgrade({ ...base, packageName: 'bytes', currentVersion: '1.3.0', constraint: '>=1.3, <1.8', advisory: early, otherAdvisories: [later] });
    expect(fix).toMatchObject({ targetVersion: '1.5.0', remainingAdvisories: [], withinConstraint: true });
  });
  it('returns null when no fix is published (RustSec unmaintained: replace the crate)', async () => {
    const http = new RecordedHttpClient({ [`GET ${I}/un/sa/unsafe-libyaml`]: { body: '{"name":"unsafe-libyaml","vers":"0.2.10"}\n{"name":"unsafe-libyaml","vers":"0.2.11"}\n' } });
    expect(await new CargoAdapter({ http, scheme }).minimalSafeUpgrade({ ...base, packageName: 'unsafe-libyaml', currentVersion: '0.2.11', advisory: UNMAINTAINED })).toBeNull();
  });
  it('does not propose pre-releases for a stable current version, unless only a pre-release fixes it', async () => {
    const http = new RecordedHttpClient({ [`GET ${I}/de/mo/demo`]: { body: ['1.0.0', '1.1.0-rc.1', '1.1.0', '2.0.0-alpha.1'].map((v) => JSON.stringify({ name: 'demo', vers: v })).join('\n') } });
    const a = new CargoAdapter({ http, scheme });
    const stable = await a.minimalSafeUpgrade({ ...base, packageName: 'demo', currentVersion: '1.0.0', advisory: cargoAdv('D-1', 'demo', [{ introduced: '0' }, { fixed: '1.1.0-rc.1' }]) });
    expect(stable?.targetVersion).toBe('1.1.0');
    const onlyPre = await a.minimalSafeUpgrade({ ...base, packageName: 'demo', currentVersion: '1.1.0', advisory: cargoAdv('D-2', 'demo', [{ introduced: '0' }, { fixed: '2.0.0-alpha.1' }]) });
    expect(onlyPre?.targetVersion).toBe('2.0.0-alpha.1');
  });
  it('ignores ranges of other ecosystems and other crates', async () => {
    const adv: Advisory = { ...BYTES, affected: [...BYTES.affected, { ecosystem: 'npm', packageName: 'bytes', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }, { ecosystem: 'cargo', packageName: 'bytes-utils', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] };
    expect((await adapter().minimalSafeUpgrade({ ...base, packageName: 'bytes', currentVersion: '1.10.1', advisory: adv }))?.targetVersion).toBe('1.11.1');
  });
});

describe('parseManifest: Cargo.lock', () => {
  const decls = parseCargoLock('Cargo.lock', fx('Cargo.lock'));
  it('emits every crates.io package exactly, skipping workspace members, git and other registries', () => {
    expect(decls.map((d) => `${d.name}@${d.resolved}`)).toEqual([
      'bytes@1.10.1', 'libc@0.2.177', 'memmap2@0.9.8', 'polling@3.11.0', 'rustix@0.38.44', 'rustix@1.1.2',
      'serde_yaml@0.9.34+deprecated', 'unsafe-libyaml@0.2.11',
    ]);
    expect(decls.every((d) => d.constraint === `=${d.resolved}` && d.manifestPath === 'Cargo.lock')).toBe(true);
  });
  it('marks dependencies of workspace members direct, per version (rustix 1.1.2 direct, 0.38.44 transitive)', () => {
    const direct = decls.filter((d) => d.direct).map((d) => `${d.name}@${d.resolved}`);
    expect(direct).toEqual(['bytes@1.10.1', 'memmap2@0.9.8', 'rustix@1.1.2', 'serde_yaml@0.9.34+deprecated']);
  });
  it('goes through the adapter by file name, and rejects other files', () => {
    const a = adapter();
    expect(a.parseManifest('sub/Cargo.lock', fx('Cargo.lock'))).toEqual(parseCargoLock('sub/Cargo.lock', fx('Cargo.lock')));
    expect(() => a.parseManifest('Cargo.lock.bak', '')).toThrow(/unsupported manifest/);
  });
  it('reads v1 lockfiles ("name version (source)" entries, [metadata] checksums)', () => {
    const v1 = [
      '[[package]]', 'name = "tool"', 'version = "0.1.0"',
      'dependencies = [', ' "rand 0.4.6 (registry+https://github.com/rust-lang/crates.io-index)",', ']', '',
      '[[package]]', 'name = "rand"', 'version = "0.4.6"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', '',
      '[[package]]', 'name = "rand"', 'version = "0.8.5"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', '',
      '[metadata]', '"checksum rand 0.4.6 (registry+https://github.com/rust-lang/crates.io-index)" = "552840b97013b1a26992c11eac34bdd778e464601a4c2054b5f0bff7c6761293"', '',
    ].join('\n');
    expect(parseCargoLock('Cargo.lock', v1)).toEqual([
      { name: 'rand', constraint: '=0.4.6', resolved: '0.4.6', direct: true, manifestPath: 'Cargo.lock' },
      { name: 'rand', constraint: '=0.8.5', resolved: '0.8.5', direct: false, manifestPath: 'Cargo.lock' },
    ]);
  });
  it('handles an empty lockfile and reports TOML errors with the path', () => {
    expect(parseCargoLock('Cargo.lock', 'version = 4\n')).toEqual([]);
    expect(() => parseCargoLock('x/Cargo.lock', '[[package]\nname = "a"')).toThrow(CargoManifestError);
  });
});

describe('parseManifest: Cargo.toml', () => {
  const lock = { path: 'Cargo.lock', content: fx('Cargo.lock') };
  it('reads all dependency sections incl. target-specific, renames, and skips path/git/registry deps', () => {
    const decls = parseCargoToml('app_terminal/Cargo.toml', fx('member.Cargo.toml'), undefined, { workspaceManifest: fx('Cargo.toml') });
    expect(decls.map((d) => [d.name, d.constraint])).toEqual([
      ['bytes', '>=1.2, <1.11'], ['cc', '~1.2'], ['libc', '0.2'], ['memmap2', '0.9'], ['nix', '0.29'],
      ['rustix', '1.0.0'], ['serde', '1.0.163'], ['tempfile', '3.12'], ['windows-sys', '0.59'],
    ]);
    expect(decls.every((d) => d.direct && d.manifestPath === 'app_terminal/Cargo.toml' && d.resolved === undefined)).toBe(true);
  });
  it('fills resolved from Cargo.lock, picking the locked version that satisfies the requirement', () => {
    const decls = adapter().parseManifest('app_terminal/Cargo.toml', fx('member.Cargo.toml'), lock);
    const r = Object.fromEntries(decls.map((d) => [d.name, d.resolved]));
    expect(r.rustix).toBe('1.1.2'); // "1.0.0" == ^1.0.0: not 0.38.44
    expect(r.memmap2).toBe('0.9.8');
    expect(r.bytes).toBe('1.10.1');
    expect(r.tempfile).toBeUndefined();
  });
  it('keeps an empty constraint for { workspace = true } when the root manifest is not available', () => {
    const decls = parseCargoToml('app_terminal/Cargo.toml', fx('member.Cargo.toml'));
    expect(decls.filter((d) => d.constraint === '').map((d) => d.name)).toEqual(['libc', 'serde']);
  });
  it('a virtual workspace root declares nothing; a root package can inherit from its own [workspace.dependencies]', () => {
    expect(parseCargoToml('Cargo.toml', fx('Cargo.toml'))).toEqual([]);
    const root = `${fx('Cargo.toml')}\n[package]\nname = "root"\nversion = "0.1.0"\n\n[dependencies]\nserde.workspace = true\n`;
    expect(parseCargoToml('Cargo.toml', root)).toEqual([{ name: 'serde', constraint: '1.0.163', direct: true, manifestPath: 'Cargo.toml' }]);
  });
  it('is deterministic', () => {
    const a = parseCargoToml('m/Cargo.toml', fx('member.Cargo.toml'), lock, { scheme, workspaceManifest: fx('Cargo.toml') });
    const b = parseCargoToml('m/Cargo.toml', fx('member.Cargo.toml'), lock, { scheme, workspaceManifest: fx('Cargo.toml') });
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
  });
});
