import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import type { HttpClient, Logger } from '@cvecatcher/contracts';
import {
  buildFingerprintIndex, BUNDLED_FINGERPRINT_INDEX_PATH, CodeFingerprintSource, CompiledFingerprintIndex, decodeReleaseList,
  encodeReleaseList, fileFingerprints, fingerprintKey, gitBlobId, loadFingerprintIndex, matchFingerprints, memoryCodeTree,
  normalizeSource, OsvDetermineVersionClient, parseDetermineVersion, parseLsTree, VENDORED_RULES,
  type CodeTree, type FingerprintIndex, type IndexBuildLibrary,
} from '../../src/vendored/index.js';

const enc = new TextEncoder();
const blob = (s: string) => gitBlobId(enc.encode(s));
const TEST_INDEX = fileURLToPath(new URL('../../../testkit/fingerprints/test-index.json', import.meta.url));

/** Synthetic library: release i changes file i (so every release has a unique combination). */
function libfoo(): { lib: IndexBuildLibrary; content: (version: string) => Record<string, string> } {
  const versions = ['1.0', '1.1', '1.2', '1.3'];
  const content = (v: string) => {
    const k = versions.indexOf(v);
    const files: Record<string, string> = {};
    for (let i = 0; i < 10; i++) files[`src/f${i}.c`] = `/* libfoo file ${i} */\nint f${i}(void) { return ${i <= k && i >= 1 ? `${i * 100 + k}` : i}; }\n`;
    files['include/foo.h'] = `#define FOO_VERSION "${v}"\n`;
    return files;
  };
  return {
    lib: {
      id: 'libfoo', cpes: [{ vendor: 'foo', product: 'libfoo' }], repo: 'https://github.com/foo/libfoo',
      releases: versions.map((v) => ({ version: v, tag: `v${v}`, commit: `${'a'.repeat(39)}${versions.indexOf(v)}`, files: Object.entries(content(v)).map(([path, c]) => ({ path, blobId: blob(c), size: 1000 })) })),
    },
    content,
  };
}

const prefixed = (prefix: string, files: Record<string, string>) => Object.fromEntries(Object.entries(files).map(([p, c]) => [`${prefix}${p}`, c]));

describe('fingerprint primitives', () => {
  it('git blob id equals `git hash-object`', () => {
    expect(blob('hello\n')).toBe('ce013625030ba8dba906f756967f9e9ca394464a');
    expect(fingerprintKey(blob('hello\n'))).toBe('ce013625030ba8db');
  });

  it('normalises CRLF and BOM, and returns null when nothing changes', () => {
    expect(normalizeSource(enc.encode('a\nb\n'))).toBeNull();
    expect(new TextDecoder().decode(normalizeSource(enc.encode('﻿a\r\nb\r\n'))!)).toBe('a\nb\n');
    const [raw, norm] = fileFingerprints(enc.encode('x\r\ny\r\n'));
    expect(raw).not.toBe(norm);
    expect(norm).toBe(fingerprintKey(blob('x\ny\n')));
  });

  it('release lists round-trip', () => {
    for (const l of [[0], [0, 1, 2, 3], [1, 3, 4, 5, 9], []]) expect(decodeReleaseList(encodeReleaseList(l))).toEqual(l);
    expect(encodeReleaseList([5, 1, 2, 3, 9])).toBe('1-3,5,9');
    expect(() => decodeReleaseList('1-x')).toThrow();
  });

  it('parses git ls-tree -r -l -z (blobs, executables, gitlinks; symlinks dropped)', () => {
    const out = [
      `100644 blob ${'1'.repeat(40)}     120\tdeps/zlib/inflate.c`,
      `100755 blob ${'2'.repeat(40)}  900000\tbin/tool`,
      `160000 commit ${'3'.repeat(40)}       -\tdeps/sub`,
      `120000 blob ${'4'.repeat(40)}      10\tlink`,
    ].join('\0');
    expect(parseLsTree(out)).toEqual([
      { path: 'bin/tool', size: 900000, blobId: '2'.repeat(40), executable: true },
      { path: 'deps/sub', size: -1, blobId: '3'.repeat(40), gitlink: true },
      { path: 'deps/zlib/inflate.c', size: 120, blobId: '1'.repeat(40) },
    ]);
  });
});

describe('buildFingerprintIndex + matchFingerprints', () => {
  const { lib, content } = libfoo();

  it('identifies the release, its tag commit and the copy root', () => {
    const idx = new CompiledFingerprintIndex(buildFingerprintIndex([lib], { minSize: 0 }));
    const files = Object.entries(prefixed('third_party/libfoo/', content('1.2'))).map(([path, c]) => ({ path, keys: [fingerprintKey(blob(c))] }));
    const [m, ...rest] = matchFingerprints(files, idx);
    expect(rest).toEqual([]);
    expect(m).toMatchObject({ library: 'libfoo', root: 'third_party/libfoo/', version: '1.2', tag: 'v1.2', commit: `${'a'.repeat(39)}2`, candidates: ['1.2'], matchedFiles: 11, consistentFiles: 11, confidence: 1 });
  });

  it('a patched copy: patched files are unknown, the rest still names the release', () => {
    const idx = new CompiledFingerprintIndex(buildFingerprintIndex([lib], { minSize: 0 }));
    const files = Object.entries(content('1.3')).map(([path, c]) => ({ path: `vendor/foo/${path}`, keys: [fingerprintKey(blob(path === 'src/f3.c' || path === 'src/f2.c' ? `${c}// local patch\n` : c))] }));
    const [m] = matchFingerprints(files, idx);
    // f2/f3 patched: they match no release, so they are simply not evidence; f1 is 1.3-specific, so 1.3 remains best
    expect(m!.version).toBe('1.3');
    expect(m!.matchedFiles).toBe(9);
    expect(m!.releaseFiles).toBe(11);
    // a file patched back to an OLDER release's content does lower the confidence
    const mixed = Object.entries(content('1.3')).map(([path, c]) => ({ path: `vendor/foo/${path}`, keys: [fingerprintKey(blob(path === 'src/f1.c' ? content('1.0')['src/f1.c']! : c))] }));
    const [n] = matchFingerprints(mixed, idx);
    expect(n!.version).toBe('1.3');
    expect(n!.confidence).toBe(0.91);
  });

  it('ties stay ambiguous (version null, all candidates listed)', () => {
    // only files unchanged across all releases are present
    const idx = new CompiledFingerprintIndex(buildFingerprintIndex([lib], { minSize: 0 }));
    const c = content('1.0');
    const files = ['src/f0.c', 'src/f5.c', 'src/f6.c', 'src/f7.c'].map((p) => ({ path: `deps/foo/${p}`, keys: [fingerprintKey(blob(c[p]!))] }));
    const [m] = matchFingerprints(files, idx);
    expect(m!.version).toBeNull();
    expect(m!.candidates).toEqual(['1.0', '1.1', '1.2', '1.3']);
  });

  it('drops fingerprints shared by two libraries and ignores tiny or test files', () => {
    const other: IndexBuildLibrary = { id: 'other', cpes: [], repo: 'https://github.com/o/other', releases: [{ version: '2.0', tag: 'v2.0', files: [{ path: 'shared.c', blobId: blob(content('1.0')['src/f0.c']!), size: 1000 }] }] };
    const index = buildFingerprintIndex([lib, other], { minSize: 0 });
    const foo = index.libraries.find((l) => l.id === 'libfoo')!;
    expect(foo.hashes[fingerprintKey(blob(content('1.0')['src/f0.c']!))]).toBeUndefined();
    expect(index.libraries.find((l) => l.id === 'other')!.hashes).toEqual({});
    const small = buildFingerprintIndex([{ ...lib, releases: [{ version: '1', tag: 'v1', files: [{ path: 'a.c', blobId: blob('x'), size: 10 }, { path: 'tests/b.c', blobId: blob('y'), size: 1000 }, { path: 'a.txt', blobId: blob('z'), size: 1000 }] }] }]);
    expect(small.libraries[0]!.hashes).toEqual({});
  });

  it('needs at least 3 agreeing files (2 for libraries this small), so a stray identical file is not a library', () => {
    const idx = new CompiledFingerprintIndex(buildFingerprintIndex([lib], { minSize: 0 }));
    const c = content('1.2');
    expect(matchFingerprints([{ path: 'src/x/f2.c', keys: [fingerprintKey(blob(c['src/f2.c']!))] }], idx)).toEqual([]);
    expect(matchFingerprints(['src/f2.c', 'src/f1.c'].map((p) => ({ path: `a/${p}`, keys: [fingerprintKey(blob(c[p]!))] })), idx)).toEqual([]);
  });

  it('two copies in different containers are two matches', () => {
    const idx = new CompiledFingerprintIndex(buildFingerprintIndex([lib], { minSize: 0 }));
    const files = [
      ...Object.entries(prefixed('deps/a/foo/', content('1.1'))),
      ...Object.entries(prefixed('third_party/foo/', content('1.3'))),
    ].map(([path, c]) => ({ path, keys: [fingerprintKey(blob(c))] }));
    expect(matchFingerprints(files, idx).map((m) => [m.root, m.version])).toEqual([['deps/a/foo/', '1.1'], ['third_party/foo/', '1.3']]);
  });

  it('is deterministic: input order does not matter', () => {
    const idx = new CompiledFingerprintIndex(buildFingerprintIndex([lib], { minSize: 0 }));
    const files = Object.entries(prefixed('deps/foo/', content('1.1'))).map(([path, c]) => ({ path, keys: [fingerprintKey(blob(c))] }));
    expect(JSON.stringify(matchFingerprints([...files].reverse(), idx))).toBe(JSON.stringify(matchFingerprints(files, idx)));
  });
});

function countingTree(t: CodeTree): CodeTree & { reads: string[] } {
  const reads: string[] = [];
  return { reads, list: () => t.list(), read: async (p) => { reads.push(p); return t.read(p); } };
}

function capturingLogger(): Logger & { lines: string[] } {
  const lines: string[] = [];
  const l: Logger & { lines: string[] } = {
    lines,
    debug: (m, f) => lines.push(JSON.stringify([m, f])), info: (m, f) => lines.push(JSON.stringify([m, f])),
    warn: (m, f) => lines.push(JSON.stringify([m, f])), error: (m, f) => lines.push(JSON.stringify([m, f])), child: () => l,
  };
  return l;
}

describe('CodeFingerprintSource', () => {
  const { lib, content } = libfoo();
  const index = buildFingerprintIndex([lib], { minSize: 0 });
  const base = { tenantId: 't1' as never, targetId: 'repo-1' };

  it('disabled: lists nothing, reads nothing', async () => {
    const tree = countingTree(memoryCodeTree(prefixed('deps/foo/', content('1.1'))));
    const r = await new CodeFingerprintSource({ index }).scan({ ...base, tree, options: { enabled: false } });
    expect(r.components).toEqual([]);
    expect(tree.reads).toEqual([]);
  });

  it('git tree: identifies from blob ids without reading any file', async () => {
    const tree = countingTree(memoryCodeTree({ ...prefixed('deps/foo/', content('1.1')), 'src/main.c': 'int main(){}' }, {}, gitBlobId));
    const r = await new CodeFingerprintSource({ index }).scan({ ...base, tree, options: { enabled: true } });
    expect(tree.reads).toEqual([]);
    expect(r.stats).toMatchObject({ candidates: 12, fromGit: 12, filesRead: 0, bytesRead: 0 });
    expect(r.components).toHaveLength(1);
    const c = r.components[0]!;
    expect(c).toMatchObject({ certainty: 'estimated', confidence: 1, repo: 'https://github.com/foo/libfoo', commit: `${'a'.repeat(39)}1` });
    expect(c.asset).toMatchObject({ name: 'libfoo', version: '1.1', ecosystem: 'generic', purl: 'pkg:github/foo/libfoo@1.1', cpe: 'cpe:2.3:a:foo:libfoo:1.1:-:*:*:*:*:*:*', location: { manifestPath: 'deps/foo/', direct: true } });
    expect(c.asset.versionStatus).toBeUndefined();
    expect(c.evidence[0]).toMatchObject({ path: 'deps/foo/', how: 'fingerprint' });
  });

  it('upload (no blob ids): reads candidate sources in memory, CRLF copies still match, nothing is logged but counts', async () => {
    const crlf = Object.fromEntries(Object.entries(prefixed('deps/foo/', content('1.3'))).map(([p, c]) => [p, c.replace(/\n/g, '\r\n')]));
    const logger = capturingLogger();
    const tree = countingTree(memoryCodeTree({ ...crlf, 'README.md': 'secret text' }));
    const r = await new CodeFingerprintSource({ index, logger }).scan({ ...base, tree, options: { enabled: true } });
    expect(r.components.map((c) => c.asset.version)).toEqual(['1.3']);
    expect(tree.reads).not.toContain('README.md');
    expect(r.stats.filesRead).toBe(11);
    expect(logger.lines.join('\n')).not.toMatch(/libfoo file|int f\d/);
  });

  it('low confidence or ties: asset is unresolved (never version-matched) and a gap says why', async () => {
    const c = content('1.0');
    const tied = ['src/f0.c', 'src/f5.c', 'src/f6.c', 'src/f7.c'].reduce<Record<string, string>>((m, p) => ({ ...m, [`deps/foo/${p}`]: c[p]! }), {});
    const r = await new CodeFingerprintSource({ index }).scan({ ...base, tree: memoryCodeTree(tied, {}, gitBlobId), options: { enabled: true } });
    expect(r.components[0]!.asset.versionStatus).toBe('unresolved');
    expect(r.components[0]!.asset.cpe).toBe('cpe:2.3:a:foo:libfoo:*:*:*:*:*:*:*:*');
    expect(r.coverageGaps).toEqual(['fingerprint: libfoo at deps/foo/src/ matches several releases equally (1.0, 1.1, 1.2, 1.3); version not used for matching']);
  });

  it('a header detection at the same root wins; a disagreeing fingerprint becomes a gap', async () => {
    const header = { name: 'libfoo', ruleId: 'libfoo', version: '1.0', cpes: [], repos: [], root: 'deps/foo/', evidence: 'deps/foo/include/foo.h', extraEvidence: [], how: 'header' as const, testOnly: false };
    const r = await new CodeFingerprintSource({ index }).scan({ ...base, tree: memoryCodeTree(prefixed('deps/foo/', content('1.3')), {}, gitBlobId), options: { enabled: true }, headerLibraries: [header] });
    expect(r.components).toEqual([]);
    expect(r.coverageGaps).toEqual(['fingerprint: libfoo at deps/foo/: version header says 1.0, but the files match 1.3 (11/11 files); a patched or partially updated copy']);
  });

  it('public hash lookup: off by default (no call); on, sends paths + MD5 only for unidentified directories', async () => {
    const files = { 'deps/mystery/a.c': 'int secret_a(void){return 1;}\n', 'deps/mystery/b.c': 'int secret_b(void){return 2;}\n' };
    const http: HttpClient = { request: vi.fn(async () => ({ status: 200, headers: {}, body: enc.encode(JSON.stringify({ matches: [{ score: 0.93, repo_info: { type: 'GIT', address: 'https://github.com/madler/zlib.git', tag: 'v1.3.1', version: '1.3.1', commit: 'abc' } }] })) })) };
    const det = new OsvDetermineVersionClient(http);
    const src = new CodeFingerprintSource({ index, determineVersion: det });
    const off = await src.scan({ ...base, tree: memoryCodeTree(files), options: { enabled: true }, unidentifiedDirs: ['deps/mystery/'] });
    expect(off.components).toEqual([]);
    expect(http.request).not.toHaveBeenCalled();

    const on = await src.scan({ ...base, tree: memoryCodeTree(files), options: { enabled: true, publicHashLookup: true }, unidentifiedDirs: ['deps/mystery/'] });
    expect(http.request).toHaveBeenCalledTimes(1);
    const req = vi.mocked(http.request).mock.calls[0]![0];
    expect(req.url).toBe('https://api.osv.dev/v1experimental/determineversion');
    const body = JSON.parse(String(req.body)) as { name: string; file_hashes: { file_path: string; hash: string }[] };
    expect(body.name).toBe('mystery');
    expect(body.file_hashes.map((f) => f.file_path)).toEqual(['a.c', 'b.c']);
    expect(String(req.body)).not.toMatch(/secret_/);
    expect(on.stats.hashesSentPublic).toBe(2);
    expect(on.components[0]).toMatchObject({ certainty: 'estimated', commit: 'abc', asset: { name: 'zlib', versionStatus: 'unresolved', cpe: 'cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*', location: { manifestPath: 'deps/mystery/' } } });
  });

  it('parseDetermineVersion tolerates garbage and sorts by score', () => {
    expect(parseDetermineVersion('nope')).toEqual([]);
    expect(parseDetermineVersion(JSON.stringify({ matches: [{ score: 0.2, repo_info: { address: 'b' } }, { score: 0.9, repo_info: { address: 'a', version: '1' } }, { score: 'x' }] })).map((m) => m.repo)).toEqual(['a', 'b']);
  });
});

describe('testkit index (real zlib and cJSON trees)', () => {
  it('identifies a vendored zlib 1.3.1 and a two-file cJSON copy from git blob ids alone', async () => {
    const index = JSON.parse(await readFile(TEST_INDEX, 'utf8')) as FingerprintIndex;
    const zlib = index.libraries.find((l) => l.id === 'zlib')!;
    const v = zlib.releases.findIndex((r) => r.version === '1.3.1');
    const keys = Object.entries(zlib.hashes).filter(([, list]) => decodeReleaseList(list).includes(v)).map(([k]) => k);
    expect(keys.length).toBe(62);
    const cjson = index.libraries.find((l) => l.id === 'cjson')!;
    const cv = cjson.releases.findIndex((r) => r.version === '1.7.18');
    const ckeys = Object.entries(cjson.hashes).filter(([, list]) => decodeReleaseList(list).includes(cv)).map(([k]) => k).slice(0, 2);
    const tree: CodeTree = {
      list: async () => [
        ...keys.map((k, i) => ({ path: `third_party/zlib/f${String(i).padStart(2, '0')}.c`, size: 100, blobId: `${k}${'0'.repeat(24)}` })),
        ...ckeys.map((k, i) => ({ path: `src/vendor/cjson/c${i}.c`, size: 100, blobId: `${k}${'0'.repeat(24)}` })),
      ],
      read: async () => { throw new Error('must not read'); },
    };
    const r = await new CodeFingerprintSource({ index }).scan({ tenantId: 't' as never, targetId: 'x', tree, options: { enabled: true } });
    expect(r.matches.map((m) => [m.library, m.root, m.version, m.confidence])).toEqual([
      ['cjson', 'src/vendor/cjson/', '1.7.18', 1],
      ['zlib', 'third_party/zlib/', '1.3.1', 1],
    ]);
    expect(r.components.find((c) => c.asset.name === 'zlib')!.asset.cpe).toBe('cpe:2.3:a:zlib:zlib:1.3.1:-:*:*:*:*:*:*');
  });

  it('bundled production index loads, and its library ids and CPEs agree with VENDORED_RULES', async () => {
    const index = await loadFingerprintIndex(new Uint8Array(await readFile(BUNDLED_FINGERPRINT_INDEX_PATH)));
    expect(index.libraries.length).toBeGreaterThanOrEqual(18);
    for (const l of index.libraries) {
      const rule = VENDORED_RULES.find((r) => r.id === l.id);
      if (rule) expect(rule.cpes[0], l.id).toEqual(l.cpes[0]);
      expect(l.releases.length, l.id).toBeGreaterThan(5);
    }
    expect(new CompiledFingerprintIndex(index).size).toBeGreaterThan(50_000);
  });
});
