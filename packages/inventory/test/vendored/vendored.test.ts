import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Asset, Sbom } from '@cvecatcher/contracts';
import { RecordedHttpClient, ScriptedCommandRunner } from '@cvecatcher/platform-core';
import { describe, expect, it } from 'vitest';
import {
  canonicalRepoUrl, cpeIdFromString, detectLibraries, fetchOsvGitRecords, FsVendoredLibrarySource, mergeVendoredIntoSbom,
  osvGitAffectedToCpe, osvQueriesFor, parseChromiumReadme, parseGitlinks, parseGitmodules, unidentifiedVendorDirs,
  VENDORED_RULES, vendoredAsset, vendoredCpe, vendoredPurl, versionFromTag, type DetectedLibrary, type OsvGitRecord, type VendoredFs,
} from '../../src/vendored/index.js';

const FIXTURES = fileURLToPath(new URL('./fixtures/', import.meta.url));
const NODE_MINI = `${FIXTURES}node-mini`;
const osvRecord = (id: string): OsvGitRecord => JSON.parse(readFileSync(`${FIXTURES}osv-${id}.json`, 'utf8')) as OsvGitRecord;
const rule = (id: string) => VENDORED_RULES.find((r) => r.id === id)!;
const detect1 = (path: string, content: string) => detectLibraries([{ path, content }]).map((l) => `${l.name}@${l.version}`);

describe('version header rules (one snippet per library, as written upstream)', () => {
  const cases: [string, string, string][] = [
    ['deps/openssl/openssl/VERSION.dat', 'MAJOR=4\nMINOR=1\nPATCH=0\nPRE_RELEASE_TAG=\nBUILD_METADATA=\nSHLIB_VERSION=4\n', 'openssl@4.1.0'],
    ['third_party/openssl/VERSION.dat', 'MAJOR=3\nMINOR=6\nPATCH=0\nPRE_RELEASE_TAG=alpha1\nSHLIB_VERSION=3\n', 'openssl@3.6.0-alpha1'],
    ['vendor/openssl/include/openssl/opensslv.h', '# define OPENSSL_VERSION_TEXT    "OpenSSL 1.1.1w  11 Sep 2023"\n', 'openssl@1.1.1w'],
    ['deps/zlib/zlib.h', '#define ZLIB_VERSION "1.3.1"\n#define ZLIB_VERNUM 0x1310\n', 'zlib@1.3.1'],
    ['deps/uv/include/uv/version.h', '#define UV_VERSION_MAJOR 1\n#define UV_VERSION_MINOR 52\n#define UV_VERSION_PATCH 1\n#define UV_VERSION_SUFFIX ""\n', 'libuv@1.52.1'],
    ['deps/nghttp2/lib/includes/nghttp2/nghttp2ver.h', '#define NGHTTP2_VERSION "1.71.0"\n', 'nghttp2@1.71.0'],
    ['deps/ngtcp2/nghttp3/lib/includes/nghttp3/version.h', '#define NGHTTP3_VERSION "1.19.0"\n', 'nghttp3@1.19.0'],
    ['deps/llhttp/include/llhttp.h', '#define LLHTTP_VERSION_MAJOR 9\n#define LLHTTP_VERSION_MINOR 4\n#define LLHTTP_VERSION_PATCH 4\n', 'llhttp@9.4.4'],
    ['deps/sqlite/sqlite3.h', '#define SQLITE_VERSION        "3.54.1"\n', 'sqlite@3.54.1'],
    ['deps/cares/include/ares_version.h', '#define ARES_VERSION_STR "1.34.9"\n', 'c-ares@1.34.9'],
    ['deps/icu-small/source/common/unicode/uvernum.h', '#define U_ICU_VERSION "79.1"\n', 'icu@79.1'],
    ['deps/v8/include/v8-version.h', '#define V8_MAJOR_VERSION 15\n#define V8_MINOR_VERSION 8\n#define V8_BUILD_NUMBER 62\n#define V8_PATCH_LEVEL 61\n', 'v8@15.8.62.61'],
    ['deps/brotli/c/common/version.h', '#define BROTLI_VERSION_MAJOR 1\n#define BROTLI_VERSION_MINOR 2\n#define BROTLI_VERSION_PATCH 1\n', 'brotli@1.2.1'],
    ['deps/zstd/lib/zstd.h', '#define ZSTD_VERSION_MAJOR    1\n#define ZSTD_VERSION_MINOR    6\n#define ZSTD_VERSION_RELEASE  0\n', 'zstd@1.6.0'],
    ['deps/libffi/configure.ac', 'AC_INIT([libffi],[3.8.1],[http://github.com/libffi/libffi/issues])\n', 'libffi@3.8.1'],
    ['deps/uvwasi/include/uvwasi.h', '#define UVWASI_VERSION_MAJOR 0\n#define UVWASI_VERSION_MINOR 0\n#define UVWASI_VERSION_PATCH 23\n', 'uvwasi@0.0.23'],
    ['deps/LIEF/include/LIEF/version.h', '#define LIEF_VERSION "1.0.0-"\n#define LIEF_VERSION_MAJOR 1\n#define LIEF_VERSION_MINOR 0\n#define LIEF_VERSION_PATCH 0\n', 'lief@1.0.0'],
    ['x/mbedtls/include/mbedtls/build_info.h', '#define MBEDTLS_VERSION_STRING         "4.0.0"\n', 'mbedtls@4.0.0'],
    ['x/mbedtls/include/mbedtls/version.h', '#define MBEDTLS_VERSION_STRING         "2.28.9"\n', 'mbedtls@2.28.9'],
    ['x/spdlog/include/spdlog/version.h', '#define SPDLOG_VER_MAJOR 1\n#define SPDLOG_VER_MINOR 17\n#define SPDLOG_VER_PATCH 0\n', 'spdlog@1.17.0'],
    ['deps/ada/ada.h', '/* auto-generated */\n#define ADA_VERSION "4.1.1"\n', 'ada@4.1.1'],
    ['deps/simdjson/simdjson.h', '#define SIMDJSON_VERSION "5.2.0"\n', 'simdjson@5.2.0'],
    ['x/simdutf/simdutf.h', '#define SIMDUTF_VERSION "7.7.0"\n', 'simdutf@7.7.0'],
    ['third_party/curl/include/curl/curlver.h', '#define LIBCURL_VERSION "8.11.1"\n', 'curl@8.11.1'],
    ['third_party/expat/lib/expat.h', '#define XML_MAJOR_VERSION 2\n#define XML_MINOR_VERSION 6\n#define XML_MICRO_VERSION 4\n', 'expat@2.6.4'],
    ['third_party/libpng/png.h', '#define PNG_LIBPNG_VER_STRING "1.6.44"\n', 'libpng@1.6.44'],
    ['third_party/libxml2/include/libxml/xmlversion.h', '#define LIBXML_DOTTED_VERSION "2.13.5"\n', 'libxml2@2.13.5'],
    ['ext/pcre/pcre2lib/pcre2.h', '#define PCRE2_MAJOR           10\n#define PCRE2_MINOR           44\n', 'pcre2@10.44'],
    ['third_party/lz4/lib/lz4.h', '#define LZ4_VERSION_MAJOR    1\n#define LZ4_VERSION_MINOR   10\n#define LZ4_VERSION_RELEASE  0\n', 'lz4@1.10.0'],
    ['third_party/xz/src/liblzma/api/lzma/version.h', '#define LZMA_VERSION_MAJOR 5\n#define LZMA_VERSION_MINOR 6\n#define LZMA_VERSION_PATCH 3\n', 'xz@5.6.3'],
    ['third_party/bzip2/bzlib_private.h', '#define BZ_VERSION  "1.0.8, 13-Jul-2019"\n', 'bzip2@1.0.8'],
    ['third_party/libjpeg-turbo/CMakeLists.txt', 'project(libjpeg-turbo C)\n', ''],
    ['third_party/libjpeg-turbo/CMakeLists.txt', 'project(libjpeg-turbo LANGUAGES C VERSION 3.0.4)\n', 'libjpeg-turbo@3.0.4'],
    ['third_party/libwebp/configure.ac', 'AC_INIT([libwebp], [1.4.0],\n', 'libwebp@1.4.0'],
    ['third_party/freetype/include/freetype/freetype.h', '#define FREETYPE_MAJOR  2\n#define FREETYPE_MINOR  13\n#define FREETYPE_PATCH  3\n', 'freetype@2.13.3'],
    ['third_party/harfbuzz/src/hb-version.h', '#define HB_VERSION_STRING "10.1.0"\n', 'harfbuzz@10.1.0'],
    ['third_party/libssh2/include/libssh2.h', '#define LIBSSH2_VERSION "1.11.1"\n', 'libssh2@1.11.1'],
    ['third_party/wolfssl/wolfssl/version.h', '#define LIBWOLFSSL_VERSION_STRING "5.7.4"\n', 'wolfssl@5.7.4'],
    ['third_party/jansson/src/jansson.h', '#define JANSSON_VERSION "2.14"\n', 'jansson@2.14'],
    ['ext/gd/libgd/gd.h', '#define GD_MAJOR_VERSION 2\n#define GD_MINOR_VERSION 4\n#define GD_RELEASE_VERSION 0\n#define GD_VERSION_STRING "2.4.0"\n', 'libgd@2.4.0'],
    ['ext/fileinfo/libmagic/magic.h', '#define MAGIC_VERSION\t\t548\t/* This implementation */\n', 'libmagic@5.48'],
    ['ext/uri/uriparser/include/uriparser/UriBase.h', '#  define URI_VER_MAJOR 1\n#  define URI_VER_MINOR 0\n#  define URI_VER_RELEASE 3\n', 'uriparser@1.0.3'],
    ['ext/lexbor/lexbor/core/base.h', '#define LEXBOR_VERSION_MAJOR 2\n#define LEXBOR_VERSION_MINOR 7\n#define LEXBOR_VERSION_PATCH 0\n', 'lexbor@2.7.0'],
    ['ext/date/lib/timelib.h', '#define TIMELIB_ASCII_VERSION "2026.03"\n', 'timelib@2026.03'],
  ];
  it.each(cases)('%s', (path, content, want) => {
    expect(detect1(path, content)).toEqual(want ? [want] : []);
  });

  it('rejects look-alikes: a VERSION.dat that is not OpenSSL, generated OpenSSL 3+ opensslv.h, placeholders, other AC_INIT', () => {
    expect(detect1('a/VERSION.dat', 'MAJOR=1\nMINOR=2\nPATCH=3\n')).toEqual([]);
    expect(detect1('deps/openssl/config/archs/linux-x86_64/asm/include/openssl/opensslv.h', '# define OPENSSL_VERSION_TEXT "OpenSSL 4.1.0 23 Oct 2026"\n')).toEqual([]);
    expect(detect1('a/zlib.h', '#define ZLIB_VERSION "@VERSION@"\n')).toEqual([]);
    expect(detect1('a/configure.ac', 'AC_INIT([otherlib],[1.0])\n')).toEqual([]);
    expect(detect1('a/notzlib.h', '#define ZLIB_VERSION "1.3.1"\n')).toEqual([]);
  });

  it('Chromium fork suffix is stripped, the rest of the version is kept', () => {
    expect(detect1('deps/v8/third_party/zlib/zlib.h', '#define ZLIB_VERSION "1.3.2.1-motley"\n')).toEqual(['zlib@1.3.2.1']);
  });

  it('one detection per file and rule, even when two suffixes of the rule match', () => {
    const libs = detectLibraries([{ path: 'deps/cares/include/ares_version.h', content: '#define ARES_VERSION_STR "1.34.9"\n' }]);
    expect(libs.map((l) => l.root)).toEqual(['deps/cares/']);
  });

  it('tag <-> version per rule', () => {
    expect(versionFromTag(rule('openssl'), 'openssl-4.1.0')).toBe('4.1.0');
    expect(versionFromTag(rule('openssl'), 'OpenSSL_1_1_1w')).toBe('1.1.1w');
    expect(versionFromTag(rule('mbedtls'), 'mbedtls-4.0.0')).toBe('4.0.0');
    expect(versionFromTag(rule('mbedtls'), 'polarssl-1.3.9')).toBeNull();
    expect(versionFromTag(rule('icu'), 'release-79-1')).toBe('79.1');
    expect(versionFromTag(rule('curl'), 'curl-8_11_1')).toBe('8.11.1');
    expect(versionFromTag(rule('sqlite'), 'version-3.54.1')).toBe('3.54.1');
    expect(versionFromTag(rule('zlib'), 'v1.3.2')).toBe('1.3.2');
  });
});

describe('README.chromium and .gitmodules', () => {
  it('parses the header fields and stops at Description', () => {
    const r = parseChromiumReadme('Name: zlib\nURL: https://github.com/madler/zlib\nVersion: 1.4\nRevision: 99623ef7097352da7993ba614161fd6a311e046e\nCPEPrefix: cpe:/a:zlib:zlib:1.4\n\nDescription:\nVersion: 9\n');
    expect(r).toEqual({ name: 'zlib', url: 'https://github.com/madler/zlib', version: '1.4', revision: '99623ef7097352da7993ba614161fd6a311e046e', cpePrefix: 'cpe:/a:zlib:zlib:1.4' });
  });
  it('CPEPrefix in both bindings; "unknown" is no CPE', () => {
    expect(cpeIdFromString('cpe:/a:minizip_project:minizip')).toEqual({ id: { vendor: 'minizip_project', product: 'minizip' } });
    expect(cpeIdFromString('cpe:2.3:a:zlib:zlib:1.4:*:*:*:*:*:*:*')).toEqual({ id: { vendor: 'zlib', product: 'zlib' }, version: '1.4' });
    expect(cpeIdFromString('unknown')).toBeNull();
  });
  it('the header version wins over README.chromium (Chromium zlib says 1.3.2, zlib.h says 1.3.2.1-motley)', () => {
    const libs = detectLibraries([
      { path: 'deps/v8/third_party/zlib/README.chromium', content: 'Name: zlib\nURL: https://github.com/madler/zlib\nVersion: 1.3.2\nRevision: 09a1572aa624e5ddb6c075dc013880de70b1b9b9\nCPEPrefix: cpe:/a:zlib:zlib:1.3.2\n' },
      { path: 'deps/v8/third_party/zlib/zlib.h', content: '#define ZLIB_VERSION "1.3.2.1-motley"\n' },
    ]);
    expect(libs).toHaveLength(1);
    expect(libs[0]).toMatchObject({ name: 'zlib', version: '1.3.2.1', revision: '09a1572aa624e5ddb6c075dc013880de70b1b9b9', extraEvidence: ['deps/v8/third_party/zlib/README.chromium'] });
  });
  it('.gitmodules (nested) and gitlinks', () => {
    expect(parseGitmodules('deps/x/.gitmodules', '[submodule "a"]\n\tpath = third_party/a\n\turl = https://github.com/o/a.git\n[core]\n\tpath = nope\n')).toEqual([
      { path: 'deps/x/third_party/a', url: 'https://github.com/o/a.git', declaredIn: 'deps/x/.gitmodules' },
    ]);
    const sha = 'a'.repeat(40);
    expect([...parseGitlinks(`160000 ${sha} 0\tdeps/x/third_party/a\n100644 ${'b'.repeat(40)} 0\tREADME\n`)]).toEqual([['deps/x/third_party/a', sha]]);
  });
});

describe('FsVendoredLibrarySource on a node-like tree (fixtures/node-mini)', () => {
  const sha = 'c'.repeat(40);
  const runner = new ScriptedCommandRunner({
    'git ls-files -s -- deps/ngtcp2/munit deps/ngtcp2/vendor/libuv': { stdout: `160000 ${sha} 0\tdeps/ngtcp2/vendor/libuv\n` },
  });
  const scan = () => new FsVendoredLibrarySource({ runner }).scan({ root: NODE_MINI, tenantId: 't1', targetId: 'repo-1' });

  it('identifies each bundled library with the version from its header', async () => {
    const res = await scan();
    expect(res.assets.map((a) => `${a.name}@${a.version} ${a.location.manifestPath}${a.location.scope ? ` (${a.location.scope})` : ''}${a.versionStatus ? ` [${a.versionStatus}]` : ''}`)).toEqual([
      'lief@1.0.0 deps/LIEF/include/LIEF/version.h',
      'mbedtls@4.0.0 deps/LIEF/third-party/mbedtls/include/mbedtls/build_info.h',
      'c-ares@1.34.9 deps/cares/include/ares_version.h',
      'googletest@1.17.0 deps/googletest/README.chromium (development)',
      'icu@79.1 deps/icu-small/source/common/unicode/uvernum.h',
      'libffi@3.8.1 deps/libffi/configure.ac',
      'llhttp@9.4.4 deps/llhttp/include/llhttp.h',
      'nghttp2@1.71.0 deps/nghttp2/lib/includes/nghttp2/nghttp2ver.h',
      'ngtcp2@1.26.0 deps/ngtcp2/ngtcp2/lib/includes/ngtcp2/version.h',
      'openssl@4.1.0 deps/openssl/openssl/VERSION.dat',
      'sqlite@3.54.1 deps/sqlite/sqlite3.h',
      'libuv@1.52.1 deps/uv/include/uv/version.h',
      'v8@15.8.62.61 deps/v8/include/v8-version.h',
      'abseil-cpp@f55358c60f517763307c09ae57c3eadb6d23985e deps/v8/third_party/abseil-cpp/README.chromium [unresolved]',
      'zlib@1.3.2.1 deps/v8/third_party/zlib/zlib.h',
      'zlib@1.4 deps/zlib/zlib.h',
      'zlib@1.2.11 tools/test/fixtures/zlib-old/zlib.h (development)',
    ]);
  });

  it('emits canonical CPEs (update NA for releases), purls and stable ids', async () => {
    const res = await scan();
    const ossl = res.assets.find((a) => a.name === 'openssl')!;
    expect(ossl).toMatchObject({
      kind: 'package', ecosystem: 'generic', vendor: 'openssl', product: 'openssl',
      cpe: 'cpe:2.3:a:openssl:openssl:4.1.0:-:*:*:*:*:*:*', purl: 'pkg:github/openssl/openssl@4.1.0',
      location: { targetId: 'repo-1', manifestPath: 'deps/openssl/openssl/VERSION.dat', direct: true },
    });
    expect(res.assets.find((a) => a.name === 'mbedtls')!.cpe).toBe('cpe:2.3:a:arm:mbed_tls:4.0.0:-:*:*:*:*:*:*');
    expect(res.assets.find((a) => a.name === 'ngtcp2')!.cpe).toBeUndefined();
    expect(new Set(res.assets.map((a) => a.id)).size).toBe(res.assets.length);
  });

  it('reports what it could not identify, and submodules with their commit', async () => {
    const res = await scan();
    expect(res.coverageGaps).toEqual([
      'vendored: abseil-cpp at deps/v8/third_party/abseil-cpp/ has no version (revision f55358c60f51); not matched by version',
      'vendored: deps/mystery/ contains C/C++ code that was not identified (no known version header)',
      'vendored: git submodule deps/ngtcp2/munit (https://github.com/ngtcp2/munit) not inventoried: not checked out',
      `vendored: git submodule deps/ngtcp2/vendor/libuv (https://github.com/libuv/libuv.git @ ${sha.slice(0, 12)}) not inventoried: not checked out (upstream of libuv; match by commit with OSV GIT)`,
      'vendored: ngtcp2 1.26.0 at deps/ngtcp2/ngtcp2/lib/includes/ has no CPE in NVD; only OSV GIT / GHSA can cover it',
      'vendored: v8 15.8.62.61 at deps/v8/ has no CPE in NVD; only OSV GIT / GHSA can cover it',
    ]);
    expect(res.submodules.map((s) => [s.path, s.commit ?? null, s.checkedOut])).toEqual([
      ['deps/ngtcp2/munit', null, false],
      ['deps/ngtcp2/vendor/libuv', sha, false],
    ]);
  });

  it('honours the exclude predicate', async () => {
    const res = await new FsVendoredLibrarySource().scan({ root: NODE_MINI, tenantId: 't1', targetId: 'repo-1', excluded: (p) => p.startsWith('deps/v8/') || p.startsWith('tools/') });
    expect(res.assets.some((a) => a.location.manifestPath?.startsWith('deps/v8/'))).toBe(false);
    expect(res.assets.some((a) => a.location.manifestPath?.startsWith('tools/'))).toBe(false);
  });

  it('is byte-identical across runs and independent of listing order', async () => {
    const a = await scan();
    const files = new Map<string, string>([
      ['deps/zlib/zlib.h', '#define ZLIB_VERSION "1.4"\n'],
      ['deps/sqlite/sqlite3.h', '#define SQLITE_VERSION "3.54.1"\n'],
    ]);
    const fake = (order: string[]): VendoredFs => ({ listFiles: async () => order, readFile: async (p) => files.get(p)!, size: async () => 10 });
    const s1 = await new FsVendoredLibrarySource({ fs: () => fake(['deps/zlib/zlib.h', 'deps/sqlite/sqlite3.h']) }).scan({ root: '/x', tenantId: 't', targetId: 'r' });
    const s2 = await new FsVendoredLibrarySource({ fs: () => fake(['deps/sqlite/sqlite3.h', 'deps/zlib/zlib.h']) }).scan({ root: '/x', tenantId: 't', targetId: 'r' });
    expect(JSON.stringify(s1)).toBe(JSON.stringify(s2));
    expect(JSON.stringify(a)).toBe(JSON.stringify(await scan()));
  });

  it('skips files above the size limit and says so', async () => {
    const fs: VendoredFs = { listFiles: async () => ['deps/sqlite/sqlite3.h'], readFile: async () => '#define SQLITE_VERSION "3.54.1"\n', size: async () => 999 };
    const res = await new FsVendoredLibrarySource({ fs: () => fs, maxFileBytes: 100 }).scan({ root: '/x', tenantId: 't', targetId: 'r' });
    expect(res.assets).toEqual([]);
    expect(res.coverageGaps).toEqual([
      'vendored: deps/sqlite/ contains C/C++ code that was not identified (no known version header)',
      'vendored: deps/sqlite/sqlite3.h not read (larger than 100 bytes)',
    ]);
  });
});

describe('asset helpers', () => {
  const lib = (over: Partial<DetectedLibrary>): DetectedLibrary => ({
    name: 'x', version: '1.0', cpes: [], repos: [], root: 'deps/x/', evidence: 'deps/x/x.h', extraEvidence: [], how: 'header', testOnly: false, ...over,
  });
  it('vendoredCpe: NA update only for plain releases; quoting', () => {
    expect(vendoredCpe('openssl', 'openssl', '3.6.0-alpha1')).toBe('cpe:2.3:a:openssl:openssl:3.6.0-alpha1:*:*:*:*:*:*:*');
    expect(vendoredCpe('openssl', 'openssl', '1.1.1w')).toBe('cpe:2.3:a:openssl:openssl:1.1.1w:-:*:*:*:*:*:*');
    expect(vendoredCpe('a', 'b', '1.0+x')).toBe('cpe:2.3:a:a:b:1.0\\+x:*:*:*:*:*:*:*');
  });
  it('vendoredPurl: github upstream, else generic', () => {
    expect(vendoredPurl(lib({ repos: ['https://github.com/Mbed-TLS/mbedtls'], version: '4.0.0' }))).toBe('pkg:github/mbed-tls/mbedtls@4.0.0');
    expect(vendoredPurl(lib({ repos: ['https://gitlab.com/bzip2/bzip2'] }))).toBe('pkg:generic/x@1.0');
    expect(vendoredPurl(lib({ version: null, revision: 'abcdef1' }))).toBe('pkg:generic/x@abcdef1');
  });
  it('vendoredAsset: development scope under test paths', () => {
    expect(vendoredAsset(lib({ root: 'test/fixtures/x/' }), 't', 'r').location.scope).toBe('development');
    expect(vendoredAsset(lib({}), 't', 'r').location.scope).toBeUndefined();
  });
  it('unidentifiedVendorDirs: nested containers, covered dirs and test-only libraries', () => {
    expect(unidentifiedVendorDirs(
      ['deps/a/a.c', 'deps/b/x/b.h', 'deps/v8/third_party/c/c.cc', 'deps/googletest/g.cc', 'deps/js/index.js', 'src/main.c', 'test/deps/x/x.c'],
      [lib({ root: 'deps/b/x/' })],
    )).toEqual(['deps/a/', 'deps/v8/', 'deps/v8/third_party/c/']);
  });
  it('canonicalRepoUrl', () => {
    expect(canonicalRepoUrl('https://github.com/Mbed-TLS/mbedtls.git/')).toBe('github.com/mbed-tls/mbedtls');
    expect(canonicalRepoUrl('git@github.com:openssl/openssl.git')).toBe('github.com/openssl/openssl');
  });
});

describe('mergeVendoredIntoSbom (integration point for CdxgenRepoSource)', () => {
  const asset = (id: string, over: Partial<Asset>): Asset => ({ id, tenantId: 't', kind: 'package', name: 'x', version: '1', location: { targetId: 'r', direct: true }, ...over });
  const sbom: Sbom = {
    id: 's', tenantId: 't', targetId: 'r', format: 'cyclonedx-1.6', generatedAt: '2026-11-28T00:00:00.000Z', generator: { name: 'cdxgen', version: '12' },
    sourceRevision: 'abc', coverageGaps: ['z-gap'],
    components: [
      asset('c', { purl: 'pkg:generic/llhttp@9.4.4', name: 'llhttp', version: '9.4.4' }),
      asset('a', { purl: 'pkg:npm/left-pad@1.0.0', ecosystem: 'npm', name: 'left-pad' }),
    ],
  };
  it("replaces cdxgen's pkg:generic guess, keeps everything else, merges gaps sorted", () => {
    const v = asset('b', { purl: 'pkg:github/nodejs/llhttp@9.4.4', cpe: 'cpe:2.3:a:llhttp:llhttp:9.4.4:-:*:*:*:*:*:*', name: 'llhttp', version: '9.4.4', ecosystem: 'generic' });
    const out = mergeVendoredIntoSbom(sbom, { assets: [v], coverageGaps: ['a-gap'] });
    expect(out.components.map((c) => c.id)).toEqual(['a', 'b']);
    expect(out.coverageGaps).toEqual(['a-gap', 'z-gap']);
    expect(mergeVendoredIntoSbom(out, { assets: [v], coverageGaps: [] }).components.map((c) => c.id)).toEqual(['a', 'b']);
  });
});

describe('OSV GIT advisories -> CPE ranges (recorded OSV records)', () => {
  it('OpenSSL CVE record: GIT repo + tags -> openssl:openssl CPE with release versions', () => {
    const rec = osvRecord('CVE-2026-107494');
    const out = osvGitAffectedToCpe(rec.affected, { origin: rec.id });
    expect(out).toHaveLength(1);
    expect(out[0]!.cpe).toBe('cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*');
    expect(out[0]!.ranges).toEqual([]);
    expect(out[0]!.origin).toBe('CVE-2026-107494');
    expect(out[0]!.versions).toContain('4.1.0');
    expect(out[0]!.versions).toContain('3.5.9');
    expect(out[0]!.versions).not.toContain('4.1.1');
  });
  it('an entry spanning mbedtls + tf-psa-crypto only trusts mbedtls-* tags (tf-psa-crypto "v1.0.0" is not Mbed TLS 1.0.0)', () => {
    const out = osvGitAffectedToCpe(osvRecord('CVE-2025-66442').affected);
    expect(out.map((r) => r.cpe)).toEqual(['cpe:2.3:a:arm:mbed_tls:*:*:*:*:*:*:*:*', 'cpe:2.3:a:trustedfirmware:mbed_tls:*:*:*:*:*:*:*:*']);
    expect(out[0]!.versions).toContain('4.0.0');
    expect(out[0]!.versions).not.toContain('1.0.0');
    expect(out[0]!.versions!.every((v) => /^2\.|^4\./.test(v))).toBe(true);
  });
  it('ignores package records, unknown repos and empty version lists', () => {
    expect(osvGitAffectedToCpe([
      { package: { ecosystem: 'npm', name: 'x' }, versions: ['1.0.0'] },
      { ranges: [{ type: 'GIT', repo: 'https://github.com/unknown/lib' }], versions: ['v1.0.0'] },
      { ranges: [{ type: 'GIT', repo: 'https://github.com/openssl/openssl' }], versions: [] },
      { ranges: [{ type: 'GIT', repo: 'https://github.com/ngtcp2/ngtcp2' }], versions: ['v1.0.0'] }, // no CPE
    ])).toEqual([]);
  });

  it('queries by release tag for every repo spelling, by commit only when no version is known', () => {
    const libs = detectLibraries([
      { path: 'deps/openssl/openssl/VERSION.dat', content: 'MAJOR=4\nMINOR=1\nPATCH=0\nSHLIB_VERSION=4\n' },
      { path: 'x/mbedtls/include/mbedtls/build_info.h', content: '#define MBEDTLS_VERSION_STRING "4.0.0"\n' },
      { path: 'deps/v8/third_party/abseil-cpp/README.chromium', content: 'Name: Abseil\nVersion: N/A\nRevision: f55358c60f517763307c09ae57c3eadb6d23985e\n' },
    ]);
    expect(osvQueriesFor(libs)).toEqual([
      { commit: 'f55358c60f517763307c09ae57c3eadb6d23985e' },
      { package: { name: 'https://github.com/ARMmbed/mbedtls', ecosystem: 'GIT' }, version: 'mbedtls-4.0.0' },
      { package: { name: 'https://github.com/Mbed-TLS/mbedtls', ecosystem: 'GIT' }, version: 'mbedtls-4.0.0' },
      { package: { name: 'https://github.com/mbed-tls/mbedtls', ecosystem: 'GIT' }, version: 'mbedtls-4.0.0' },
      { package: { name: 'https://github.com/openssl/openssl', ecosystem: 'GIT' }, version: 'openssl-4.1.0' },
    ]);
  });

  it('fetchOsvGitRecords: one querybatch POST, then one GET per distinct id (RecordedHttpClient)', async () => {
    const http = new RecordedHttpClient({
      'POST https://api.osv.dev/v1/querybatch': { body: { results: [{ vulns: [{ id: 'CVE-2026-107494' }] }, { vulns: [{ id: 'CVE-2025-66442' }, { id: 'CVE-2026-107494' }] }, {}] } },
      'GET https://api.osv.dev/v1/vulns/CVE-2025-66442': { body: osvRecord('CVE-2025-66442') },
      'GET https://api.osv.dev/v1/vulns/CVE-2026-107494': { body: osvRecord('CVE-2026-107494') },
    });
    const recs = await fetchOsvGitRecords([{ commit: 'a'.repeat(40) }, { commit: 'b'.repeat(40) }, { commit: 'c'.repeat(40) }], { http });
    expect(recs.map((r) => r.id)).toEqual(['CVE-2025-66442', 'CVE-2026-107494']);
    expect(http.requests).toEqual([
      'POST https://api.osv.dev/v1/querybatch',
      'GET https://api.osv.dev/v1/vulns/CVE-2025-66442',
      'GET https://api.osv.dev/v1/vulns/CVE-2026-107494',
    ]);
    expect(await fetchOsvGitRecords([], { http })).toEqual([]);
  });
  it('fetchOsvGitRecords surfaces HTTP errors', async () => {
    const http = new RecordedHttpClient({ 'POST https://api.osv.dev/v1/querybatch': { status: 503, body: '' } });
    await expect(fetchOsvGitRecords([{ commit: 'a'.repeat(40) }], { http })).rejects.toThrow('HTTP 503');
  });
});
