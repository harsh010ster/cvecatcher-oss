/**
 * WP-39 acceptance (hermetic): vendored C/C++ assets detected in real repos, matched by CPE against recorded NVD + OSV
 * GIT advisories with the real DefaultMatcher. Ground truth for node: a test scan of nodejs (17 true findings:
 * OpenSSL 4.1.0 x9, Mbed TLS 4.0.0 x7, SQLite 3.54.1 x1). Ground truth for php-src: NVD's own version-specific
 * virtualMatchString per detected (product, version), reviewed by hand (5 PCRE2 10.44 CVEs, fixed in 10.48).
 * Fixture provenance is recorded in each fixture's "source"/"recorded"/"pruned" fields.
 */
import { readFileSync } from 'node:fs';
import type { Advisory, AffectedRange, Asset, Logger, Sbom } from '@cvecatcher/contracts';
import { describe, expect, it } from 'vitest';
import { DefaultMatcher } from '../src/index.js';
import { DefaultCpeMatcher } from '../src/cpe.js';

interface Fixture { source: string; assets: Asset[]; advisories: [string, string, AffectedRange[]][] }
const load = (name: string): Fixture => JSON.parse(readFileSync(new URL(`./cpe-vendored-${name}.fixture.json`, import.meta.url), 'utf8')) as Fixture;

const silent: Logger = { debug() {}, info() {}, warn() {}, error() {}, child: () => silent };

function run(f: Fixture, opts: { aliases?: boolean; sources?: 'nvd' | 'osv' } = {}): string[] {
  const advisories: Advisory[] = f.advisories.map(([id, sources, affected]) => ({
    id, aliases: [], sources: sources.split('+') as Advisory['sources'], summary: id, published: '2026-11-28T00:00:00.000Z',
    modified: '2026-11-28T00:00:00.000Z', cvss: [], references: [],
    // NVD-mapped entries carry ECOSYSTEM ranges or a concrete CPE version; OSV GIT entries carry `versions` only
    affected: affected.filter((a) => !opts.sources || (opts.sources === 'osv') === (a.ranges.length === 0 && (a.versions?.length ?? 0) > 0 && a.cpe!.split(':')[5] === '*')),
  }));
  const sbom: Sbom = {
    id: 'sbom', tenantId: 't', targetId: 'repo', format: 'cyclonedx-1.6', generatedAt: '2026-11-28T00:00:00.000Z',
    generator: { name: 'vendored', version: '1' }, sourceRevision: 'x', components: f.assets,
  };
  const matcher = new DefaultMatcher({ logger: silent, ...(opts.aliases === false ? { cpe: new DefaultCpeMatcher({ aliases: [] }) } : {}) });
  return matcher.match(sbom, advisories).map((c) => `${c.asset.name}@${c.asset.version} ${c.advisoryId}`);
}

const NODE_TRUTH = [
  ...['CVE-2026-107494', 'CVE-2026-121482', 'CVE-2026-124709', 'CVE-2026-35190', 'CVE-2026-84785', 'CVE-2026-88822', 'CVE-2026-88823', 'CVE-2026-95691', 'CVE-2026-95692'].map((id) => `openssl@4.1.0 ${id}`),
  ...['CVE-2025-66442', 'CVE-2026-25833', 'CVE-2026-25834', 'CVE-2026-25835', 'CVE-2026-34873', 'CVE-2026-34874', 'CVE-2026-34877'].map((id) => `mbedtls@4.0.0 ${id}`),
  'sqlite@3.54.1 CVE-2026-119586',
].sort();

describe('vendored C/C++ CPE matching: nodejs/node deps/', () => {
  const f = load('node');
  it('the detector found the bundled libraries with the versions from their headers', () => {
    const v = Object.fromEntries(f.assets.filter((a) => a.versionStatus !== 'unresolved').map((a) => [`${a.name}:${a.location.manifestPath}`, a.version]));
    expect(v).toMatchObject({
      'openssl:deps/openssl/openssl/VERSION.dat': '4.1.0',
      'zlib:deps/zlib/zlib.h': '1.4',
      'zlib:deps/v8/third_party/zlib/zlib.h': '1.3.2.1',
      'libuv:deps/uv/include/uv/version.h': '1.52.1',
      'nghttp2:deps/nghttp2/lib/includes/nghttp2/nghttp2ver.h': '1.71.0',
      'ngtcp2:deps/ngtcp2/ngtcp2/lib/includes/ngtcp2/version.h': '1.26.0',
      'nghttp3:deps/ngtcp2/nghttp3/lib/includes/nghttp3/version.h': '1.19.0',
      'llhttp:deps/llhttp/include/llhttp.h': '9.4.4',
      'sqlite:deps/sqlite/sqlite3.h': '3.54.1',
      'c-ares:deps/cares/include/ares_version.h': '1.34.9',
      'icu:deps/icu-small/source/common/unicode/uvernum.h': '79.1',
      'v8:deps/v8/include/v8-version.h': '15.8.62.61',
      'brotli:deps/brotli/c/common/version.h': '1.2.1',
      'zstd:deps/zstd/lib/zstd.h': '1.6.0',
      'libffi:deps/libffi/configure.ac': '3.8.1',
      'uvwasi:deps/uvwasi/include/uvwasi.h': '0.0.23',
      'lief:deps/LIEF/include/LIEF/version.h': '1.0.0',
      'mbedtls:deps/LIEF/third-party/mbedtls/include/mbedtls/build_info.h': '4.0.0',
      'spdlog:deps/LIEF/third-party/spdlog/include/spdlog/version.h': '1.17.0',
      'ada:deps/ada/ada.h': '4.1.1',
      'simdjson:deps/simdjson/simdjson.h': '5.2.0',
      'simdutf:deps/v8/third_party/simdutf/simdutf.h': '7.7.0',
    });
  });
  it('NVD + OSV GIT: 17/17 true findings, 0 false positives', () => {
    expect(run(f).sort()).toEqual(NODE_TRUTH);
  });
  it('ablation: NVD alone finds 8/17 (OpenSSL 4.1.0 not analysed yet), OSV GIT alone 16/17; both are FP-free', () => {
    const nvd = run(f, { sources: 'nvd' }), osv = run(f, { sources: 'osv' });
    expect(nvd.filter((k) => NODE_TRUTH.includes(k))).toHaveLength(8);
    expect(nvd.every((k) => NODE_TRUTH.includes(k))).toBe(true);
    expect(osv.filter((k) => NODE_TRUTH.includes(k))).toHaveLength(16);
    expect(osv.every((k) => NODE_TRUTH.includes(k))).toBe(true);
  });
  it('ablation: NVD without vendor aliases loses the 6 Mbed TLS CVEs filed under trustedfirmware', () => {
    expect(run(f, { sources: 'nvd', aliases: false })).toEqual(['mbedtls@4.0.0 CVE-2025-66442', 'sqlite@3.54.1 CVE-2026-119586']);
  });
  it('is deterministic', () => {
    expect(run(f)).toEqual(run(load('node')));
  });
});

describe('vendored C/C++ CPE matching: php/php-src ext/*', () => {
  const f = load('php');
  it('detects the bundled libraries', () => {
    expect(f.assets.map((a) => `${a.name}@${a.version}`).sort()).toEqual(['lexbor@2.7.0', 'libgd@2.4.0', 'libmagic@5.48', 'pcre2@10.44', 'timelib@2026.03', 'uriparser@1.0.3']);
  });
  it('matches exactly the 5 PCRE2 10.44 CVEs NVD itself reports for that version', () => {
    expect(run(f).sort()).toEqual(['CVE-2026-89156', 'CVE-2026-89157', 'CVE-2026-89158', 'CVE-2026-89160', 'CVE-2026-89161'].map((id) => `pcre2@10.44 ${id}`));
  });
});
