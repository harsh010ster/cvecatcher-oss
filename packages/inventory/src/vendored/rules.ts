/**
 * Declarative rules for well-known C/C++ libraries that projects copy into their tree (deps/, third_party/, vendor/).
 * Each rule names the evidence file (a path SUFFIX, so the library root is the path minus the suffix), reads the
 * version from it, and lists the NVD CPE vendor/product and the upstream repository (for OSV GIT records).
 *
 * Pure data + pure extractors: no I/O. Versions come from the library's own version header (declared), never from a
 * directory fingerprint (a test scan of nodejs: 17 of osv-scanner's 32 GIT hits were fingerprint FPs).
 */

export interface CpeId {
  vendor: string;
  product: string;
}

export interface VendoredRule {
  /** Stable id, also the asset name (e.g. "openssl"). */
  id: string;
  /** Evidence path suffixes, e.g. "include/uv/version.h". Matched against "/"-separated repo-relative paths. */
  files: readonly string[];
  /** Reads the version from the evidence file content; null = not this library / no version. */
  extract(content: string, path: string): string | null;
  /** NVD CPE identity (first = primary). Empty when NVD has no CPE for the library. */
  cpes: readonly CpeId[];
  /**
   * Upstream repository URLs as OSV GIT records name them, primary first, e.g. "https://github.com/openssl/openssl".
   * OSV GIT queries are case-sensitive, so list every spelling the records use.
   */
  repos?: readonly string[];
  /** Release tag for a version (OSV GIT query); defaults to "v<version>". */
  tag?(version: string): string;
  /** Version for a release tag (OSV GIT `versions` entries); null = not a release tag of this library. */
  fromTag?(tag: string): string | null;
  /** Test-only library: assets get location.scope 'development'. */
  testOnly?: boolean;
  /** Optional extra path condition (e.g. the directory must look like this library). */
  pathOk?(path: string): boolean;
}

// ------------------------------------------------------------------ extract helpers
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** `#define NAME "value"` -> value. */
export function defineString(content: string, name: string): string | null {
  const m = new RegExp(`^[ \\t]*#[ \\t]*define[ \\t]+${escapeRe(name)}[ \\t]+"([^"\\n]*)"`, 'm').exec(content);
  return m ? m[1]!.trim() : null;
}

/** `#define NAME 123` -> "123" (decimal only, optional parentheses / U suffix). */
export function defineNumber(content: string, name: string): string | null {
  const m = new RegExp(`^[ \\t]*#[ \\t]*define[ \\t]+${escapeRe(name)}[ \\t]+\\(?[ \\t]*(\\d+)[uUlL]*[ \\t]*\\)?[ \\t]*(?:$|/[/*])`, 'm').exec(content);
  return m ? String(Number(m[1]!)) : null;
}

/** MAJOR.MINOR.PATCH from three numeric defines; null unless all are present. */
export function defineTriple(content: string, major: string, minor: string, patch?: string): string | null {
  const parts = [defineNumber(content, major), defineNumber(content, minor), ...(patch ? [defineNumber(content, patch)] : [])];
  return parts.every((p) => p !== null) ? parts.join('.') : null;
}

/** `AC_INIT([name], [1.2.3], ...)` -> "1.2.3" when the package name matches. */
export function acInitVersion(content: string, name: string): string | null {
  const m = /AC_INIT\(\s*\[?([^\],)]+)\]?\s*,\s*\[?([^\],)]+)\]?/.exec(content);
  if (!m || m[1]!.trim().toLowerCase() !== name.toLowerCase()) return null;
  const v = m[2]!.trim();
  return /^\d+(\.\d+)*[A-Za-z0-9.-]*$/.test(v) ? v : null;
}

/** CMake `project(name ... VERSION 1.2.3 ...)` -> "1.2.3" when the project name matches. */
export function cmakeProjectVersion(content: string, name: string): string | null {
  const m = /^\s*project\s*\(\s*([A-Za-z0-9_.+-]+)([^)]*)\)/im.exec(content);
  if (!m || m[1]!.toLowerCase() !== name.toLowerCase()) return null;
  const v = /\bVERSION\s+(\d+(?:\.\d+)*)/i.exec(m[2]!);
  return v ? v[1]! : null;
}

/** Accept only versions that start with a digit and contain no whitespace (protects against template placeholders). */
export function cleanVersion(v: string | null | undefined): string | null {
  if (!v) return null;
  const t = v.trim();
  return /^\d[0-9A-Za-z.+_-]*$/.test(t) ? t : null;
}

const stripPrefixes = (prefixes: readonly string[], sep?: RegExp) => (tag: string): string | null => {
  for (const p of prefixes) {
    if (!tag.startsWith(p)) continue;
    const rest = tag.slice(p.length);
    const v = sep ? rest.replace(sep, '.') : rest;
    return /^\d+(\.\d+)*([.-]?[A-Za-z0-9]+)*$/.test(v) ? v : null;
  }
  return null;
};
const vTag = stripPrefixes(['v']);
const anyOf = (...fns: ((t: string) => string | null)[]) => (t: string) => {
  for (const f of fns) { const v = f(t); if (v !== null) return v; }
  return null;
};

// ------------------------------------------------------------------ rules
export const VENDORED_RULES: readonly VendoredRule[] = [
  {
    id: 'openssl',
    files: ['VERSION.dat'],
    // OpenSSL >= 3: VERSION.dat with MAJOR=/MINOR=/PATCH= (and SHLIB_VERSION), at the root of the source tree
    extract: (c) => {
      const get = (k: string) => new RegExp(`^${k}=(\\d+)\\s*$`, 'm').exec(c)?.[1] ?? null;
      const [ma, mi, pa] = [get('MAJOR'), get('MINOR'), get('PATCH')];
      if (ma === null || mi === null || pa === null || !/^SHLIB_VERSION=/m.test(c)) return null;
      const pre = /^PRE_RELEASE_TAG=([A-Za-z0-9.]+)\s*$/m.exec(c)?.[1];
      return `${ma}.${mi}.${pa}${pre ? `-${pre}` : ''}`;
    },
    cpes: [{ vendor: 'openssl', product: 'openssl' }],
    repos: ['https://github.com/openssl/openssl'],
    tag: (v) => `openssl-${v}`,
    fromTag: anyOf(stripPrefixes(['openssl-']), stripPrefixes(['OpenSSL_'], /_/g)),
  },
  {
    id: 'openssl',
    files: ['include/openssl/opensslv.h'],
    // OpenSSL 0.9/1.x source trees: OPENSSL_VERSION_TEXT "OpenSSL 1.1.1w  11 Sep 2023". For >= 3 opensslv.h is
    // generated from opensslv.h.in, so a copy is a build artefact (node ships one per arch under
    // deps/openssl/config/archs/); the source tree is identified by VERSION.dat instead.
    extract: (c) => {
      const v = cleanVersion(/OPENSSL_VERSION_TEXT\s+"OpenSSL\s+([0-9][0-9a-z.]*)[\s"]/.exec(c)?.[1]);
      return v && /^(0|1)\./.test(v) ? v : null;
    },
    cpes: [{ vendor: 'openssl', product: 'openssl' }],
    repos: ['https://github.com/openssl/openssl'],
    tag: (v) => (v.startsWith('1.') || v.startsWith('0.') ? `OpenSSL_${v.replace(/\./g, '_')}` : `openssl-${v}`),
    fromTag: anyOf(stripPrefixes(['openssl-']), stripPrefixes(['OpenSSL_'], /_/g)),
  },
  {
    id: 'zlib',
    files: ['zlib.h'],
    // "1.3.1", Chromium's fork "1.4" / "1.3.0.1-motley" (the suffix names the fork, not a pre-release)
    extract: (c) => cleanVersion(defineString(c, 'ZLIB_VERSION')?.replace(/-motley.*$/, '')),
    cpes: [{ vendor: 'zlib', product: 'zlib' }],
    repos: ['https://github.com/madler/zlib'],
    fromTag: vTag,
  },
  {
    id: 'libuv',
    files: ['include/uv/version.h'],
    extract: (c) => {
      const v = defineTriple(c, 'UV_VERSION_MAJOR', 'UV_VERSION_MINOR', 'UV_VERSION_PATCH');
      const suffix = defineString(c, 'UV_VERSION_SUFFIX');
      return v && (suffix ? `${v}-${suffix}` : v);
    },
    cpes: [{ vendor: 'libuv', product: 'libuv' }],
    repos: ['https://github.com/libuv/libuv'],
    fromTag: vTag,
  },
  {
    id: 'nghttp2',
    files: ['nghttp2/nghttp2ver.h'],
    extract: (c) => cleanVersion(defineString(c, 'NGHTTP2_VERSION')),
    cpes: [{ vendor: 'nghttp2', product: 'nghttp2' }],
    repos: ['https://github.com/nghttp2/nghttp2'],
    fromTag: vTag,
  },
  {
    id: 'ngtcp2',
    files: ['ngtcp2/version.h'],
    extract: (c) => cleanVersion(defineString(c, 'NGTCP2_VERSION')),
    cpes: [], // not in NVD (dogfood): GHSA / OSV GIT only
    repos: ['https://github.com/ngtcp2/ngtcp2'],
    fromTag: vTag,
  },
  {
    id: 'nghttp3',
    files: ['nghttp3/version.h'],
    extract: (c) => cleanVersion(defineString(c, 'NGHTTP3_VERSION')),
    cpes: [],
    repos: ['https://github.com/ngtcp2/nghttp3'],
    fromTag: vTag,
  },
  {
    id: 'llhttp',
    files: ['include/llhttp.h', 'llhttp.h'],
    extract: (c) => defineTriple(c, 'LLHTTP_VERSION_MAJOR', 'LLHTTP_VERSION_MINOR', 'LLHTTP_VERSION_PATCH'),
    cpes: [{ vendor: 'llhttp', product: 'llhttp' }],
    repos: ['https://github.com/nodejs/llhttp'],
    fromTag: vTag,
  },
  {
    id: 'sqlite',
    files: ['sqlite3.h'],
    extract: (c) => cleanVersion(defineString(c, 'SQLITE_VERSION')),
    cpes: [{ vendor: 'sqlite', product: 'sqlite' }],
    repos: ['https://github.com/sqlite/sqlite'],
    tag: (v) => `version-${v}`,
    fromTag: stripPrefixes(['version-']),
  },
  {
    id: 'c-ares',
    files: ['include/ares_version.h', 'ares_version.h'],
    extract: (c) => cleanVersion(defineString(c, 'ARES_VERSION_STR')),
    cpes: [{ vendor: 'c-ares', product: 'c-ares' }],
    repos: ['https://github.com/c-ares/c-ares'],
    fromTag: anyOf(vTag, stripPrefixes(['cares-'], /_/g)),
  },
  {
    id: 'icu',
    files: ['common/unicode/uvernum.h', 'unicode/uvernum.h'],
    extract: (c) => cleanVersion(defineString(c, 'U_ICU_VERSION')),
    cpes: [{ vendor: 'icu-project', product: 'international_components_for_unicode' }],
    repos: ['https://github.com/unicode-org/icu'],
    tag: (v) => `release-${v.replace(/\./g, '-')}`,
    fromTag: stripPrefixes(['release-'], /-/g),
  },
  {
    id: 'v8',
    files: ['include/v8-version.h'],
    extract: (c) => {
      const v = defineTriple(c, 'V8_MAJOR_VERSION', 'V8_MINOR_VERSION', 'V8_BUILD_NUMBER');
      const patch = defineNumber(c, 'V8_PATCH_LEVEL');
      return v && `${v}.${patch ?? '0'}`;
    },
    // NVD's google:v8 entries are not maintained per version (2011 records with criteria "v8:*" and no range would
    // match every V8 ever; V8 bugs are filed under google:chrome). No CPE: reported as a coverage gap instead.
    cpes: [],
    repos: ['https://github.com/v8/v8'],
    tag: (v) => v,
    fromTag: (t) => (/^\d+\.\d+\.\d+\.\d+$/.test(t) ? t : null),
  },
  {
    id: 'brotli',
    files: ['c/common/version.h'],
    extract: (c) => defineTriple(c, 'BROTLI_VERSION_MAJOR', 'BROTLI_VERSION_MINOR', 'BROTLI_VERSION_PATCH'),
    cpes: [{ vendor: 'google', product: 'brotli' }],
    repos: ['https://github.com/google/brotli'],
    fromTag: vTag,
  },
  {
    id: 'zstd',
    files: ['lib/zstd.h', 'zstd.h'],
    extract: (c) => defineTriple(c, 'ZSTD_VERSION_MAJOR', 'ZSTD_VERSION_MINOR', 'ZSTD_VERSION_RELEASE'),
    cpes: [{ vendor: 'facebook', product: 'zstandard' }],
    repos: ['https://github.com/facebook/zstd'],
    fromTag: vTag,
  },
  {
    id: 'libffi',
    files: ['configure.ac'],
    extract: (c) => acInitVersion(c, 'libffi'),
    cpes: [{ vendor: 'libffi_project', product: 'libffi' }],
    repos: ['https://github.com/libffi/libffi'],
    fromTag: vTag,
  },
  {
    id: 'uvwasi',
    files: ['include/uvwasi.h'],
    extract: (c) => defineTriple(c, 'UVWASI_VERSION_MAJOR', 'UVWASI_VERSION_MINOR', 'UVWASI_VERSION_PATCH'),
    cpes: [],
    repos: ['https://github.com/nodejs/uvwasi'],
    fromTag: vTag,
  },
  {
    id: 'lief',
    files: ['include/LIEF/version.h'],
    extract: (c) => defineTriple(c, 'LIEF_VERSION_MAJOR', 'LIEF_VERSION_MINOR', 'LIEF_VERSION_PATCH'),
    cpes: [{ vendor: 'lief-project', product: 'lief' }],
    repos: ['https://github.com/lief-project/LIEF'],
    tag: (v) => v,
    fromTag: anyOf(vTag, (t) => (/^\d+\.\d+\.\d+$/.test(t) ? t : null)),
  },
  {
    id: 'mbedtls',
    // 3.x/4.x: build_info.h; 2.x: version.h
    files: ['include/mbedtls/build_info.h', 'include/mbedtls/version.h'],
    extract: (c) => cleanVersion(defineString(c, 'MBEDTLS_VERSION_STRING')),
    cpes: [{ vendor: 'arm', product: 'mbed_tls' }, { vendor: 'trustedfirmware', product: 'mbed_tls' }],
    // OSV GIT records name the repo with different capitalizations (queries are case-sensitive)
    repos: ['https://github.com/Mbed-TLS/mbedtls', 'https://github.com/mbed-tls/mbedtls', 'https://github.com/ARMmbed/mbedtls'],
    tag: (v) => `mbedtls-${v}`,
    fromTag: anyOf(stripPrefixes(['mbedtls-']), vTag),
  },
  {
    id: 'spdlog',
    files: ['include/spdlog/version.h'],
    extract: (c) => defineTriple(c, 'SPDLOG_VER_MAJOR', 'SPDLOG_VER_MINOR', 'SPDLOG_VER_PATCH'),
    cpes: [{ vendor: 'gabime', product: 'spdlog' }],
    repos: ['https://github.com/gabime/spdlog'],
    fromTag: vTag,
  },
  {
    id: 'ada',
    files: ['ada.h', 'include/ada/ada_version.h'],
    extract: (c) => cleanVersion(defineString(c, 'ADA_VERSION')),
    cpes: [],
    repos: ['https://github.com/ada-url/ada'],
    fromTag: vTag,
  },
  {
    id: 'simdjson',
    files: ['simdjson.h', 'include/simdjson/simdjson_version.h'],
    extract: (c) => cleanVersion(defineString(c, 'SIMDJSON_VERSION')),
    cpes: [],
    repos: ['https://github.com/simdjson/simdjson'],
    fromTag: vTag,
  },
  {
    id: 'simdutf',
    files: ['simdutf.h', 'include/simdutf/simdutf_version.h'],
    extract: (c) => cleanVersion(defineString(c, 'SIMDUTF_VERSION')),
    cpes: [],
    repos: ['https://github.com/simdutf/simdutf'],
    fromTag: vTag,
  },
  {
    id: 'curl',
    files: ['include/curl/curlver.h'],
    extract: (c) => cleanVersion(defineString(c, 'LIBCURL_VERSION')?.replace(/-DEV$/, '')),
    cpes: [{ vendor: 'haxx', product: 'curl' }, { vendor: 'haxx', product: 'libcurl' }],
    repos: ['https://github.com/curl/curl'],
    tag: (v) => `curl-${v.replace(/\./g, '_')}`,
    fromTag: stripPrefixes(['curl-'], /_/g),
  },
  {
    id: 'expat',
    files: ['lib/expat.h', 'expat.h'],
    extract: (c) => defineTriple(c, 'XML_MAJOR_VERSION', 'XML_MINOR_VERSION', 'XML_MICRO_VERSION'),
    cpes: [{ vendor: 'libexpat_project', product: 'libexpat' }],
    repos: ['https://github.com/libexpat/libexpat'],
    tag: (v) => `R_${v.replace(/\./g, '_')}`,
    fromTag: stripPrefixes(['R_'], /_/g),
  },
  {
    id: 'libpng',
    files: ['png.h'],
    extract: (c) => cleanVersion(defineString(c, 'PNG_LIBPNG_VER_STRING')),
    cpes: [{ vendor: 'libpng', product: 'libpng' }],
    repos: ['https://github.com/pnggroup/libpng'],
    fromTag: vTag,
  },
  {
    id: 'libxml2',
    files: ['include/libxml/xmlversion.h'],
    extract: (c) => cleanVersion(defineString(c, 'LIBXML_DOTTED_VERSION')),
    cpes: [{ vendor: 'xmlsoft', product: 'libxml2' }],
    repos: ['https://gitlab.gnome.org/GNOME/libxml2'],
    fromTag: vTag,
  },
  {
    id: 'pcre2',
    files: ['src/pcre2.h.generic', 'src/pcre2.h', 'pcre2.h'],
    extract: (c) => defineTriple(c, 'PCRE2_MAJOR', 'PCRE2_MINOR'),
    cpes: [{ vendor: 'pcre', product: 'pcre2' }],
    repos: ['https://github.com/PCRE2Project/pcre2'],
    tag: (v) => `pcre2-${v}`,
    fromTag: stripPrefixes(['pcre2-']),
  },
  {
    id: 'lz4',
    files: ['lib/lz4.h'],
    extract: (c) => defineTriple(c, 'LZ4_VERSION_MAJOR', 'LZ4_VERSION_MINOR', 'LZ4_VERSION_RELEASE'),
    cpes: [{ vendor: 'lz4_project', product: 'lz4' }],
    repos: ['https://github.com/lz4/lz4'],
    fromTag: vTag,
  },
  {
    id: 'xz',
    files: ['src/liblzma/api/lzma/version.h'],
    extract: (c) => defineTriple(c, 'LZMA_VERSION_MAJOR', 'LZMA_VERSION_MINOR', 'LZMA_VERSION_PATCH'),
    cpes: [{ vendor: 'tukaani', product: 'xz' }],
    repos: ['https://github.com/tukaani-project/xz'],
    fromTag: vTag,
  },
  {
    id: 'bzip2',
    files: ['bzlib_private.h'],
    extract: (c) => cleanVersion(defineString(c, 'BZ_VERSION')?.split(',')[0]),
    cpes: [{ vendor: 'bzip', product: 'bzip2' }],
    repos: ['https://gitlab.com/bzip2/bzip2'],
    fromTag: vTag,
  },
  {
    id: 'libjpeg-turbo',
    files: ['CMakeLists.txt'],
    extract: (c) => cmakeProjectVersion(c, 'libjpeg-turbo'),
    cpes: [{ vendor: 'libjpeg-turbo', product: 'libjpeg-turbo' }],
    repos: ['https://github.com/libjpeg-turbo/libjpeg-turbo'],
    tag: (v) => v,
    fromTag: (t) => (/^\d+\.\d+\.\d+$/.test(t) ? t : null),
  },
  {
    id: 'libwebp',
    files: ['configure.ac'],
    extract: (c) => acInitVersion(c, 'libwebp'),
    cpes: [{ vendor: 'webmproject', product: 'libwebp' }],
    repos: ['https://chromium.googlesource.com/webm/libwebp'],
    fromTag: vTag,
  },
  {
    id: 'freetype',
    files: ['include/freetype/freetype.h'],
    extract: (c) => defineTriple(c, 'FREETYPE_MAJOR', 'FREETYPE_MINOR', 'FREETYPE_PATCH'),
    cpes: [{ vendor: 'freetype', product: 'freetype' }],
    repos: ['https://gitlab.freedesktop.org/freetype/freetype'],
    tag: (v) => `VER-${v.replace(/\./g, '-')}`,
    fromTag: stripPrefixes(['VER-'], /-/g),
  },
  {
    id: 'harfbuzz',
    files: ['src/hb-version.h'],
    extract: (c) => cleanVersion(defineString(c, 'HB_VERSION_STRING')),
    cpes: [{ vendor: 'harfbuzz_project', product: 'harfbuzz' }],
    repos: ['https://github.com/harfbuzz/harfbuzz'],
    tag: (v) => v,
    fromTag: (t) => (/^\d+\.\d+\.\d+$/.test(t) ? t : null),
  },
  {
    id: 'libssh2',
    files: ['include/libssh2.h'],
    extract: (c) => cleanVersion(defineString(c, 'LIBSSH2_VERSION')),
    cpes: [{ vendor: 'libssh2', product: 'libssh2' }],
    repos: ['https://github.com/libssh2/libssh2'],
    tag: (v) => `libssh2-${v}`,
    fromTag: stripPrefixes(['libssh2-']),
  },
  {
    id: 'wolfssl',
    files: ['wolfssl/version.h'],
    extract: (c) => cleanVersion(defineString(c, 'LIBWOLFSSL_VERSION_STRING')),
    cpes: [{ vendor: 'wolfssl', product: 'wolfssl' }],
    repos: ['https://github.com/wolfSSL/wolfssl'],
    tag: (v) => `v${v}-stable`,
    fromTag: (t) => /^v(\d+\.\d+\.\d+)-stable$/.exec(t)?.[1] ?? null,
  },
  {
    id: 'jansson',
    files: ['src/jansson.h'],
    extract: (c) => cleanVersion(defineString(c, 'JANSSON_VERSION')),
    cpes: [{ vendor: 'jansson_project', product: 'jansson' }],
    repos: ['https://github.com/akheron/jansson'],
    fromTag: vTag,
  },
  {
    id: 'libgd',
    files: ['src/gd.h', 'gd.h'],
    extract: (c) => cleanVersion(defineString(c, 'GD_VERSION_STRING')) ?? defineTriple(c, 'GD_MAJOR_VERSION', 'GD_MINOR_VERSION', 'GD_RELEASE_VERSION'),
    cpes: [{ vendor: 'libgd', product: 'libgd' }],
    repos: ['https://github.com/libgd/libgd'],
    tag: (v) => `gd-${v}`,
    fromTag: stripPrefixes(['gd-']),
  },
  {
    id: 'libmagic',
    files: ['src/magic.h.in', 'magic.h'],
    // MAGIC_VERSION 548 -> file 5.48
    extract: (c) => {
      const n = defineNumber(c, 'MAGIC_VERSION');
      return n && /^\d{3,}$/.test(n) ? `${n.slice(0, -2)}.${n.slice(-2)}` : null;
    },
    cpes: [{ vendor: 'file_project', product: 'file' }],
    repos: ['https://github.com/file/file'],
    tag: (v) => `FILE${v.replace(/\./g, '_')}`,
    fromTag: stripPrefixes(['FILE'], /_/g),
  },
  {
    id: 'uriparser',
    files: ['include/uriparser/UriBase.h'],
    extract: (c) => defineTriple(c, 'URI_VER_MAJOR', 'URI_VER_MINOR', 'URI_VER_RELEASE'),
    cpes: [{ vendor: 'uriparser_project', product: 'uriparser' }],
    repos: ['https://github.com/uriparser/uriparser'],
    tag: (v) => `uriparser-${v}`,
    fromTag: stripPrefixes(['uriparser-']),
  },
  {
    id: 'lexbor',
    files: ['lexbor/core/base.h'],
    extract: (c) => defineTriple(c, 'LEXBOR_VERSION_MAJOR', 'LEXBOR_VERSION_MINOR', 'LEXBOR_VERSION_PATCH'),
    cpes: [{ vendor: 'lexbor', product: 'lexbor' }],
    repos: ['https://github.com/lexbor/lexbor'],
    fromTag: vTag,
  },
  {
    id: 'timelib',
    files: ['timelib.h'],
    extract: (c) => cleanVersion(defineString(c, 'TIMELIB_ASCII_VERSION')),
    cpes: [],
    repos: ['https://github.com/derickr/timelib'],
    fromTag: vTag,
  },
  {
    // WP-60 (golden obs-studio): librtmp, the library half of rtmpdump, is usually copied as a patched fork
    // (plugins/obs-outputs/librtmp). `#define RTMP_LIB_VERSION 0x020300 /* 2.3 */` -> "2.3". NVD's rtmpdump CVEs list
    // exactly 2.4, so a fork labelled 2.3 is listed with its CPE but not matched by version (see the case NOTES.md).
    id: 'rtmpdump',
    files: ['librtmp/rtmp.h'],
    extract: (c) => {
      const m = /^[ \t]*#[ \t]*define[ \t]+RTMP_LIB_VERSION[ \t]+0x([0-9a-fA-F]{6})\b/m.exec(c);
      if (!m) return null;
      const [maj, min, patch] = [0, 2, 4].map((i) => parseInt(m[1]!.slice(i, i + 2), 16));
      return patch ? `${maj}.${min}.${patch}` : `${maj}.${min}`;
    },
    cpes: [{ vendor: 'rtmpdump_project', product: 'rtmpdump' }],
    repos: ['https://git.ffmpeg.org/rtmpdump'],
    fromTag: vTag,
  },
  {
    id: 'googletest',
    files: ['googletest/include/gtest/gtest.h'],
    extract: () => null, // no version header; recognised for scope only (via README.chromium / CMake below)
    cpes: [],
    testOnly: true,
  },
];

/** Upstream repo URL in canonical form for comparisons: lowercase host+path, no scheme, no ".git", no trailing "/". */
export function canonicalRepoUrl(url: string): string {
  return url.trim().toLowerCase().replace(/^git\+/, '').replace(/^[a-z]+:\/\//, '').replace(/^git@([^:]+):/, '$1/')
    .replace(/\/+$/, '').replace(/\.git$/, '');
}

/** Rules indexed by canonical upstream repo URL. */
export function rulesByRepo(rules: readonly VendoredRule[] = VENDORED_RULES): Map<string, VendoredRule> {
  const out = new Map<string, VendoredRule>();
  for (const r of rules) for (const repo of r.repos ?? []) if (!out.has(canonicalRepoUrl(repo))) out.set(canonicalRepoUrl(repo), r);
  return out;
}

/** Library ids treated as test-only (scope development) even when found through a generic reader. */
export const TEST_ONLY_NAMES: ReadonlySet<string> = new Set(['googletest', 'gtest', 'googlemock', 'gmock', 'catch2', 'doctest', 'munit', 'unity', 'cmocka', 'benchmark']);
