// Libraries in the source fingerprint index. `id` and `cpes` equal the VENDORED_RULES entry when one exists
// (packages/inventory/test/vendored/fingerprint-index.test.ts checks it), so header and fingerprint detections merge.
// `tags` maps a release tag to a version (null = not a release: rc/beta/pre-releases are skipped), `min` is the oldest
// version indexed. `clone` is the GitHub repo the tool clones (blobless); `repo` the URL OSV GIT records use.

const cmpVersions = (a, b) => {
  const pa = a.split(/[.-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : x));
  const pb = b.split(/[.-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : x));
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? -1, y = pb[i] ?? -1;
    if (x === y) continue;
    if (typeof x === 'number' && typeof y === 'number') return x - y;
    return String(x) < String(y) ? -1 : 1;
  }
  return 0;
};
export { cmpVersions };

const re = (rx, fmt = (m) => m[1]) => (tag) => { const m = rx.exec(tag); return m ? fmt(m) : null; };

export const LIBRARIES = [
  { id: 'zlib', clone: 'madler/zlib', repo: 'https://github.com/madler/zlib', cpes: [{ vendor: 'zlib', product: 'zlib' }], tags: re(/^v(\d+\.\d+(?:\.\d+)*)$/), min: '1.2.8' },
  {
    id: 'openssl', clone: 'openssl/openssl', repo: 'https://github.com/openssl/openssl', cpes: [{ vendor: 'openssl', product: 'openssl' }],
    tags: (t) => re(/^openssl-([3-9]\.\d+\.\d+)$/)(t) ?? re(/^OpenSSL_(1)_(\d)_(\d)([a-z]{0,2})$/, (m) => `${m[1]}.${m[2]}.${m[3]}${m[4]}`)(t),
    min: '1.0.2',
  },
  { id: 'libpng', clone: 'pnggroup/libpng', repo: 'https://github.com/pnggroup/libpng', cpes: [{ vendor: 'libpng', product: 'libpng' }], tags: re(/^v(1\.6\.\d+)$/), min: '1.6.20' },
  { id: 'curl', clone: 'curl/curl', repo: 'https://github.com/curl/curl', cpes: [{ vendor: 'haxx', product: 'curl' }, { vendor: 'haxx', product: 'libcurl' }], tags: re(/^curl-(\d+)_(\d+)_(\d+)$/, (m) => `${m[1]}.${m[2]}.${m[3]}`), min: '7.60.0' },
  { id: 'expat', clone: 'libexpat/libexpat', repo: 'https://github.com/libexpat/libexpat', cpes: [{ vendor: 'libexpat_project', product: 'libexpat' }], tags: re(/^R_(2)_(\d+)_(\d+)$/, (m) => `${m[1]}.${m[2]}.${m[3]}`), min: '2.2.0' },
  { id: 'libxml2', clone: 'GNOME/libxml2', repo: 'https://gitlab.gnome.org/GNOME/libxml2', cpes: [{ vendor: 'xmlsoft', product: 'libxml2' }], tags: re(/^v(2\.\d+\.\d+)$/), min: '2.9.0' },
  { id: 'freetype', clone: 'freetype/freetype', repo: 'https://gitlab.freedesktop.org/freetype/freetype', cpes: [{ vendor: 'freetype', product: 'freetype' }], tags: re(/^VER-(2)-(\d+)-(\d+)(?:-(\d+))?$/, (m) => `${m[1]}.${m[2]}.${m[3]}${m[4] ? `.${m[4]}` : ''}`), min: '2.8.0' },
  { id: 'libjpeg-turbo', clone: 'libjpeg-turbo/libjpeg-turbo', repo: 'https://github.com/libjpeg-turbo/libjpeg-turbo', cpes: [{ vendor: 'libjpeg-turbo', product: 'libjpeg-turbo' }], tags: re(/^(\d+\.\d+\.\d+)$/), min: '2.0.0' },
  { id: 'ffmpeg', clone: 'FFmpeg/FFmpeg', repo: 'https://github.com/FFmpeg/FFmpeg', cpes: [{ vendor: 'ffmpeg', product: 'ffmpeg' }], tags: re(/^n(\d+\.\d+(?:\.\d+)?)$/), min: '4.4' },
  { id: 'mbedtls', clone: 'Mbed-TLS/mbedtls', repo: 'https://github.com/Mbed-TLS/mbedtls', cpes: [{ vendor: 'arm', product: 'mbed_tls' }, { vendor: 'trustedfirmware', product: 'mbed_tls' }], tags: (t) => re(/^v(\d+\.\d+\.\d+)$/)(t) ?? re(/^mbedtls-(\d+\.\d+\.\d+)$/)(t), min: '2.16.0' },
  { id: 'pcre2', clone: 'PCRE2Project/pcre2', repo: 'https://github.com/PCRE2Project/pcre2', cpes: [{ vendor: 'pcre', product: 'pcre2' }], tags: re(/^pcre2-(10\.\d+)$/), min: '10.30' },
  { id: 'lz4', clone: 'lz4/lz4', repo: 'https://github.com/lz4/lz4', cpes: [{ vendor: 'lz4_project', product: 'lz4' }], tags: re(/^v(1\.\d+\.\d+)$/), min: '1.8.0' },
  { id: 'zstd', clone: 'facebook/zstd', repo: 'https://github.com/facebook/zstd', cpes: [{ vendor: 'facebook', product: 'zstandard' }], tags: re(/^v(1\.\d+\.\d+)$/), min: '1.3.0' },
  { id: 'brotli', clone: 'google/brotli', repo: 'https://github.com/google/brotli', cpes: [{ vendor: 'google', product: 'brotli' }], tags: re(/^v(1\.\d+\.\d+)$/), min: '1.0.0' },
  { id: 'c-ares', clone: 'c-ares/c-ares', repo: 'https://github.com/c-ares/c-ares', cpes: [{ vendor: 'c-ares', product: 'c-ares' }], tags: (t) => re(/^cares-(1)_(\d+)_(\d+)$/, (m) => `${m[1]}.${m[2]}.${m[3]}`)(t) ?? re(/^v(1\.\d+\.\d+)$/)(t), min: '1.15.0' },
  { id: 'nghttp2', clone: 'nghttp2/nghttp2', repo: 'https://github.com/nghttp2/nghttp2', cpes: [{ vendor: 'nghttp2', product: 'nghttp2' }], tags: re(/^v(1\.\d+\.\d+)$/), min: '1.30.0' },
  { id: 'libuv', clone: 'libuv/libuv', repo: 'https://github.com/libuv/libuv', cpes: [{ vendor: 'libuv', product: 'libuv' }], tags: re(/^v(1\.\d+\.\d+)$/), min: '1.20.0' },
  { id: 'cjson', clone: 'DaveGamble/cJSON', repo: 'https://github.com/DaveGamble/cJSON', cpes: [{ vendor: 'cjson_project', product: 'cjson' }], tags: re(/^v(1\.\d+\.\d+)$/), min: '1.5.0' },
];
