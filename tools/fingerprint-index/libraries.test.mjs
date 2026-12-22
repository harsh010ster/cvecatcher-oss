import { test } from 'node:test';
import assert from 'node:assert/strict';
import { LIBRARIES, cmpVersions } from './libraries.mjs';

const lib = (id) => LIBRARIES.find((l) => l.id === id);

test('tag -> version mappings', () => {
  assert.equal(lib('openssl').tags('openssl-3.0.13'), '3.0.13');
  assert.equal(lib('openssl').tags('openssl-4.1.0'), '4.1.0');
  assert.equal(lib('openssl').tags('OpenSSL_1_1_1w'), '1.1.1w');
  assert.equal(lib('openssl').tags('openssl-3.0.0-alpha1'), null);
  assert.equal(lib('curl').tags('curl-8_5_0'), '8.5.0');
  assert.equal(lib('expat').tags('R_2_6_2'), '2.6.2');
  assert.equal(lib('freetype').tags('VER-2-13-3'), '2.13.3');
  assert.equal(lib('ffmpeg').tags('n8.1.2'), '8.1.2');
  assert.equal(lib('ffmpeg').tags('n8.1-dev'), null);
  assert.equal(lib('c-ares').tags('cares-1_19_1'), '1.19.1');
  assert.equal(lib('mbedtls').tags('mbedtls-2.28.8'), '2.28.8');
});

test('version order and unique ids', () => {
  assert.ok(cmpVersions('1.2.10', '1.2.9') > 0);
  assert.ok(cmpVersions('1.1.1w', '1.1.1a') > 0);
  assert.equal(new Set(LIBRARIES.map((l) => l.id)).size, LIBRARIES.length);
});
