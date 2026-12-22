# Test fingerprint index

`test-index.json`: zlib (11 releases, 1.2.8 .. 1.4) and cJSON (31 releases, 1.5.0 .. 1.7.19), built from the upstream
git trees by `tools/fingerprint-index/build.mjs --only zlib,cjson`. Hashes only (git blob ids truncated to 16 hex),
no source code. Used by `packages/inventory/test/vendored/fingerprint.test.ts`.
