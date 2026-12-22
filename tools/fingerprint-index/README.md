# fingerprint-index

Builds the source fingerprint index the vendored C/C++ detector uses
(`packages/inventory/src/vendored/fingerprint.ts`, format `cvecatcher-fingerprints/1`).

```sh
node tools/fingerprint-index/build.mjs --clones /tmp/fp-clones --clone \
  --out packages/inventory/src/vendored/data/fingerprints.json.gz --generated-at 2026-12-02T00:00:00Z
# test index
node tools/fingerprint-index/build.mjs --clones /tmp/fp-clones --only zlib,cjson \
  --out packages/testkit/fingerprints/test-index.json --generated-at 2026-12-02T00:00:00Z
```

- `--clone` makes a bare `git clone --filter=blob:none` per library (commits and trees only, 434 MB for all 18,
  FFmpeg and OpenSSL being most of it). The build then runs `git ls-tree -r` per release tag: no file content is
  downloaded, and no `-l` (sizes would make git fetch every blob). Full build: 8 s once cloned.
- `libraries.mjs` lists the libraries: clone, OSV repo URL, CPEs (equal to `VENDORED_RULES` where a rule exists, checked
  by `packages/inventory/test/vendored/fingerprint.test.ts`), tag -> version mapping, oldest version.
- Adding a library: add an entry, rebuild, commit the index. Refresh: rebuild (new tags appear automatically).
