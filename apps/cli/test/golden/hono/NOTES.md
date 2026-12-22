# hono: bun.lock (text) plus bun.lockb, deno.lock v2/v4, yarn v1 and package-lock v3

- **Upstream:** honojs/hono `v4.13.9` = `7c3b0df96dbf3e767968ff5afe4c0d999257b8ee`. This is the last release before hono moved to pnpm
  (`535ae55`, 2026-09-24). The D8 dogfood commit `v4.6.0` has no text `bun.lock` (only `bun.lockb` + `yarn.lock`), so
  it does not exercise the bun.lock reader.
- **Files:** `bun.lock` (root, one workspace), `benchmarks/routers/bun.lock`, `benchmarks/query-param/{bun.lockb,package-lock.json}`,
  `benchmarks/jsx/yarn.lock` (v1), `benchmarks/routers-deno/deno.lock` (**v2**), `runtime-tests/deno/deno.lock` (v4, jsr + npm).
- **Build:** README procedure, except that the manifest copy also took `bun.lockb` and `deno.json`. `build.mts`'s manifest
  regex skips both (reported in the WP-59 PR as an out-of-scope finding). No case.json: fixes and JVM resolution are off.

## Pinned result
1,341 components (npm 1,337, 4 `pkg:jsr` in the "not checked" gap), 246 findings.

## Ground truth: osv-scanner 2.7.1 (`scan source -r --all-packages`) on `repo/`
| Lockfile | Ours (name@version) | osv-scanner | Findings agreement |
|---|---|---|---|
| `bun.lock` | 1,012 | 1,012 (identical) | 173 rows: all matched |
| `benchmarks/routers/bun.lock` | 137 | 137 (identical) | all matched |
| `benchmarks/jsx/yarn.lock` | 62 | 62 (identical) | all matched |
| `benchmarks/query-param/package-lock.json` | 51 | 51 (identical) | all matched |
| `benchmarks/query-param/bun.lockb` | 35 | not read | 1 extra: `esbuild@0.17.14` GHSA-67mh-4wv8-2f99 |
| `benchmarks/routers-deno/deno.lock` (v2) | 38 | not read | 3 extra |
| `runtime-tests/deno/deno.lock` | 2 npm + 4 jsr | not read | 0 |

Compared per (lockfile, package, version, advisory), with aliases merged: **242/242 matched, 0 missed, 4 extra**. All 4 extras are true positives:
- **bun.lockb:** the binary lockfile is stale. Its 35 packages are a subset of the 51 in the `package-lock.json` next to it,
  and osv-scanner reports the same `esbuild@0.17.14` advisory on that package-lock.
- **deno.lock v2:** ground truth is the lockfile's `npm.packages` (38) converted to a CycloneDX SBOM, then `osv-scanner scan -L`.
  It gives exactly find-my-way@7.6.0 × {CVE-2024-45813, CVE-2026-47219} and path-to-regexp@6.2.1 × CVE-2024-45296. These are
  the 3 "extra, true positive" rows D8 reported from cdxgen.

## Fixed in WP-59
- **deno.lock v2 was read as empty, silently.** The npm graph sits under `npm.packages`, and the root's imports are
  `npm.specifiers`. The reader looked for v3+ keys only, so reader-first inventory lost the 3 findings above, which cdxgen
  had found (D8). Fixed in `packages/ecosystems/src/npm/lockfiles.ts` (`denoGraph`). Test: `test/npm/npm-golden-formats.test.ts`.

## Shadow run (GOLDEN_INVENTORY=readers)
Findings are identical. The 4 `jsr:` packages of `runtime-tests/deno/deno.lock` disappear without a gap, because only
cdxgen's `pkg:npm/%40jsr/…` purls produce the JSR gap. The deno reader deliberately does not declare jsr packages. This
should be fixed in `packages/inventory` (out of scope; see the WP-59 PR).

## Hand check (20 rows, every 12th row of `expected.json`)
Method: `apps/cli`'s rows were checked against the lockfiles with a separate script that does not use our readers:
- **direct/dev** from the importer's own declaration: bun.lock `workspaces[""]`, the yarn root `package.json`, or deno.lock v2 `npm.specifiers`;
- **transitive scope** from a separate BFS over bun.lock `packages`, from runtime vs dev roots.

All 20 agree:
- `hono@3.10.4` (jsx) is a direct runtime dependency; `esbuild@0.19.8` (jsx) is a direct dev dependency.
- `qs@6.13.0` (routers/bun.lock) is transitive runtime, via express.
- All 13 root `bun.lock` rows are transitive dev: hono's root workspace has only devDependencies.
- find-my-way is a v2 specifier, so it is direct.

Replay: about 3 s.

## Where it is declared

`test/golden/declared-in.test.ts`: `hono@3.10.4` (attributed to `benchmarks/jsx/yarn.lock`) is declared at `benchmarks/jsx/package.json` line 21. Direct dependencies without a line of their own that now name their declaring manifest and line (`AssetLocation.declaredIn`): npm 56 of 62. expected.json does not pin declaredIn or chains and is unchanged.
