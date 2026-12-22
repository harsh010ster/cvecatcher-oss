# deno-fresh: deno.lock v5 with workspace members

- **Upstream:** denoland/fresh `86d6cdeb331a719cf8b1c85bf5e43c8ffa889b3b`. This is the D8 commit (a test scan of deno-fresh).
- **Files:**
  - `deno.lock` v5, with 808 npm entries (218 peer-suffixed), 48 jsr packages and 6 workspace members;
  - the root and member `deno.json` files. `build.mts` skips `deno.json`, so it was copied by hand with the same procedure;
    the deno reader attributes member imports to `<member>/deno.json`.

## Pinned result
874 components: npm 826, plus 48 `pkg:jsr` that are named in the "not checked" coverage gap.

109 rows:
- 79 on `deno.lock`;
- 30 direct rows on the member that imports the package: `packages/plugin-vite` 16, `www` 10, `plugin-tailwindcss-v3` 4.

## Ground truth
osv-scanner 2.7.1 has no deno.lock extractor ("No package sources found"). As in D8 (method "GT-lock"), the lockfile's
`npm` section (808 entries, Deno peer suffix stripped) was converted to a CycloneDX SBOM, then `osv-scanner scan -L` was run on it.

| | Ours | Ground truth |
|---|---|---|
| (package, version, advisory group) | 79 | 79 |
| matched / missed / extra | **79 / 0 / 0** | |
| D8 (before WP-43) | 68 / 11 missed / 0 | |

The 11 D8 misses were vite@7.3.1 ×10 and @babel/plugin-transform-modules-systemjs ×1. They came from peer-suffixed
versions such as `7.3.1_@types+node@…`, which WP-43's `stripDenoPeerSuffix` now handles.

The D8 direct-flag bug (4) is fixed too:
- `qs@6.14.0` and `@babel/core@7.28.5` are direct on `packages/plugin-vite/deno.json`.
- `rollup@4.55.1` (a root import) is direct runtime and no longer devOnly.

## Shadow run (GOLDEN_INVENTORY=readers)
Findings are identical. The 48 jsr packages vanish with no coverage gap, because only cdxgen's `pkg:npm/%40jsr/…` purls
produce that gap. This is a coverage-honesty regression for a move to readers-only. It belongs in `packages/inventory`,
not the deno reader: jsr has no OSV ecosystem, so the reader cannot declare it as npm. See the WP-59 PR, "Out-of-scope findings".

## Hand check (20 rows, every 5th row)
Method: deno.lock's own `workspace.dependencies`, `workspace.members.<dir>.dependencies` and `specifiers` were read
with a separate script; the member `deno.json` `imports` were read directly. All 20 agree:
- `rollup`, `vite`: direct root imports (`npm:rollup@^4.55.1`, `npm:vite@^7.3.1`).
- `postcss@8.5.6` on `plugin-tailwindcss-v3/deno.json`, and `qs`/`vite` on `plugin-vite/deno.json`: each is in that member's `imports`.
- `@babel/core` and `qs`: transitive on `deno.lock`, because other packages pull them in too; direct on the member.
- The other 13 rows are imported by no importer, so they are transitive. They have runtime scope, because deno.lock has no dev concept.

Replay: about 2 s.

## Test fixtures skipped by default
One new coverage line, nothing else changes: `Skipped 2 dependency files in test fixtures ...`
(`packages/plugin-vite/tests/fixtures/island_global_name/deno.json`, `.../test_files_exclusion/deno.json`: Vite plugin
test projects). They contributed no packages, so components (874), findings (109) and coverage are unchanged.
