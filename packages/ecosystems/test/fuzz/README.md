# Reader fuzz suite

Our manifest and lockfile readers are the only inventory source for most ecosystems, and they read untrusted files
from customer repositories. This suite checks that a hostile file can only ever become a named coverage gap.

## Properties

For every adapter entry point (`parseManifest`, `parseLockfile`, `parseManifestWithFiles`, `coverageGaps`; see
`targets.ts`) on every seed and mutation (`harness.ts`):

1. **No crash.** It returns, or throws a named parse error (`ManifestParseError`, `CargoManifestError`,
   `GemfileLockParseError`, ...). A `TypeError`, `RangeError` (stack overflow, invalid string length),
   `ReferenceError`, bare `Error`/`SyntaxError` or a thrown non-Error is a finding.
2. **Time budget.** 1.5 s + 1 ms per kB of input per call (`FUZZ_BUDGET_SCALE` stretches it on slow machines).
   The owned readers also have a growth check: 4x the entries must cost less than 10x the time (linear, not quadratic).
3. **Stays in the checkout.** Every `ManifestFiles.read`/`listDirs` request is recorded; a path that is absolute,
   starts with `~` or a drive letter, or normalises to `../...` is a finding.
4. **Deterministic and well-formed.** Two runs give byte-identical JSON (or the same error); declarations have
   `name`, `constraint`, `direct`, `manifestPath`.

`packages/inventory/test/fuzz` checks the same end to end: `reconcileSbom` + `manifestCensus` with every reader
wired in (readers-only) on a fuzzed checkout never throw, stay in budget, are deterministic, report every unreadable
file as a path-free coverage gap, and never let a byte from outside the checkout into the SBOM (symlinks and
traversal values point at a sibling directory whose manifests declare a canary package).

## Seeds and mutations

Seeds are the real files under `packages/ecosystems/test/**/fixtures` and `apps/cli/test/golden/*/repo`, plus a few
inline seeds for formats without fixtures (`corpus.ts`). A file is a seed for a target when the unmutated file parses
to at least one declaration, so new fixtures join automatically. Sibling files of the same fixture directory or
golden repo are served through `ManifestFiles`, and a quarter of the cases mutate a sibling instead of the file.

Mutations (`mutators.ts`): truncation, bit flips, invalid UTF-8 / lone surrogates, BOM, CRLF and lone CR,
duplicated / deleted / swapped lines (duplicate and missing keys), token splices (`__proto__`, `1e400`, `<<: *a`,
`[[package]]`, ...), chunk copies, NUL bytes, path traversal values, and the heavy ones: 10^5-deep nesting,
10^5 repeated entries and 1 MB strings. `generators.ts` adds format-aware worst cases for Cargo, Composer, Bundler
and Mix (10^5 crates with shared dependencies, 10^5 dependents of one package, 10^5 platforms of one gem, ...).

Everything is driven by a vendored seeded PRNG (`prng.ts`, mulberry32): no new dependency, and a case is reproducible
from `FUZZ_SEED` and its case seed, which every finding prints.

## Running

- CI (`pnpm --filter @cvecatcher/ecosystems test`): a dozen mutations per seed, seeds cut to 24 kB, 1.5 s per
  target, 2.5 x 10^4-entry scale cases with the growth check.
- Locally, a large budget: `FUZZ_ITERATIONS=2000 FUZZ_SEED=$RANDOM pnpm --filter @cvecatcher/ecosystems exec vitest run test/fuzz`
  (full seeds, 10^5 entries; `FUZZ_SCALE_N` sets the entry count, `FUZZ_VERBOSE=1` prints progress and findings,
  `FUZZ_TRACE=1` every case). The inventory suite takes `FUZZ_ITERATIONS` as its number of checkout rounds.

A hang cannot be interrupted (readers are synchronous), so a long local run on a reader with an open "slow"
finding can stall: run it alone with `timeout`, and use `FUZZ_TRACE=1` to see the last case.

## Findings

- Readers owned by WP-67 (cargo, composer, rubygems, hex) must hold every property: `owned-readers.fuzz.test.ts`
  tolerates nothing.
- Every other reader is fuzzed by `all-readers.fuzz.test.ts`; a finding fails the test unless its signature is
  listed in `known-findings.ts`, with the minimised seed committed as a skipped test in `known-findings.fuzz.test.ts`
  and the owning work package named. Fixing one: unskip its test, delete its entry, and the suite guards it from then on.
