# CRAN (R) adapter

`CranAdapter` implements `EcosystemAdapter` for R packages from CRAN (ecosystem `cran`, OSV ecosystem `CRAN`,
purl `pkg:cran/<Name>@<version>`, names case-sensitive). Its version scheme is `CranVersionScheme` in
`@cvecatcher/matching` (`packages/matching/src/schemes/cran.ts`).

```ts
import { CranAdapter, readRenvLock } from '@cvecatcher/ecosystems';
import { CranVersionScheme } from '@cvecatcher/matching';

const lock = readRenvLock('renv.lock', content);
const cran = new CranAdapter({ http, scheme: new CranVersionScheme(), rVersion: lock.rVersion, logger });
cran.parseLockfile('renv.lock', content, files); // reconcile: authoritative lockfile view
cran.parseManifest('DESCRIPTION', desc, { path: 'renv.lock', content });
await cran.minimalSafeUpgrade({ packageName: 'gh', currentVersion: '1.4.1', advisory, otherAdvisories: [], now });
```

## Manifests (`manifest.ts`)

| File | What is declared |
|---|---|
| `renv.lock` (renv 0.x and >= 1.0) | every CRAN entry, exact (`== version`). `parseManifest`: CRAN only. `parseLockfile`: also GitHub/GitLab/URL/Local/r-universe entries, as `nonRegistry` (inventory marks them unresolved, never matched as CRAN versions). |
| `DESCRIPTION` | `Depends`/`Imports`/`LinkingTo` (runtime), `Suggests` (development), `Enhances` (optional), with their requirements (`(>= 1.2)` becomes `>= 1.2`; none = `*`). `resolved` comes from a sibling `renv.lock`/`packrat.lock`; `Remotes` overrides are `nonRegistry`. A file without `Package:` is not an R package and declares nothing. |
| `packrat/packrat.lock` | legacy packrat: CRAN entries, direct = not required by another entry. |

Design decisions (from a test scan of r-renv):
- **Only CRAN versions are matched.** `Source: Repository` entries are CRAN unless their repository is
  r-universe (remote) or Bioconductor. Bioconductor entries are left out: OSV has no Bioconductor ecosystem.
  `readRenvLock` still lists every entry with its `kind`, so inventory can report what it skipped.
- **Directness:** the sibling `DESCRIPTION` decides when present, and scope then flows through the renv >= 1.0
  `Requirements` graph (runtime wins). Without one, the graph roots are direct (cran-cookbook: `devtools`, `renv`).
  renv 0.x lockfiles have no graph, so every entry is direct.
- **The project itself** (the entry named like the DESCRIPTION `Package`, e.g. `datamations@0.0.0.9009`) is
  first-party and never declared.
- **Base packages** (`base`, `utils`, `methods`, `stats`, ...) ship with R and are never declared. Recommended
  packages (`MASS`, `Matrix`, ...) are on CRAN and kept.
- **Lenient JSON:** a bare `NA` outside strings reads as `null` (real lockfiles have `"OS_type": NA`); anything else
  that is not JSON throws `CranManifestError` with the path and line, never silence.

## Registry (`adapter.ts`)

- `listVersions` / `releases`: `GET https://crandb.r-pkg.org/<pkg>/all` (r-hub's mirror of every CRAN DESCRIPTION,
  current and archived; `crandbUrl` for a mirror). Generic User-Agent, no credentials. 404: `[]`. Other statuses and
  non-JSON bodies: `RegistryResponseError`. Versions come back in R order; CRAN has no yanking.
- `minimalSafeUpgrade`: the shared `selectMinimalSafeUpgrade` (lowest fixed version above current, preferring one
  inside the DESCRIPTION requirement and free of other advisories). When the project's R version is known
  (`rVersion` option, or `rVersion` on the input; take it from `renv.lock` `R.Version`), releases whose
  `Depends: R (>= x)` it does not meet are not candidates. Returns null when no installable fix exists
  (`widgetframe`: no fix published).
- `releaseNotes`: crandb has no NEWS, so `""`.

## Version scheme (`CranVersionScheme`)

R `package_version` ordering: integer components separated by `.` or `-` (equivalent), at least two components,
element-wise comparison where a prefix sorts first (`2.0` < `2.0.0`, `1.2-3` == `1.2.3`, `0.1-10` > `0.1.9`).
The generic scheme gets 5 of the dogfood's 6 table cases wrong, so CRAN never uses `genericFallback`.
`satisfies` reads DESCRIPTION requirements (`>=`, `>`, `==`, `<=`, `<`, `!=`, comma = AND, `""`/`*` = any).
`bumpType`: the first differing component decides (1 = major, 2 = minor, later = patch).
