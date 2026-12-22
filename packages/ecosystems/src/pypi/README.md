# ecosystems/pypi

`PypiAdapter` implements `EcosystemAdapter` for PyPI.

```ts
import { PypiAdapter } from '@cvecatcher/ecosystems';

const pypi = new PypiAdapter(http, versionScheme /* PEP 440 VersionScheme from @cvecatcher/matching */, {
  logger, indexUrl: 'https://pypi.org/pypi', indexHeaders: { /* never logged */ }, github: { token: '…' },
});
pypi.parseManifest('api/pyproject.toml', pyproject, { path: 'api/poetry.lock', content: lock });
await pypi.minimalSafeUpgrade({ packageName: 'requests', currentVersion: '2.30.0', advisory, otherAdvisories: [], now });
```

## Design decisions
- **Metadata**: `GET {index}/{normalized-name}/json`. Each key of `releases` is a version; `publishedAt` is the
  earliest file upload; a release is **yanked** (PEP 592) when it has files and all of them are yanked.
  404 → `[]`; other errors → `RegistryError`.
- **Names** are PEP 503-normalized everywhere (`Typing_Extensions` → `typing-extensions`), in declarations and when
  matching advisory ranges (`ecosystem` must be `pypi` or unset).
- **minimalSafeUpgrade** shares `computeMinimalSafeUpgrade` with npm (same semantics as `FakeEcosystemAdapter`).
- **parseManifest** supports:
  - `requirements*.txt` / `requirements/*.txt|.in`: PEP 508 lines; options (`-r`, `-e`, `--index-url`, `--hash`),
    URLs and local paths are skipped. `==x` pins set `resolved`.
  - `pyproject.toml`: PEP 621 `project.dependencies` and `optional-dependencies`, PEP 735 `dependency-groups`,
    Poetry `tool.poetry.dependencies`, `dev-dependencies` and `group.*.dependencies` (`python` is skipped;
    multi-constraint entries are joined with ` || `; git/url/path deps become `@ <ref>`).
  - `poetry.lock` (and `uv.lock`/`pdm.lock`, same `[[package]]` shape) as lockfile: resolves direct deps and adds
    the remaining packages as transitive (constraint = dependents' range when unique, else `==version`). A lockfile
    parsed alone yields only transitive declarations, since it does not say what is direct.
  - Constraints are kept as written (spaces removed for PEP 508); an empty constraint means "any version".
- **TOML**: a small dependency-free TOML reader (`parseToml`) keeps the package lockfile-neutral.
- **releaseNotes**: GitHub repository from `project_urls` (Source, Source Code, Repository, Code, GitHub, Homepage
  first) or `home_page`; then the same GitHub-releases logic as npm (20 KB cap, `""` when unknown).

## Lockfile importers

`parsePypiLockfile(lockPath, content, files)` (also `PypiAdapter.parseLockfile`) returns every package of
`uv.lock`, `poetry.lock`, `pdm.lock` or `Pipfile.lock`:

- **Direct**: uv.lock's own project entries (`source = { virtual | editable }`: `dependencies`,
  `optional-dependencies`, `dev-dependencies`); poetry/pdm read the sibling `pyproject.toml`; Pipfile.lock reads the
  sibling `Pipfile`. Without that file every package is transitive. uv workspace members other than `.` declare on
  `<member>/pyproject.toml`.
- **Scope**: project dependencies `runtime`; extras `optional`; PEP 735 `[dependency-groups]`, Poetry
  `dev-dependencies` and non-`main` groups, PDM dev groups, `tool.uv.dev-dependencies` and Pipfile `dev-packages`
  `development`. Transitive packages use the lockfile's flags (poetry `groups`/`category`, pdm `groups`,
  Pipfile.lock `default`/`develop`) or, for uv.lock, reachability from the project's roots.
- `url`/`git`/`file` sources are flagged `nonRegistry`; local `directory`/`path` projects are skipped.
- `requirements-dev.txt`, `dev-requirements.txt`, `requirements/test.in`, … (`isDevRequirementsFile`) declare with
  `scope: 'development'`; an extras-only line (`bleach[css]`) next to its pin (`bleach==6.4.0`) is not a second,
  unversioned declaration (dogfood DefectDojo).

## Requirements correctness and pylock.toml

Dogfood round 2 (superset, home-assistant, pipenv). Modules: `requirements.ts` (pip files), `pep508.ts` (names,
specifiers, a PEP 440 subset), `lockfiles.ts` (`parsePylock`).

- **Layouts**: `requirements*.txt|in` and `requirements/<name>.txt|in` (`isRequirementsFile`). Scope from the stem
  (`requirements/development.txt` → `development`, `requirements/base.txt` → none).
- **Compiled files** (`uv pip compile` / `pip-compile`: header or `# via` annotations) are inventoried like a lockfile:
  every pin, with `direct` from `# via`:
  - direct: an entry `-r <file>.in`, `<project> (pyproject.toml|setup.py|setup.cfg)`, or a name that is not a
    package of the file (an editable project such as `-e .` → `# via apache-superset`);
  - transitive: only other packages of the file and/or `-c <file>` entries.
  Block (`# via` + `#   x`) and inline (`pkg==1  # via a, b`) styles; pip-compile's commented "unsafe" section counts
  as packages of the file. Hand-written files keep `direct: true`. `analyzeRequirements` exposes compiled /
  fully-pinned / includes / via.
- **pip, setuptools, wheel** pins are inventoried like any other package (cdxgen drops them).
- **Ranges are never versions**: `resolved` is set only for `==x` / `===x` without wildcard.
- **`-c` constraints** (needs `files`: `parsePypiManifestWithFiles` / `PypiAdapter.parseManifestWithFiles`), paths
  relative to the including file, nested `-c`/`-r` followed with cycle and depth guards:
  - an exact constraint pin that satisfies a range declared here resolves it (`Jinja2>=3.0` + `jinja2==3.1.2`);
    a conflicting pin is ignored; pins with environment markers are not used;
  - pins for names not declared here are emitted with `role: 'constraint'` on the including file (they may correct
    a present asset, never add one: HA's `pycrypto==1000000000.0.0` blocker pin stays out).
  A constraints file parsed on its own (no one `-c`-includes it in the same parse) is a normal requirements file.
- **`-r` includes**: targets that are requirements files are parsed on their own (no duplicates); other targets
  (`-r common.txt`) are declared on the target's path.
- **pylock.toml / pylock.<name>.toml** (PEP 751): every `[[packages]]` entry with a version. Scope from `marker`:
  installed by `default-groups` without extras → `runtime`, only with an extra → `optional`, only with another
  dependency group → `development` (other marker variables count as true). Direct from the sibling `Pipfile`
  (Pipenv writes pylock next to it), else `pyproject.toml`. `vcs`/`archive` sources → `nonRegistry`; `directory`
  entries (the project itself) and version-less entries are skipped. `packages.dependencies` builds the graph.

## Reader-first readiness: named gaps

Golden corpus cases `superset` (compiled requirements), `paperless-ngx` (uv.lock + pyproject) and `pipenv`
(Pipfile.lock, pylock.toml, ranges) replay PyPI with cdxgen off (`GOLDEN_INVENTORY=readers`). With cdxgen off our readers
are the only source of PyPI packages, so nothing a manifest declares may disappear silently. Module `gaps.ts`:

- `PypiAdapter.coverageGaps(path, content)` (reconcile's `gaps` hook for requirements files), `requirementsGaps`:
  - unpinned requirements (ranges or no version) that no `-c` constraint pins, e.g.
    `docs/requirements.txt: 15 PyPI requirements are not pinned (version ranges), ... (certifi, idna, ...)`;
  - VCS / URL requirements (`git+https://…#egg=x`, `x @ https://…`, a wheel URL): named by package, never by URL;
  - local and editable projects (`-e .`, `./pkg`, `file:../x`): in a compiled file "their dependencies are pinned in
    this file", otherwise "inventoried only where a lockfile pins them"; absolute paths print as `<absolute path>`;
  - `-r` / `-c` targets that cannot be read (missing, or remote: never fetched);
  - a pip-compile input (`base.in`) next to its compiled output (`base.txt`) names nothing: the output pins it.
  The hook reuses the repository access of the preceding `parseManifestWithFiles` call for the same path and content
  (reconcile calls the two back to back), so `-c` constraints resolve ranges exactly as the parser did.
- `pypiLockfileGaps`: lockfile packages from git, URLs or local paths (`nonRegistry`) that are not also locked from the
  registry at the same version (paperless-ngx `psycopg-c` is both). Lockfile sources have no `gaps` hook in inventory
  yet, so today these show up only as "N PyPI components have no exact version"; wiring is a one-liner.
- `pythonProjectGaps(path, content, hasLockfile)` / `pythonProjectDependencyCount`: pyproject.toml, setup.py,
  setup.cfg and Pipfile without a lockfile. setup.py is read statically (literal `install_requires` /
  `extras_require` / `tests_require`), never executed; a computed list is named as such. These files never reach the
  PyPI reader source (they are not in `ECOSYSTEM_INFO.pypi.manifests`), so the manifest census has to call this.
- Reader fix: a `file:../x` requirement line was dropped without trace (it parsed as neither an option nor PEP 508); it
  is now a named local project.

## Golden depth: every lockfile format

One real-repo golden case per lockfile format, each compared with osv-scanner 2.7.1 on the same clone (details in
each case's NOTES.md). No reader change was needed: packages per lockfile are identical, and every finding we report
is one osv-scanner reports.

| Case | Format | Findings ours / osv-scanner | Differences |
|---|---|---|---|
| `py-fastapi-template` | `uv.lock` (+ fixes verified) | 81 / 81 | none |
| `py-mealie` | `poetry.lock` | 271 / 272 | 1 advisory dropped by the advisory store's withdrawn-merge (not a reader issue) |
| `py-saleor` | `Pipfile.lock` + two `requirements*.txt` | 601 / 606 | 2 advisories × files, same store issue |
| `py-pdm` | `pdm.lock` (+ export, test fixtures) | 926 / 938 | 2 rows store issue; 10 rows osv-scanner double-counts through `-r` includes |

## Incomplete requirements locks
A requirements file that lists only top-level pins installs more than it names: pip resolves the pins' dependencies at
install time, and nothing in the repository says which versions. Before WP-95 such a file (healthchecks `4e7742e`: 15
top-level `==` pins, no lock) scanned as "checked 22 of 22 components (100%)" with no gap.

- **Complete lock** (`isCompleteRequirementsLock`): pip-compile / uv pip compile / uv export output (compiler header or
  `# via` annotations); `--hash` on every requirement (pip's hash-checking mode refuses anything not listed, e.g.
  `poetry export`); a lock-export header above the first requirement (`# This file is @generated by PDM.`); or, with
  repository access, every requirement pinned at the same version by a PyPI lockfile in the same directory (uv.lock,
  poetry.lock, pdm.lock, Pipfile.lock, pylock.toml: the file is an export of that lock, e.g. saleor's `pipenv lock -r`
  files next to Pipfile.lock). A pip-compile input next to its compiled output (`base.in` / `base.txt`) is not judged.
- **Anything else** emits one gap line per file, listing the pinned packages:
  `requirements.txt: PyPI requirements are not a complete lock: dependencies of these 15 packages were not checked (...)`,
  and its declarations carry `configuration: PYPI_INCOMPLETE_LOCK_CONFIGURATION`. Coverage
  (`@cvecatcher/matching` `assessCoverage`) counts those components under `pypi (direct only)` and the coverage line
  says "N without their dependencies" instead of claiming 100%.
- Not detectable statically: a hand-copied `pip freeze` is complete but has no marker (superset's country-map
  `requirements-constraints.txt`); it is reported as incomplete. Prefer pip-compile / `uv export` output.
- Golden evidence: `py-healthchecks` (healthchecks `af5a435`, the same top-level-pins pattern as `4e7742e`, 51 findings).

## Typed gap for indirect dependencies of requirement pins
`requirementsTransitiveGap(path, content, files)` returns the typed `CoverageGap` (kind `not-inventoried`, `count` = the
pins whose dependencies are unknown, `ecosystem: 'pypi'`) for the "not a complete lock" line, with the same `detail`
text (so `Sbom.gaps` de-duplicates against the text gap) and `packages` (normalised name and pinned version) for a size
estimate from cached dependency counts (`@cvecatcher/inventory` `gap-estimates.ts`). Undefined for a complete lock, a
pip-compile input next to its output, or a file that pins nothing. When WP-131's resolver sandbox resolves the pins, the
caller drops this gap. Differential 2026-11-29 cluster 1 (govuk-forms: one `checkov` pin, 94 transitive packages osv-scanner
resolved) is the motivating case.
