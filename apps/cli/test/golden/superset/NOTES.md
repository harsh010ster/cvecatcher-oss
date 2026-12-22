# superset: notes

apache/superset `7819e82` (the D8 commit). PyPI only: the Python manifests were copied (compiled
`requirements/{base,development,translations}.txt` and their `.in` inputs, `pyproject.toml` ×3, `setup.py`,
`RELEASING/requirements.txt`, `superset/translations/requirements.txt`, the country-map `requirements-constraints.txt`).
The npm/yarn half of the repo is left out on purpose: npm is already reader-first and covered by excalidraw, monica and
mastodon, and leaving it out keeps the replay at ~6 s and the case focused on compiled requirements.

## Ground truth
osv-scanner 2.7.1 on the clone: `scan source -r --no-resolve` plus `-L requirements.txt:requirements/{base,development,translations}.txt`
(osv-scanner skips `requirements/*.txt` by default; without `--no-resolve` 2.7.1 now aborts on development.txt with
"requirements conflict: urllib3").

**79/79** (package, version, advisory alias group, manifest), 0 missed, 0 extra. D8 counted 77 PyPI + 2 missed
setuptools; setuptools 84.0.0 in base.txt and development.txt is found now (D8 bug 2 fixed by WP-45).

| D8 item | Now |
|---|---|
| bug 1b / 3: requirements/*.txt not reconciled, every PyPI asset direct | `# via` decides: base.txt dnspython, pyasn1 transitive; filelock, paramiko, setuptools direct |
| bug 4: development.txt scored as production | every development.txt row is `dev` |
| bug 8: `-e .` became `pkg:pypi/.` | default (cdxgen) mode still has it: the "2 PyPI components have no exact version" gap. Readers mode: no `pkg:pypi/.`; base.txt and development.txt name their editable projects instead |
| bug 9: unpinned lines silent | named: `RELEASING/requirements.txt` (cherrytree, jinja2, pygithub), `superset/translations/requirements.txt` (polib) |
| RELEASING osv-only ×19 (osv-scanner resolves lexicographically) | not reported by osv-scanner with `--no-resolve`; named gap on our side |

## Readers-only shadow (`GOLDEN_INVENTORY=readers`)
Findings identical (79 rows). Components 580 → 578: the two cdxgen `pkg:pypi/.` assets (unmatched, counted as "no exact
version") are gone, replaced by the precise editable-project lines. Better.

## Known, not changed here
- The country-map `requirements-constraints.txt` is used only by `.github/workflows/update-country-maps.yml` (CI). It
  is not `-c`-included by any file of the repo, so it is read as a plain requirements file: 11 rows, direct, production
  (geopandas, nbconvert, requests, soupsieve, tornado). osv-scanner reports the same 11. Treating workflow-only files
  as dev needs workflow awareness (inventory, not the PyPI reader).

## Editable installs cover their directory
`requirements/base.txt` installs `-e ./superset-core`; `requirements/development.txt` installs `-e ./superset-core` and
`-e ./superset-extensions-cli`. pip-compile was run from the repo root, so `./superset-core` resolves against the root
(the census tries the requirements file's own directory first, then the root, and takes the first that holds a
pyproject.toml/setup.py/setup.cfg). Both directories' dependencies are pinned in those compiled files, so their
pyproject.toml files are covered, not "manifest without a lock" gaps.

- Removed: `2 files: superset-core/pyproject.toml, superset-extensions-cli/pyproject.toml: pyproject.toml dependencies (PyPI) is not inventoried by cvecatcher (19 entries)`.
  `manifestCensus` hands a coverage note to `onCovered` instead (`superset-core/pyproject.toml: covered by requirements/base.txt,
  requirements/development.txt, which install superset-core/ as a local path project; ...`); `sources.ts` does not wire it
  yet (outside WP-84's paths), so the note is not part of the snapshot.
- Unchanged: every other gap line (including the PyPI reader's own "local or editable projects ... pinned in this file"
  lines for base.txt/development.txt, which name the editables), the 79 finding rows, components (578) and coverage.
- Readers-only shadow: gap lines identical to expected.json.

## Incomplete requirements locks
Two new gap lines; 112 components move to `pypi (direct only)` (coverage 578/578 → 466 + 112 direct-only; findings
unchanged). The compiled `requirements/*.txt` files (`# via`) are complete locks and unchanged.
- `superset/translations/requirements.txt`: babel and jinja2 pinned (plus polib as a range), nothing pins their
  dependencies. Correct.
- The country-map `requirements-constraints.txt` (110 pins): almost certainly a `pip freeze` of a whole environment,
  i.e. complete in practice, but a freeze carries no marker (no header, no `# via`, no hashes) and no lockfile sits next
  to it, so it cannot be told apart from hand-written top-level pins. Reported as incomplete; a known false gap,
  accepted (see the WP-95 PR, open questions).