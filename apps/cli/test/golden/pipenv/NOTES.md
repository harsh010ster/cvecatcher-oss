# pipenv: notes

pypa/pipenv `4a5a2ce` (the D8 HEAD commit). Python manifests only: root `Pipfile`, `Pipfile.lock`, `pylock.toml`,
`pyproject.toml`; `examples/` (`Pipfile`, `Pipfile.lock`, `Pipfile.with_pylock`, the stale `pylock.toml`);
`docs/requirements.txt`; `benchmarks/Pipfile`; the test-fixture projects (`pyproject.toml`, `setup.py`, `setup.cfg`).
Not copied: the 36 committed test wheels under `tests/test_artifacts/` (binaries, not manifests) and pip's vendored
`bom.cdx.json`.

## Ground truth
osv-scanner 2.7.1 `scan source -r --no-resolve` on the clone: 56 groups. Default (reader-first, PyPI still on cdxgen)
snapshot: 47 rows; readers-only: 33 rows.

| | rows | who is right |
|---|---|---|
| `examples/pylock.toml` (certifi, cryptography, pytest, requests, urllib3) | 33 matched | both. D8 N2 / bug 5 (stale pylock silently rewritten to Pipfile.lock versions) is fixed |
| `examples/pyproject.toml` cryptography 40.0.0 ×14 (ours only, default mode) | 14 | **osv-scanner / readers**. cdxgen attributes pylock's cryptography to a non-existent `examples/pyproject.toml`; `examples/Pipfile.lock` (sorted first) covers that path and claims the asset before `examples/pylock.toml` can, so it survives as a direct, production double. Gone with readers. Inventory bug (PR, out-of-scope finding 4) |
| `docs/requirements.txt` ranges (certifi, idna, jinja2, requests, urllib3, virtualenv) ×20 (osv-scanner only) | 20 | **us**. `>=` ranges, not pins: osv-scanner `--no-resolve` matches the lower bound. We name them: "docs/requirements.txt: 15 PyPI requirements are not pinned (version ranges) ..." (silent before WP-56, in both modes) |
| `pipenv/patched/pip/_vendor/bom.cdx.json` setuptools 70.3.0 ×3 (osv-scanner only) | 3 | osv-scanner. A vendored in-repo CycloneDX SBOM; neither cdxgen nor our readers import embedded SBOMs (D8 gap 7, unchanged) |

Root `Pipfile.lock` and `pylock.toml` lock the same 85 packages (Pipenv writes both): each is its own asset per file
(170), so a finding there would be reported once per lockfile.

## Readers-only shadow
Components 186 → 185, findings 47 → 33: only the 14 cdxgen double rows above disappear; gaps identical. Better.

Readers mode no longer lists the 36 committed test wheels cdxgen used to report (D8: 114 test-fixture findings, all
dev). Fewer false positives here, but nothing names them; see the PR (out-of-scope finding 2).

## Test fixtures skipped by default
The 11 dependency files under `tests/fixtures/` (cython-import-package, fake-package, legacy-backend-package: setup.cfg,
setup.py, pyproject.toml, Pipfile, docs/requirements.txt) are no longer scanned. Two gap lines that were only about
them are gone (the 3 fixture setup.cfg files; the fixture's unpinned docs/requirements.txt); one new line `Skipped 11
dependency files in test fixtures ...`. Components and findings are unchanged: those files resolved no packages.
