# py-fastapi-template: notes

fastapi/full-stack-fastapi-template `66b9219` (2025-11-24, "Bump pydantic-settings ... in /backend"): a year-old
commit, chosen because Dependabot fixed many of its pins later, so the lockfile has real findings. **uv.lock** case
and the PyPI **verified-fix** case (`case.json` `checkFixes`). No dogfood report exists for this repo.

Copied: `backend/pyproject.toml`, `backend/uv.lock` only (Python manifests; the frontend's npm files are left out to
keep the case on PyPI). cdxgen runs for the other ecosystems and finds nothing (empty `cdxgen.json`).

## Ground truth
osv-scanner 2.7.1 `scan source -r --no-resolve` on the clone (2026-11-29, live OSV API):

| | ours | osv-scanner |
|---|---|---|
| `backend/uv.lock` packages | 81 | 82 (it also lists the root project `app` itself, a virtual source, not a registry package) |
| findings / groups | 81 | 81, **identical** (every row matched by id or alias) |

Scope: the `[tool.uv] dev-dependencies` (pytest, mypy, ruff, pre-commit, coverage, types-passlib) and what only they
pull in are `dev`; transitive flags follow the lock's dependency graph.

## Fixes (`http.json.gz`)
Recorded from pypi.org once (`GOLDEN_RECORD=1`, 18 project JSON documents, 1.4 MB gzipped: `lxml` alone is 4.7 MB raw).
Every finding gets a released fix; examples: starlette 0.38.6 -> 1.3.1 (major), python-multipart 0.0.20 -> 0.0.31
(patch), pyjwt 2.10.1 -> 2.15.0, urllib3 2.2.3 -> 2.8.0. They agree with what the upstream repo actually did later
(starlette 1.3.1 in #2338, urllib3 2.8.0 in #2503, python-multipart and pyjwt bumps in #2277 / #2231).

## Readers-only shadow
Identical (PyPI is reader-first already).

## Where to fix

`test/golden/where-to-fix.test.ts` pins the chains of `anyio@4.6.0` in `backend/uv.lock`: shortest first, `httpx@0.28.1` (declared in backend/pyproject.toml) before the paths through fastapi. Direct dependencies are attributed to uv.lock, so they carry no line (the fix recipe resolves pyproject.toml). expected.json is unchanged.

## Where it is declared

`test/golden/declared-in.test.ts`: `pydantic-settings@2.12.0` (attributed to `backend/uv.lock`) is declared at `backend/pyproject.toml` line 21. Direct dependencies without a line of their own that now name their declaring manifest and line (`AssetLocation.declaredIn`): pypi 22 of 22. expected.json does not pin declaredIn or chains and is unchanged.
