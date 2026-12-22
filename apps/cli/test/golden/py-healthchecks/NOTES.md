# py-healthchecks: notes

healthchecks/healthchecks `af5a435` (2023-08-02, "Upgrade to Django 4.2.4"). **Incomplete requirements lock** case: one
`requirements.txt` with 11 top-level `==` pins and no lock (no pip-compile/uv output, no `# via`, no `--hash`, no
lockfile next to it). Same pattern as the demo finding at `4e7742e` (2026-11-29: 15 + 7 top-level pins), which scanned
as "checked 22 of 22 components (100%)" with no gap. `4e7742e` itself has no finding on the current OSV data, so it would
prove nothing (lesson 6); this earlier commit of the same repo has 51. No dogfood report exists for this repo.

Copied: `requirements.txt` (the only Python manifest of the tree at that commit). cdxgen.json is an empty BOM (PyPI is
reader-first; recorded with cdxgen 12.9.3).

## What the case pins
- The gap: `requirements.txt: PyPI requirements are not a complete lock: dependencies of these 11 packages were not
  checked (...)`. Django's own dependencies (asgiref, sqlparse), fido2's (cryptography), etc. are installed but appear in
  no file of the repository, so nothing can check them.
- Coverage: all 11 components under `pypi (direct only)`; the coverage line reads "checked 11 of 11 components (11 without
  their dependencies: ...)", never 100%.
- Findings: django 4.2.4 ×49, aiosmtpd 1.4.4.post2 ×2 (all direct, production).

## Ground truth
osv-scanner 2.7.1 `scan source -r --no-resolve` on the clone (2026-11-29): 11 packages, **51 / 51** groups, identical per
package (django 4.2.4: 49, aiosmtpd 1.4.4.post2: 2). osv-scanner does not resolve the missing dependencies either
(`--no-resolve`) and says nothing about them; we now name them as a gap.

## Readers-only shadow
Identical (PyPI is reader-first).

## Workflows, base images and vendored JavaScript (2026-11-30)
Also copied from the same commit: `.github/workflows/*.yml` (3), `docker/Dockerfile`, `docker/docker-compose.yml` and the
five third-party library copies in `static/js/` (`jquery-3.6.0.min.js`, `bootstrap.min.js`, `moment.min.js`,
`moment-timezone-with-data-10-year-range.min.js`, `purify.min.js`; unmodified upstream builds, no project code).
`osv/npm.zip` holds the OSV records of those five packages (api.osv.dev query on 2026-11-30, 28 records).

Why the snapshot changed (all intended, each a gap that became covered):
- **Vendored JavaScript** (no manifest names these files; before WP-118 they were invisible, not even a gap): identified
  as jquery 3.6.0 and bootstrap 3.4.1 (banner, byte-identical to the npm builds), dompurify 2.2.2 (banner), moment
  2.24.0 and moment-timezone 0.5.25 (version assignment in the minified body). 28 new findings: dompurify 2.2.2 ×22,
  bootstrap 3.4.1 ×2 (CVE-2024-6485, CVE-2025-1647), moment 2.24.0 ×2 (CVE-2022-24785, CVE-2022-31129),
  moment-timezone 0.5.25 ×2; jquery 3.6.0 has none. Checked by hand against the library banners in the files.
- **GitHub Actions**: the 12 `uses:` references of the three workflows are inventoried (`pkg:github`, shown under
  "unknown" because `Ecosystem` has no GitHub Actions member yet). They are not matched by the CLI yet; the coverage
  gap says so ("12 pkg:github components (GitHub Actions) were not checked"). Matching is in
  `@cvecatcher/ecosystems` `matchActionAdvisories`, pending the contract change (WP-118 PR).
- **Base images**: `python:3.11-slim-bookworm` (Dockerfile, both stages) and `postgres:12` (compose) are inventoried as
  `oci` (not checked inside; fix hint: add them as image targets). `postgres:12` is flagged end of life (PostgreSQL 12
  security support ended 2024-11-21).
- Before WP-118 the census would have named the workflows, Dockerfile and compose file as unread; with the readers on,
  no census line remains for them.
