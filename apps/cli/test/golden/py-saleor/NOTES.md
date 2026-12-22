# py-saleor: notes

saleor/saleor `0bde7f7` (2019-10): the last commit with `Pipfile.lock` (the next one, `e03ea71`, "Move to Poetry",
deletes it). **Pipfile.lock** case; the same packages are also pinned in `requirements.txt` and `requirements_dev.txt`
(generated from the Pipfile), so it also covers three files locking one dependency set. No dogfood report exists for
this repo.

Copied: `Pipfile`, `Pipfile.lock`, `pyproject.toml`, `requirements.txt`, `requirements_dev.txt` (npm files left out).

## Ground truth
osv-scanner 2.7.1 `scan source -r --no-resolve` on the clone:

| file | packages ours / osv | findings ours / osv groups |
|---|---|---|
| `Pipfile.lock` | 187 / 187 | 265 / 267 |
| `requirements.txt` | 128 / 128 | 229 / 231 |
| `requirements_dev.txt` | 74 / 74 | 107 / 108 |

Every one of our rows matches an osv-scanner group. The 5 osv-scanner-only rows are two advisories, in each file:

- **django 2.2.5, CVE-2020-9402** (PYSEC-2020-36, GHSA-3gh2-xw74-jmcw, live): the withdrawn duplicate
  `PYSEC-2020-345` (same CVE) withdraws the merged advisory in our store.
- **protobuf 3.9.2, CVE-2021-22570** (PYSEC-2022-48, live): the withdrawn `GHSA-77rm-9x9h-xj3g` (same CVE, its
  NuGet/Packagist entries) withdraws it.

osv-scanner is right in both; same advisory-plane bug as py-mealie (WP-88 PR, out-of-scope finding 1), not a reader
issue.

**WP-95: fixed, +5 rows** (601 → 606): a withdrawn record whose canonical id is not its own contributes empty ranges
instead of withdrawing the merged CVE. Added: django 2.2.5 CVE-2020-9402 in `Pipfile.lock`, `requirements.txt` and
`requirements_dev.txt`; protobuf 3.9.2 CVE-2021-22570 in `Pipfile.lock` and `requirements.txt`. All 606 rows now match
an osv-scanner group, none is osv-scanner only.

Each file is its own asset, so a vulnerable package pinned in all three files is reported three times (as osv-scanner
does). `requirements_dev.txt` and the Pipfile's `[dev-packages]` (`develop` in the lock) are `dev`.

## Readers-only shadow
Identical.

WP-95 (incomplete requirements locks): `requirements.txt` and `requirements_dev.txt` have no `# via` or hashes, but
every pin in them is locked at the same version by `Pipfile.lock` in the same directory (they are `pipenv lock -r`
exports), so they count as complete locks: no gap, coverage unchanged.
## Where to fix

`test/golden/where-to-fix.test.ts` pins `babel==2.7.0` at `requirements.txt` line 5. Pipfile.lock records no dependency graph, so its transitive packages have no chains (by design, never guessed). expected.json is unchanged.
