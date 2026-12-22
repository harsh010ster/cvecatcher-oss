# alacritty: fix audit

Stack: Rust (Cargo.lock). `case.json` turns fix lookups on; `http.json` holds the 5 registry responses the replay requests (index.crates.io (sparse index)), recorded once on 2026-11-29 with `GOLDEN_RECORD=1 GOLDEN_UPDATE=1`. Every recorded URL is requested by the replay and nothing else is (checked).

The recorded bodies are trimmed to what the scan reads: npm packuments keep `name`, `dist-tags`, `time` (per version) and per version `deprecated` plus the dependency maps (`dependencies`, `optionalDependencies`, `peerDependencies`, `peerDependenciesMeta`) restricted to package names in this case's inventory (the parent-bump planner only walks lockfile chains); crates.io index lines keep `name`, `vers`, `yanked`; Hex keeps `releases[].version/inserted_at` and `retirements`; RubyGems keeps `number`, `platform`, `prerelease`, `created_at`; Packagist keeps `version`, `version_normalized`, `time`, `abandoned`; Go is unchanged. The snapshot was produced with the full responses and replays identically from the trimmed ones (3 runs, identical). To re-record: delete `http.json`, run the record command, trim again the same way, and check that the replay still passes.

## Pinned fixes

6 fix rows: 5 with a target, 1 "no fix released", 0 with a parent bump, 0 with remaining advisories (no clean version exists).

## Audit

Method. For each row: the OSV record's ranges for this package (from `osv/*.zip`; records that alias each other are merged into one advisory by the advisory plane, the column shows one of them), and every published, non-yanked version between the current one and the pinned target (from `http.json`), each marked `vuln` (in this advisory's range), `pre` (pre-release), `other:<id>` (another advisory listed for the package affects it) or `clean`. Expected = the first stable version that fixes this advisory and has no other listed advisory, or, when none exists, the first one that fixes this advisory; plus, for a transitive package, a parent bump when the target is outside the range that resolves to the vulnerable copy (checked against the lockfile). Then the bump and "no fix released" rows were checked by hand.

All 6 rows are tabled.

| # | Row (manifest \| package@current \| advisory) | Dep | Advisory range for this package (OSV record) | Published versions after current, up to the target (`vuln` = in this range, `other:<id>` = another listed advisory, `pre` = pre-release, `clean`) | Pinned | Expected | Verdict |
|---|---|---|---|---|---|---|---|
| 1 | `Cargo.lock \| bytes@1.10.1 \| CVE-2026-25541` | transitive | GHSA-434x-w66g-qw3r: >=1.2.1 <1.11.1 | 1.11.0=vuln 1.11.1=clean | 1.11.1 (minor) | 1.11.1 | OK |
| 2 | `Cargo.lock \| memmap2@0.9.8 \| RUSTSEC-2026-0186` | transitive | RUSTSEC-2026-0186: >=0.0.0-0 <0.9.11 | 0.9.9=vuln 0.9.10=vuln 0.9.11=clean | 0.9.11 (patch) | 0.9.11 | OK |
| 3 | `Cargo.lock \| quick-xml@0.37.5 \| RUSTSEC-2026-0194` | transitive | RUSTSEC-2026-0194: >=0.0.0-0 <0.41.0 | 0.38.0=vuln 0.38.1=vuln 0.38.2=vuln …7 more… 0.40.0=vuln 0.40.1=vuln 0.41.0=clean | 0.41.0 (major) | a parent bump `via wayland-scanner 0.31.7 -> <release requiring quick-xml >= 0.41>`: Cargo.lock resolves the quick-xml requirement of wayland-scanner 0.31.7 to 0.37.5, i.e. a ^0.37 requirement (a 0.x minor is incompatible in Cargo), so `cargo update -p quick-xml` cannot reach 0.41.0 | **D3** |
| 4 | `Cargo.lock \| quick-xml@0.37.5 \| RUSTSEC-2026-0195` | transitive | RUSTSEC-2026-0195: >=0.0.0-0 <0.41.0 | 0.38.0=vuln 0.38.1=vuln 0.38.2=vuln …7 more… 0.40.0=vuln 0.40.1=vuln 0.41.0=clean | 0.41.0 (major) | a parent bump `via wayland-scanner 0.31.7 -> <release requiring quick-xml >= 0.41>`: Cargo.lock resolves the quick-xml requirement of wayland-scanner 0.31.7 to 0.37.5, i.e. a ^0.37 requirement (a 0.x minor is incompatible in Cargo), so `cargo update -p quick-xml` cannot reach 0.41.0 | **D3** |
| 5 | `Cargo.lock \| rustix@1.1.2 \| GHSA-jh2m-fhpj-3vr7` | direct | RUSTSEC-2026-0486: >=1.0.0 <1.1.6 | 1.1.3=vuln 1.1.4=vuln 1.1.5=vuln 1.1.6=clean | 1.1.6 (patch) | 1.1.6 | OK |
| 6 | `Cargo.lock \| unsafe-libyaml@0.2.11 \| RUSTSEC-2024-0449` | transitive | RUSTSEC-2024-0449: >=0.0.0-0 | – | no fix released | no fix released | OK |


## Fix engine defects

The snapshot pins the current (wrong) output; fixing these is WP-64/65's, and each fix is an intended snapshot change.

### D3: no parent bump for an out-of-range transitive target

Transitive package whose target is outside the range(s) that resolve to the vulnerable copy, and no parent bump is offered. A lockfile refresh cannot reach the target; the remediation needs a bump of the package that requires it. Causes: the lockfile graph reader has no yarn.lock support (`products/watch/src/remediation/lockfile-graph.ts`: pnpm-lock.yaml and package-lock.json only), parent planning is npm-only (Cargo, Composer, RubyGems, Hex get none), and several requirers of one copy (plausible `minimatch`) end without a parent.

2 row(s). Pinned -> expected:

- `Cargo.lock | quick-xml@0.37.5 | RUSTSEC-2026-0194 -> 0.41.0 (major)`: a parent bump `via wayland-scanner 0.31.7 -> <release requiring quick-xml >= 0.41>`: Cargo.lock resolves the quick-xml requirement of wayland-scanner 0.31.7 to 0.37.5, i.e. a ^0.37 requirement (a 0.x minor is incompatible in Cargo), so `cargo update -p quick-xml` cannot reach 0.41.0
- `Cargo.lock | quick-xml@0.37.5 | RUSTSEC-2026-0195 -> 0.41.0 (major)`: a parent bump `via wayland-scanner 0.31.7 -> <release requiring quick-xml >= 0.41>`: Cargo.lock resolves the quick-xml requirement of wayland-scanner 0.31.7 to 0.37.5, i.e. a ^0.37 requirement (a 0.x minor is incompatible in Cargo), so `cargo update -p quick-xml` cannot reach 0.41.0

## Observations and open questions

- Target policy. The engine's target for a row is the first version clean of every listed advisory for the package, not the minimum that fixes this advisory without introducing a new one (the brief's wording). They differ on 0 of 6 rows here; in every case the engine target equals the package-level answer (one upgrade that fixes all the package's findings), which is what a remediator applies. Pinned as is; flagged as a question, not a defect.
- `rustix@1.1.2` is pinned direct (alacritty_terminal declares `rustix = "1.0.0"`); 1.1.6 is inside it. `bytes` and `memmap2` targets are inside their requirers' `^1` / `0.9` requirements.

## Where it is declared

`test/golden/declared-in.test.ts`: `rustix@1.1.2` (attributed to `Cargo.lock`) is declared by the workspace member `alacritty_terminal/Cargo.toml` line 35. The Cargo.toml locator now also reads target tables whose `cfg(...)` has spaces (`objc2`, `png` in `alacritty/Cargo.toml`). Direct dependencies without a line of their own that now name their declaring manifest and line (`AssetLocation.declaredIn`): cargo 42 of 42. expected.json does not pin declaredIn or chains and is unchanged.
