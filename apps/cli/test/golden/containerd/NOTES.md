# containerd: fix audit

Stack: Go (go.mod, vendored). `case.json` turns fix lookups on; `http.json` holds the 8 registry responses the replay requests (proxy.golang.org (`@v/list` + the target `.mod`)), recorded once on 2026-11-29 with `GOLDEN_RECORD=1 GOLDEN_UPDATE=1`. Every recorded URL is requested by the replay and nothing else is (checked).

The recorded bodies are trimmed to what the scan reads: npm packuments keep `name`, `dist-tags`, `time` (per version) and per version `deprecated` plus the dependency maps (`dependencies`, `optionalDependencies`, `peerDependencies`, `peerDependenciesMeta`) restricted to package names in this case's inventory (the parent-bump planner only walks lockfile chains); crates.io index lines keep `name`, `vers`, `yanked`; Hex keeps `releases[].version/inserted_at` and `retirements`; RubyGems keeps `number`, `platform`, `prerelease`, `created_at`; Packagist keeps `version`, `version_normalized`, `time`, `abandoned`; Go is unchanged. The snapshot was produced with the full responses and replays identically from the trimmed ones (3 runs, identical). To re-record: delete `http.json`, run the record command, trim again the same way, and check that the replay still passes.

## Pinned fixes

16 fix rows: 16 with a target, 0 "no fix released", 0 with a parent bump, 0 with remaining advisories (no clean version exists).

## Audit

Method. For each row: the OSV record's ranges for this package (from `osv/*.zip`; records that alias each other are merged into one advisory by the advisory plane, the column shows one of them), and every published, non-yanked version between the current one and the pinned target (from `http.json`), each marked `vuln` (in this advisory's range), `pre` (pre-release), `other:<id>` (another advisory listed for the package affects it) or `clean`. Expected = the first stable version that fixes this advisory and has no other listed advisory, or, when none exists, the first one that fixes this advisory; plus, for a transitive package, a parent bump when the target is outside the range that resolves to the vulnerable copy (checked against the lockfile). Then the bump and "no fix released" rows were checked by hand.

All 16 rows are tabled.

| # | Row (manifest \| package@current \| advisory) | Dep | Advisory range for this package (OSV record) | Published versions after current, up to the target (`vuln` = in this range, `other:<id>` = another listed advisory, `pre` = pre-release, `clean`) | Pinned | Expected | Verdict |
|---|---|---|---|---|---|---|---|
| 1 | `api/go.mod \| golang.org/x/net@v0.55.0 \| CVE-2026-39821` | transitive | GO-2026-5026: >=0 <0.57.0 | v0.56.0=vuln v0.57.0=other:GO-2026-6603+GO-2026-6610+GO-2026-6611+GO-2026-6612+GO-2026-6617+GO-2026-6860+GO-2026-6866 v0.58.0=other:GO-2026-6603+GO-2026-6610+GO-2026-6611+GO-2026-6612+GO-2026-6617+GO-2026-6860+GO-2026-6866 v0.59.0=other:GO-2026-6603+GO-2026-6610+GO-2026-6611+GO-2026-6612+GO-2026-6617+GO-2026-6860+GO-2026-6866 v0.60.0=other:GO-2026-6860+GO-2026-6866 v0.61.0=other:GO-2026-6860+GO-2026-6866 v0.62.0=clean | v0.62.0 (major) | v0.62.0 | OK |
| 2 | `api/go.mod \| golang.org/x/net@v0.55.0 \| CVE-2026-46600` | transitive | GO-2026-5942: >=0 <0.56.0 | v0.56.0=other:GO-2026-5026+GO-2026-6603+GO-2026-6610+GO-2026-6611+GO-2026-6612+GO-2026-6617+GO-2026-6860+GO-2026-6866 v0.57.0=other:GO-2026-6603+GO-2026-6610+GO-2026-6611+GO-2026-6612+GO-2026-6617+GO-2026-6860+GO-2026-6866 v0.58.0=other:GO-2026-6603+GO-2026-6610+GO-2026-6611+GO-2026-6612+GO-2026-6617+GO-2026-6860+GO-2026-6866 v0.59.0=other:GO-2026-6603+GO-2026-6610+GO-2026-6611+GO-2026-6612+GO-2026-6617+GO-2026-6860+GO-2026-6866 v0.60.0=other:GO-2026-6860+GO-2026-6866 v0.61.0=other:GO-2026-6860+GO-2026-6866 v0.62.0=clean | v0.62.0 (major) | v0.62.0 | OK |
| 3 | `api/go.mod \| golang.org/x/net@v0.55.0 \| CVE-2026-78659` | transitive | GO-2026-6603: >=0 <0.60.0 | v0.56.0=vuln v0.57.0=vuln v0.58.0=vuln v0.59.0=vuln v0.60.0=other:GO-2026-6860+GO-2026-6866 v0.61.0=other:GO-2026-6860+GO-2026-6866 v0.62.0=clean | v0.62.0 (major) | v0.62.0 | OK |
| 4 | `api/go.mod \| golang.org/x/net@v0.55.0 \| CVE-2026-78660` | transitive | GO-2026-6610: >=0 <0.60.0 | v0.56.0=vuln v0.57.0=vuln v0.58.0=vuln v0.59.0=vuln v0.60.0=other:GO-2026-6860+GO-2026-6866 v0.61.0=other:GO-2026-6860+GO-2026-6866 v0.62.0=clean | v0.62.0 (major) | v0.62.0 | OK |
| 5 | `api/go.mod \| golang.org/x/net@v0.55.0 \| CVE-2026-78661` | transitive | GO-2026-6860: >=0 <0.62.0 | v0.56.0=vuln v0.57.0=vuln v0.58.0=vuln v0.59.0=vuln v0.60.0=vuln v0.61.0=vuln v0.62.0=clean | v0.62.0 (major) | v0.62.0 | OK |
| 6 | `api/go.mod \| golang.org/x/net@v0.55.0 \| CVE-2026-78663` | transitive | GO-2026-6612: >=0 <0.60.0 | v0.56.0=vuln v0.57.0=vuln v0.58.0=vuln v0.59.0=vuln v0.60.0=other:GO-2026-6860+GO-2026-6866 v0.61.0=other:GO-2026-6860+GO-2026-6866 v0.62.0=clean | v0.62.0 (major) | v0.62.0 | OK |
| 7 | `api/go.mod \| golang.org/x/net@v0.55.0 \| CVE-2026-78669` | transitive | GO-2026-6611: >=0 <0.60.0 | v0.56.0=vuln v0.57.0=vuln v0.58.0=vuln v0.59.0=vuln v0.60.0=other:GO-2026-6860+GO-2026-6866 v0.61.0=other:GO-2026-6860+GO-2026-6866 v0.62.0=clean | v0.62.0 (major) | v0.62.0 | OK |
| 8 | `api/go.mod \| golang.org/x/net@v0.55.0 \| CVE-2026-97032` | transitive | GO-2026-6617: >=0 <0.60.0 | v0.56.0=vuln v0.57.0=vuln v0.58.0=vuln v0.59.0=vuln v0.60.0=other:GO-2026-6860+GO-2026-6866 v0.61.0=other:GO-2026-6860+GO-2026-6866 v0.62.0=clean | v0.62.0 (major) | v0.62.0 | OK |
| 9 | `api/go.mod \| golang.org/x/net@v0.55.0 \| CVE-2026-97045` | transitive | GO-2026-6866: >=0 <0.62.0 | v0.56.0=vuln v0.57.0=vuln v0.58.0=vuln v0.59.0=vuln v0.60.0=vuln v0.61.0=vuln v0.62.0=clean | v0.62.0 (major) | v0.62.0 | OK |
| 10 | `api/go.mod \| golang.org/x/text@v0.37.0 \| CVE-2026-56851` | transitive | GO-2026-6629: >=0 <0.41.0 | v0.38.0=vuln v0.39.0=vuln v0.40.0=vuln v0.41.0=clean | v0.41.0 (major) | v0.41.0 | OK |
| 11 | `api/go.mod \| golang.org/x/text@v0.37.0 \| CVE-2026-56852` | transitive | GO-2026-5970: >=0 <0.39.0 | v0.38.0=vuln v0.39.0=other:GO-2026-6629 v0.40.0=other:GO-2026-6629 v0.41.0=clean | v0.41.0 (major) | v0.41.0 | OK |
| 12 | `api/go.mod \| google.golang.org/grpc@v1.81.1 \| CVE-2026-84303` | direct | GHSA-qc2q-p7wx-3px3: >=0 <1.83.1 | v1.82.0-dev=vuln v1.82.0=vuln v1.82.1=vuln v1.82.2=vuln v1.83.0-dev=vuln v1.83.0=vuln v1.83.1=other:GHSA-2v4p-qf9q-27wj+GO-2026-6443 v1.83.2=clean | v1.83.2 (minor) | v1.83.2 | OK |
| 13 | `api/go.mod \| google.golang.org/grpc@v1.81.1 \| CVE-2026-84304` | direct | GHSA-vp52-pcj8-j9qc: >=0 <1.83.1 | v1.82.0-dev=vuln v1.82.0=vuln v1.82.1=vuln v1.82.2=vuln v1.83.0-dev=vuln v1.83.0=vuln v1.83.1=other:GHSA-2v4p-qf9q-27wj+GO-2026-6443 v1.83.2=clean | v1.83.2 (minor) | v1.83.2 | OK |
| 14 | `api/go.mod \| google.golang.org/grpc@v1.81.1 \| CVE-2026-84445` | direct | GHSA-2v4p-qf9q-27wj: >=0 <1.82.2 ; >=1.83.0 <1.83.2 ; >=1.84.0-dev <1.84.0-dev.0.20260825144003-d5a41119e0e3 ; >=1.85.0-dev <1.85.0-dev.0.20260825072537-93e31b48545e | v1.82.0-dev=vuln v1.82.0=vuln v1.82.1=vuln v1.82.2=other:GHSA-qc2q-p7wx-3px3+GHSA-vp52-pcj8-j9qc+GO-2026-6348+GO-2026-6441 v1.83.0-dev=pre v1.83.0=vuln v1.83.1=vuln v1.83.2=clean | v1.83.2 (minor) | v1.83.2 | OK |
| 15 | `api/go.mod \| google.golang.org/grpc@v1.81.1 \| GHSA-hrxh-6v49-42gf` | direct | GHSA-hrxh-6v49-42gf: >=0 <1.82.1 | v1.82.0-dev=vuln v1.82.0=vuln v1.82.1=other:GHSA-2v4p-qf9q-27wj+GHSA-qc2q-p7wx-3px3+GHSA-vp52-pcj8-j9qc+GO-2026-6348+GO-2026-6441+GO-2026-6443 v1.82.2=other:GHSA-qc2q-p7wx-3px3+GHSA-vp52-pcj8-j9qc+GO-2026-6348+GO-2026-6441 v1.83.0-dev=pre v1.83.0=other:GHSA-2v4p-qf9q-27wj+GHSA-qc2q-p7wx-3px3+GHSA-vp52-pcj8-j9qc+GO-2026-6348+GO-2026-6441+GO-2026-6443 v1.83.1=other:GHSA-2v4p-qf9q-27wj+GO-2026-6443 v1.83.2=clean | v1.83.2 (minor) | v1.83.2 | OK |
| 16 | `go.mod \| golang.org/x/crypto@v0.58.0 \| GO-2026-5932` | transitive | GO-2026-5932: >=0 <0.58.1-0.20261009181718-2f1f834330b2 | v0.59.0=clean | v0.59.0 (major) | v0.59.0 | OK |


## Fix engine defects

None found. Every pinned target, bump and "no fix released" row matches the expected value.

## Observations and open questions

- Target policy. The engine's target for a row is the first version clean of every listed advisory for the package, not the minimum that fixes this advisory without introducing a new one (the brief's wording). They differ on 12 of 16 rows here; in every case the engine target equals the package-level answer (one upgrade that fixes all the package's findings), which is what a remediator applies. Pinned as is; flagged as a question, not a defect.
- Go bump labels: `v0.55.0 -> v0.62.0` is pinned as `major` (the semver 0.x rule: a 0.x minor is breaking). In Go a major is a new module path (`/v2`), and `go get` treats v0 minors as ordinary upgrades. Should Go label v0 minors `minor`? Pinned as is.
- `golang.org/x/crypto` GO-2026-5932 is fixed in a pseudo-version (`0.58.1-0.20261009181718-2f1f834330b2`); the engine proposes the next tag `v0.59.0`, which is right.

## Where to fix

`test/golden/where-to-fix.test.ts` pins `google.golang.org/grpc v1.81.1` at its `api/go.mod` require line; `// indirect` requires are transitive and get no line, and Go modules get no chains (go.mod/go.sum record no graph; `go mod graph` is not run). expected.json is unchanged.
