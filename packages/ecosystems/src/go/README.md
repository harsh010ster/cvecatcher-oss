# Go modules adapter

```ts
import { GoAdapter } from '@cvecatcher/ecosystems';
const go = new GoAdapter({ http: new FetchHttpClient(), scheme: goScheme, logger, proxyUrl: 'https://proxy.golang.org' });
go.parseManifest('go.mod', goModText);
await go.listVersions('golang.org/x/text');                // with publishedAt from /@v/<v>.info
await go.minimalSafeUpgrade({ packageName: 'golang.org/x/text', currentVersion: 'v0.3.7', advisory, otherAdvisories, now });
```

- **Registry**: GOPROXY protocol. `/@v/list` gives the tagged versions. `listVersions` also fetches `/@v/<v>.info` for
  `publishedAt`, with bounded concurrency (`infoConcurrency`, default 8). `minimalSafeUpgrade` skips the `.info` calls.
  Module paths and versions are case-encoded (`BurntSushi` -> `!burnt!sushi`). A 404 or 410 on `list` returns `[]`.
- **Retractions** are Go's "yanked". They are read from the `go.mod` of the latest release (or the latest pre-release if
  there is no release), as the go command does, and retracted versions come back with `yanked: true`. If that `go.mod` is
  missing, we assume no retractions.
- **The "v" prefix**: OSV writes Go ranges without `v` (`fixed: "0.3.8"`), while the proxy and go.mod use `v0.3.8`. The
  adapter strips `v` before every `VersionScheme` call and returns versions spelled like the caller's `currentVersion`.
  Pseudo-versions never appear in `/@v/list`. `+incompatible` versions are compared only if the injected scheme accepts them.
- **go.mod parsing** (go.mod is the source of truth; `go`/`go list` never run): `require` lines and blocks (including
  quoted paths) are read, and `// indirect` (also `// indirect; ...`) gives `direct: false`. `constraint` and `resolved` are
  both the required version, because go.mod lists the MVS build list for Go 1.17 and later. `go.sum` is not a selection list
  and is ignored.
  - `replace m [v] => m v'`: `resolved` is `v'`. `replace m [v] => other v'`: the declaration is reported under the
    replacement module and version (the code that is compiled); `constraint` keeps the required version.
  - `replace m => ../path` (local directory) and the zero pseudo-version `v0.0.0-00010101000000-000000000000`: no `resolved`,
    so it is never matched (inventory lists it as `unresolved`; dogfood prometheus had 3 false positives from this).
  - **stdlib** (OSV package `stdlib`): the `toolchain goX.Y.Z` directive gives an exact `vX.Y.Z`. A bare `go X.Y.Z` directive
    is only a minimum, so it gives `constraint: ">=vX.Y.Z"` without `resolved` (listed as a range, not matched, and reported
    as a coverage gap). Dogfood containerd: `go 1.27.0` but released with 1.27.4, which fixes all 15 stdlib advisories.
  - **Tool-only modules**: a go.mod with Go 1.24 `tool` directives and no direct requirement exists only to pin
    `go tool` binaries (Go writes all its requirements as `// indirect`, the tool's module included). Every declaration,
    stdlib included, gets `scope: 'development'` (golden grafana: `.citools/src/*/go.mod`). A module with `tool` lines and
    a direct requirement keeps the default scope: go.mod alone cannot separate tool and product dependencies there.
  - `exclude` lines are ignored (they only drop a version from MVS; go.mod already lists the result).
  - `vendor/` is the same build list as go.mod: inventory (`applyGoInventory`) attributes `vendor/modules.txt` to `go.mod` and
    drops other manifests inside a Go module's `vendor/` tree.
- **releaseNotes** returns `""`: the proxy serves none.

## Golden cases

`apps/cli/test/golden/prometheus` (5 go.mod, go.work) and `apps/cli/test/golden/grafana` (56 go.mod, 44 replaces in the
root go.mod: workspace modules at `v0.0.0`, self-replace at the zero pseudo-version, fork replaces) replay these rules
hermetically. Per go.mod, the declarations equal osv-scanner 2.7.1's package list except two documented classes: our
`stdlib` range asset (osv-scanner lists none from go.mod) and local replaces (osv-scanner lists them under the replace
path and filters them; we list them `unresolved`). `test/go/golden-shapes.test.ts` pins each shape in isolation.
