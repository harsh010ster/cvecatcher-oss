# @cvecatcher/reachability

Deterministic reachability: prove whether vulnerable code is called **before** anyone (or any AI) looks at a finding.

## Usage

```ts
import { createReachabilityRegistry, runReachabilityChain } from '@cvecatcher/reachability';
import { NodeCommandRunner } from '@cvecatcher/platform-core';

const registry = createReachabilityRegistry({
  runner: new NodeCommandRunner(),
  govulncheck: { timeoutMs: 10 * 60_000 },
  osvCallAnalysis: { languages: ['go', 'rust'] },
  extra: [aiReachability], // optional fallback from @cvecatcher/ai
});

// In an activity, after the target is checked out at sbom.sourceRevision:
const verdict = await runReachabilityChain(registry.list(), { ctx, finding, advisory, checkoutPath });
```

## Analyzers

| key | supports | command (cwd = `checkoutPath`) |
|---|---|---|
| `govulncheck` | Go assets (`ecosystem: 'go'` or `pkg:golang/`) with a checkout | `govulncheck -json ./...` |
| `osv-callanalysis` | Go and Rust (`cargo`) assets with a checkout | `osv-scanner scan source --recursive --format json --call-analysis=go --call-analysis=rust .` |

Both are `source: 'deterministic'`, `confidence: 1`, and return `null` (inconclusive) rather than guessing.

### govulncheck
The output is a stream of indented JSON `Message` objects (`config`, `progress`, `SBOM`, `osv`, `finding`) in any order.
The advisory is matched to Go vuln DB entries through `id` + `aliases` (CVE/GHSA/GO, case-insensitive). Then only the findings whose vulnerable frame (`trace[0]`) is in the asset's module count:

| govulncheck evidence | verdict | justification |
|---|---|---|
| a `trace[0]` with a `function` | `affected`, with one `call_path` evidence per trace (entry point → … → vulnerable symbol, file/line of the entry frame) | — |
| package-level findings only | `not_affected` | `vulnerable_code_not_in_execute_path` |
| module-level findings only (required, never imported, so not compiled in) | `not_affected` | `vulnerable_code_not_present` |
| advisory not in the Go DB, no finding for this module, non-symbol scan level or non-source mode, exit code ≠ 0, unparseable output | `null` | — |

### osv-scanner call analysis
osv-scanner (v2) runs call analysis for Go (via govulncheck) and Rust (experimental, needs cargo). For the asset's package (name, ecosystem and version, ignoring a leading `v`), and the group whose `ids`/`aliases` match the advisory, the analyzer reads `groups[].experimentalAnalysis[id]`:
- `called: true` → `affected`. If several lockfiles report the package and any of them says called, the verdict is affected.
- `called: false` → `not_affected` / `vulnerable_code_not_in_execute_path`. When every result also has `unimported: true`, the justification is `vulnerable_code_not_present`.
- Package or group missing, no `experimentalAnalysis` (no function info), an exit code other than 0 or 1 (128 = no packages, 127 = error), or unparseable output → `null`.

### Chain
`runReachabilityChain(analyzers, req)` tries the supported analyzers in order, and the first non-null verdict wins. An analyzer that throws counts as inconclusive, so a broken tool never blocks the AI fallback. If nothing is conclusive, it returns `needs_human` with `analyzer: 'chain'`, `confidence: 0`, and a note listing the analyzers it tried, the ones that failed and the ones that were unsupported.

## Design decisions
- **inputHash** = `sha256Hex(canonicalJson({ analyzer, input, ...extras }))`. `input` (`reachabilityInput(req)`) holds the finding, the advisory (id, sorted aliases, modified, vulnerable symbols) and the asset coordinates. It deliberately excludes `checkoutPath`, which is a per-run temp dir. Tool analyzers add `toolOutputSha256`, so a changed vuln DB or a changed code base gives a new hash. The chain hash adds the ordered analyzer keys.
- **Determinism:** evidence is deduplicated and sorted, and id lists are sorted. Identical tool output gives a byte-identical verdict.
- **Governance:** stderr and error messages are never logged, because compile errors and tool output can quote source. The logs carry only the analyzer key, finding id, exit code, error class and counts. Absolute file positions outside the checkout (module cache, home dirs) are dropped from evidence.
- **Tests** are hermetic: recorded govulncheck/osv-scanner output in `test/fixtures` is replayed with `ScriptedCommandRunner`.
