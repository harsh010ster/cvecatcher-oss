# GitHub Actions advisories

The inventory (`@cvecatcher/inventory`, `actions.ts`) turns every remote `uses:` reference in `.github/workflows/*`,
`workflow-templates/` and composite `action.yml` files into an asset `pkg:github/<owner>/<repo>@<ref>` attributed to
the workflow file. This module matches those assets against OSV records of the "GitHub Actions" ecosystem (GHSA
`actions`), pure and deterministic:

```ts
import { matchActionAdvisories } from '@cvecatcher/ecosystems';
const findings = matchActionAdvisories(sbom.components, osvRecordsFromTheGitHubActionsDump);
```

Design decisions:
- **What runs is what is matched.** A full tag (`v4.1.7`) or a SHA pin with the pinning tool's version comment
  (`@<sha> # v4.1.7`) is exact. A moving tag (`v4`) runs the newest release of its line, so it is affected only when an
  affected interval covers the whole line with no fix inside it. A branch, a bare SHA or an expression is never
  matched; the inventory marks it `unresolved` and coverage counts it.
- **Sub-path actions** (`github/codeql-action/init`) match advisories of their repository (`github/codeql-action`),
  as OSV names them.
- **Not in the main matcher yet:** `Ecosystem` has no GitHub Actions member (contracts change requested in the WP-118
  PR). Once it exists, the integrator adds the OSV dump name and routes these assets here (or ports the semantics).
