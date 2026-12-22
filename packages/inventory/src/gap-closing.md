# Gap closing

Every report lists what the scan could not check. WP-118 measured which gaps are most common on the golden corpus
(34 real repositories, full clones at the pinned commits), closed the top three in the inventory, and gave every
remaining gap a concrete "How to close it".

## Readers (on by default, `CdxgenRepoSourceDeps.gapReaders` turns each off)

| Reader | File | Closes | Assets |
|---|---|---|---|
| GitHub Actions | `actions.ts` | `.github/workflows/*`, `workflow-templates/`, composite `action.yml` (33 of 34 repositories) | `pkg:github/<owner>/<repo>@<ref>`, scope `build`; `docker://` steps as `oci` |
| Base images | `images.ts` | Dockerfiles (22) and compose files (13), reusing WP-47 `image-refs.ts` | `oci` (familiar name, tag); end-of-life tags as gap lines |
| Vendored JavaScript | `vendored/javascript.ts` | committed library copies (8 by name; 4 with identifiable copies) | `npm` package and version, `manifestPath` = the file |

```ts
import { applyActionsInventory, applyImageInventory, applyVendoredJavaScript, withGapFixes, gapFixSummary } from '@cvecatcher/inventory';
const { sbom: s1 } = await applyActionsInventory(sbom, { root });
const { sbom: s2, discovery } = applyImageInventory(s1, { root });
const { sbom: s3 } = await applyVendoredJavaScript(s2, { root });
const gaps = withGapFixes(s3.gaps ?? [], { imageRefs: imageTargetsOf(discovery) });
gapFixSummary(gaps).text; // "4 blind spots, 2 with a one-step fix"
```

`CdxgenRepoSource.fromDirectory` runs all three before the census, so the census no longer names the files they read,
and attaches a fix to every typed gap.

## Design decisions
- **What runs is what is recorded.** An action pinned by SHA takes the version from the pinning tool's comment
  (`@<sha> # v4.1.7`), never a guess; a moving tag (`v4`) is `range`; a branch or bare SHA is `unresolved`. A Dockerfile
  `FROM ${BASE}` without a default yields no asset, so the census keeps naming that file.
- **Evidence order for vendored JS:** banner, then content hash of the exact npm build (`KNOWN_JS_HASHES`, computed from
  the registry tarballs), then a library-specific version assignment, then a version in the file name. Look-alikes are
  excluded by name (`jquery.flot.js`, `bootstrap-slider.js`) and by content (a Laravel `resources/js/bootstrap.js`).
  A library-looking copy without a version becomes a named gap. Vendored `.js` assets never count as npm lockfile
  coverage in the census.
- **End of life** is a small dated table (`IMAGE_EOL`, `IMAGE_EOL_AS_OF`) compared with the SBOM's `generatedAt`, so a
  scan is deterministic; only Docker Hub official images are judged.
- **Fix hints** (`gap-fixes.ts`) are one calm sentence with the exact command, file, setting or image targets, and a
  `oneStep` flag for "N blind spots, M with a one-step fix". They ride on the typed gap as `fix` until the contract has
  `CoverageGap.fix`. A guard test runs every gap line of the golden corpus and every census reason through it.
- **Not done here (contracts):** GitHub Actions advisories need an `Ecosystem` member; the matcher semantics are ready in
  `@cvecatcher/ecosystems` (`matchActionAdvisories`). Until then the matcher names these assets as not checked.
