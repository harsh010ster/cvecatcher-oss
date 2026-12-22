# comply/sbom: SBOM export, signing, bundle

Every connected repository gets an SBOM without customer work: we already build an inventory per scan, and this module
turns the stored `Sbom` into standard documents.

```ts
import { exportCycloneDx16, exportSpdx23, serializeSbomDocument, signSbomExport, buildSbomBundle, buildCraSbomEvidence } from '@cvecatcher/comply';

const cdx = exportCycloneDx16(sbom, target);              // CycloneDX 1.6 JSON object
const spdx = exportSpdx23(sbom, target);                  // SPDX 2.3 JSON object
const text = serializeSbomDocument(cdx);                  // canonical JSON: same SBOM -> same bytes -> same sha256
const dsse = await signSbomExport(cdx, 'cyclonedx', sbom, target, signer); // in-toto statement in a DSSE envelope
const { zip, index } = await buildSbomBundle([{ target, sbom }, ...], { formats: ['cyclonedx', 'spdx'], generatedAt, signer });
```

HTTP: `GET /v1/sbom/repos/:targetId`, `GET /v1/sbom/repos/:targetId/cra`, `GET /v1/sbom/bundle` (apps/api/src/routes/sbom.ts).

## Design decisions

- **One model, two formats** (`model.ts`): both serializers read the same `ExportModel`, so the CycloneDX and SPDX
  documents of one SBOM always list the same components, graph, labels and gaps.
- **One component per package identity** (purl, else CPE); manifest paths are kept per component (`SrcFile` in
  CycloneDX, `sourceInfo` in SPDX). Exports re-ingest through `@cvecatcher/inventory`'s upload path to the same
  component set and direct flags: tested on every golden-corpus case.
- **Honest versions:** a range or unknown version is never written as a version; the purl loses its version and the
  bound is a property / comment (`cvecatcher:versionStatus`, `cvecatcher:versionBound`).
- **How each component was found** (`provenance.ts`): `lockfile`, `manifest`, `resolved` (computed transitive),
  `estimated` (non-exact version), `fingerprint` (vendored copy, binary, library source), `package-db` (OS packages).
  Derived from the facts the Asset already has; a contract field would make it exact (PR "Contract-change requests").
- **Dependency graph:** root -> direct components, then edges from `introducedBy` chains. A transitive component whose
  chain is unknown gets no invented parent.
- **Gaps are part of the document:** each named gap is a `cvecatcher:gap` property (CycloneDX) / document comment
  line (SPDX); `compositions` says `incomplete` when there are gaps and `unknown` otherwise; never `complete`.
- **Licences, hashes, supplier:** written where known. The Asset contract has only `vendor` (supplier); licences and
  hashes come through the optional `ComponentFacts` map until the contract carries them.
- **Deterministic:** sorted output, serial number / SPDX namespace derived from (tenant, SBOM id), time from the SBOM.
- **Signing** (`signing.ts`): the existing in-toto attestation (attestation.ts), predicate = the exported document
  (CycloneDX or SPDX predicate type), in a DSSE v1 envelope signed by an injected `Signer` (KMS in production;
  `Ed25519Signer` for tests and self-hosted). Subject = repo@commit (or image digest); an upload without a commit
  attests the document's own sha256.
- **SPDX 3.0** is not emitted: no maintained JavaScript serializer exists without a heavy new dependency.
- **Bundle** (`bundle.ts`, `zip.ts`): stored (uncompressed) zip from a 150-line writer, no dependency; byte-identical
  for identical input; `index.json` + `INDEX.md` list every active repository, including ones not scanned yet.
- **Privacy:** only package identities, versions, repo-relative manifest paths and gap texts are exported. No file
  content, tokens or runner paths (tests check every golden export).
