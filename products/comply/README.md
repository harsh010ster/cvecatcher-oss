# @cvecatcher/comply

Comply gives auditors and regulators evidence from data cvecatcher already holds. Every export is a **pure,
deterministic function** of its input: same input gives byte-identical output via `canonicalJson`, and output
never depends on input order. Nothing here does I/O, except `exportAuditJsonl`, which reads through the
`AuditLog` interface.

| Deliverable | API |
|---|---|
| OpenVEX v0.2.0 (`VexBuilder` contract) | `new OpenVexBuilder().build(findings, { author, timestamp, docId })`, `serializeOpenVex(doc)` |
| CycloneDX 1.6 VEX | `exportCycloneDxVex(findings, { timestamp, docId })`, `serializeCycloneDx(bom)` |
| SBOM attestation (in-toto Statement v1, CycloneDX predicate, unsigned) | `buildSbomAttestation(sbom, target)`, `sbomToCycloneDx(sbom, target)` |
| CRA Art. 14 report drafts | `assessCraReport(input)` returns `{ required: false, reasons }` or `{ required: true, reasons, draft }` |
| SLA metrics | `computeSlaMetrics(findings, { asOf, slaDays? })` |
| Audit export | `exportAuditJsonl(auditLog, tenantId, { pageSize?, logger? })`, `verifyAuditJsonl(tenantId, jsonl)` |

## Usage

```ts
import { OpenVexBuilder, serializeOpenVex, assessCraReport, computeSlaMetrics, exportAuditJsonl } from '@cvecatcher/comply';

const vexJson = serializeOpenVex(new OpenVexBuilder().build(findings, { author: 'Acme PSIRT', timestamp, docId: 'https://vex.acme.example/2026-11-28' }));
await dependencyTrack.pushVex(ctx, target, vexJson);

const cra = assessCraReport({ finding, advisory, manufacturer, product, awareAt, memberStates: ['DE', 'FR'] });
if (cra.required) save(cra.draft.markdown.full); // a human reviews it and submits it via the ENISA SRP

const sla = computeSlaMetrics(findings, { asOf: workflowNow });
const { jsonl, summary } = await exportAuditJsonl(auditLog, ctx.tenantId, { logger: ctx.logger });
```

## Design decisions

### VEX
- **The finding state decides the status; the verdict only adds detail.**
  - `NOT_AFFECTED` maps to `not_affected` and `FIXED` to `fixed`.
  - `NEW` and `NEEDS_HUMAN` map to `under_investigation`.
  - All other states map to `affected`. That includes `AUTO_MERGED`, because the fix is not confirmed until the next inventory run.
- **`impact_statement`** is built from the verdict evidence: kind, `file:line` and detail, sorted. It adds a provenance sentence:
  - AI verdicts are labelled **"AI-assisted analysis"**, with the analyzer, model and confidence.
  - Human verdicts say "confirmed by a human reviewer". The `actorRef` is never emitted.
  - `not_affected` without a justification still gets an impact statement, because OpenVEX requires one of the two.
- **`action_statement`** (required for `affected`) names the minimal safe upgrade when one is known. Remediation URLs are left out because they are customer-confidential.
- **Product id:** the purl, else the CPE, else `urn:cvecatcher:asset:<assetId>`. Statements are sorted, and identical statements (for example the same advisory and product owned by two teams) are de-duplicated.
- **CycloneDX** is emitted as a "BOM with embedded VEX": the affected components plus `vulnerabilities[].analysis`.
  - States map as `affected` → `exploitable`, `fixed` → `resolved` and `under_investigation` → `in_triage`.
  - `response: ["update"]` is set when a fix is known.
  - AI-derived analyses carry the property `cvecatcher:aiDerived`.
  - The `serialNumber` is a deterministic UUID derived from `docId`.
- **Justification mapping** (there is no 1:1 mapping between OpenVEX and CycloneDX justifications):

  | OpenVEX | CycloneDX | Why |
  |---|---|---|
  | `component_not_present` | `code_not_present` | Closest equivalent |
  | `vulnerable_code_not_present` | `code_not_present` | Same meaning |
  | `vulnerable_code_not_in_execute_path` | `code_not_reachable` | Same meaning |
  | `vulnerable_code_cannot_be_controlled_by_adversary` | `requires_environment` | Exploit needs conditions the adversary cannot create |
  | `inline_mitigations_already_exist` | `protected_by_mitigating_control` | Same meaning |

### SBOM attestation
- **Format:** an in-toto Statement v1 (`https://in-toto.io/Statement/v1`) with `predicateType: https://cyclonedx.org/bom`. The predicate is a CycloneDX 1.6 BOM of the target, with the target as `metadata.component`.
- **The subject digest comes from `Sbom.sourceRevision`:**
  - `sha256:`/`sha512:` image digests are used as they are.
  - A full git SHA (40 or 64 hex) becomes `gitCommit`.
  - Anything else is rejected: we never invent a digest.
- **Signing is not done here.** It is out of scope for WP-19; wrap the statement in DSSE and sign it with cosign/Sigstore later.

### CRA report draft
- **When a report is required:** `assessCraReport` returns `required: true` only when there is an **actively-exploited signal** and the finding is not `NOT_AFFECTED`. A signal is any of:
  - `advisory.kev`
  - `finding.priority.factors.kev`
  - caller-supplied `exploitationEvidence`

  A KEV listing is treated as "reliable evidence that a malicious actor has exploited it" (Art. 3(42)). The manufacturer still has to confirm the vulnerability is contained in *their* product.
- **No clock:** deadlines are computed only from caller-supplied timestamps.
  - Early warning: `awareAt + 24h`.
  - Vulnerability notification: `awareAt + 72h`.
  - Final report: `correctiveMeasure.availableAt + 14 days`. It stays `null` until the manufacturer's own corrective measure exists. An upstream fix is listed, but it does not start the clock.
- **Output:** each stage is a typed object plus markdown (per stage and combined). The draft is labelled `aiDerived` when the verdict came from AI.
- **Sensitivity** is expressed as a TLP label, defaulting to `TLP:AMBER`.
- **Submission is manual and done by a human.** The ENISA SRP had no API at launch.
- **No personal data:** the manufacturer contact must be a functional mailbox (PSIRT), not a person.

**Field mapping to Regulation (EU) 2024/2847, Art. 14:**

| Stage | Article | Deadline | Draft fields |
|---|---|---|---|
| Early warning | Art. 14(2)(a) | Without undue delay, within **24 h** of awareness | `earlyWarning.memberStates` (Member States where the product is made available), vulnerability id, exploitation signals |
| Vulnerability notification | Art. 14(2)(b) | Within **72 h** | Product and affected-component info, `natureOfExploitAndVulnerability`, `correctiveMeasuresTaken`, `userMitigations`, `sensitivity` |
| Final report | Art. 14(2)(c) | Within **14 days** after a corrective or mitigating measure is available | `description`, `severity` (CVSS, tier, ransomware use), `impact`, `maliciousActorInfo`, `securityUpdate` |
| Inform users | Art. 14(8) | After awareness | `userInformation` |

**Who receives it:** notifications go to the CSIRT designated as coordinator in the Member State of the manufacturer's main establishment (Art. 14(7)). It is `submission.coordinatorCsirtMemberState`, taken from `manufacturer.mainEstablishment`. ENISA receives it at the same time through the Single Reporting Platform (Art. 14(1), Art. 16).

**Dates:** Art. 14 applies from **11 September 2026** (Art. 71(2)). It also covers products placed on the market before 11 December 2027 (Art. 69(3)).

**Not covered:** severe incidents (Art. 14(3)–(5): 24 h / 72 h / one month). cvecatcher findings are vulnerabilities, not incidents.

**Sources** (researched 2026-11-28):
- Regulation (EU) 2024/2847, Art. 3(42), 14, 16, 69, 71: https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32024R2847 (text read via the mirror https://www.cyberresilienceact.eu/the-cyber-resilience-act/)
- European Commission, CRA reporting obligations: https://digital-strategy.ec.europa.eu/en/policies/cra-reporting
- ENISA, "The CRA Single Reporting Platform is launched": https://www.enisa.europa.eu/news/the-cra-single-reporting-platform-is-launched
- ENISA SRP FAQ (no API at the initial release; example fields CVE ID, EUVD ID, exploitation details, severity): https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp/frequently-asked-questions
- SRP portal: https://portal.cra-srp.enisa.europa.eu/

**Not verified:**
- Whether an Art. 14(10) implementing act on the notification format has been adopted. None was found.
- The exact SRP field glossary. Field names here follow the Regulation's wording, not the SRP form.

### SLA metrics
- **Per tier, overall and per team** (teams sorted), the report gives:
  - `open` and `openOverdue` (open longer than the tier SLA at `asOf`)
  - `oldestOpenAgeHours`
  - `fixed` and `notAffected`
  - `mttrHours`, `medianTtrHours` and `fixedWithinSlaRatio`
- **What MTTR counts:** only `FIXED` findings, because MTTR means time to *remediate*. `NOT_AFFECTED` findings are triage outcomes and are counted separately.
- **Default SLAs** (days): critical 7, high 30, medium 90, low 180. They can be overridden.
- **Limitation:** time-to-remediate is `updatedAt - createdAt`, because `Finding` has no `fixedAt`. See the contract-change requests below.
- **Callers pass `asOf`.** Workflows use workflow time, never `Date.now()`.

### Audit export
- **Output:** one `canonicalJson(event)` per line, ascending `seq`, paged through `AuditLog.list`.
- **Summary:**
  - count and seq/at range
  - `headHash`: pin it in WORM storage to detect later truncation
  - `fileSha256`
  - an independent chain recomputation that reports `seq_gap`, `prev_hash_mismatch`, `hash_mismatch` or `tenant_mismatch`
  - the store's own `verify()` result
- **Offline checks:** `verifyAuditJsonl` lets an auditor re-check an exported file.
- **Personal data:** events carry only `personal_refs` ids. Only counts and flags are logged.

## Contract-change requests (worked around locally)
1. **`Finding.fixedAt` (or a state-transition history).** MTTR is approximated with `updatedAt`.
2. **`auditHash` / `GENESIS_HASH` exported from the main `@cvecatcher/contracts` entry.** Today they live only in `fakes`, so `audit/export.ts` duplicates the formula.
3. **CRA domain types.** The domain has no manufacturer, Member-State availability or "became aware of exploitation" timestamp on a target or finding, so the caller passes them as `CraReportInput`.
4. **`OpenVexStatement.status_notes` and `products[].subcomponents`.** The AI label is placed in `impact_statement` for now. `subcomponents` would allow the standard "product X, subcomponent purl Y" shape.

## Tests
`pnpm --filter @cvecatcher/comply test` runs:
- `vexBuilderConformance` and `auditLogConformance` (for the export source fake)
- snapshot tests for OpenVEX, CycloneDX, in-toto and CRA markdown output
- order-independence and determinism checks
- tamper, gap and malformed-input detection for the audit export
