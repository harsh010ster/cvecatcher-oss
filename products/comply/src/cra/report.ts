/**
 * EU Cyber Resilience Act (Regulation (EU) 2024/2847) Article 14(1)-(2) notification drafts for actively
 * exploited vulnerabilities. Sources and the field-by-field mapping are in products/comply/README.md.
 *
 * Pure and deterministic: there is no clock. Deadlines are computed from `awareAt`, which the caller supplies.
 * The output is a DRAFT for a human to review and submit via the ENISA Single Reporting Platform (SRP);
 * the SRP had no API at launch (ENISA SRP FAQ 15), so nothing here submits anything.
 */
import type { Advisory, CvssScore, Finding, PriorityTier } from '@cvecatcher/contracts';
import { addHours, sortedUnique } from '../util.js';
import { AI_ASSISTED_LABEL, impactStatement } from '../vex/openvex.js';

export const CRA_LEGAL_BASIS = 'Regulation (EU) 2024/2847 (Cyber Resilience Act), Article 14(1)-(2)';
export const ENISA_SRP_URL = 'https://portal.cra-srp.enisa.europa.eu/';
export const EARLY_WARNING_HOURS = 24;
export const NOTIFICATION_HOURS = 72;
export const FINAL_REPORT_DAYS_AFTER_MEASURE = 14;

/** Traffic Light Protocol label used to express "how sensitive the manufacturer considers the information" (Art. 14(2)(b)). */
export type Sensitivity = 'TLP:CLEAR' | 'TLP:GREEN' | 'TLP:AMBER' | 'TLP:AMBER+STRICT' | 'TLP:RED';

export interface CraManufacturer {
  /** Legal name of the manufacturer. */
  name: string;
  /** ISO 3166-1 alpha-2 code of the main establishment; selects the CSIRT designated as coordinator (Art. 14(7)). */
  mainEstablishment: string;
  /** Functional contact (e.g. a PSIRT mailbox). Must not be a named person: comply never handles personal data. */
  contactPoint: string;
}

export interface CraProductInfo {
  name: string;
  version?: string;
  description?: string;
}

export interface CorrectiveMeasure {
  /** When the corrective or mitigating measure became available; starts the 14-day final-report clock. */
  availableAt: string;
  description: string;
}

export interface CraReportInput {
  finding: Finding;
  advisory: Advisory;
  manufacturer: CraManufacturer;
  product: CraProductInfo;
  /** When the manufacturer became aware of the active exploitation (starts the 24h and 72h clocks). */
  awareAt: string;
  /** ISO 3166-1 alpha-2 codes of the Member States where the product has been made available (Art. 14(2)(a)). */
  memberStates: string[];
  /** Reliable evidence of exploitation beyond KEV (Art. 3(42)), e.g. "observed in honeypot", vendor PSIRT advisory. */
  exploitationEvidence?: string;
  /** The manufacturer's own corrective measure (product update). Without it the final report has no due date yet. */
  correctiveMeasure?: CorrectiveMeasure;
  /** Extra mitigations users can apply (Art. 14(2)(b)). */
  userMitigations?: string[];
  maliciousActorInfo?: string;
  sensitivity?: Sensitivity;
  /** EU Vulnerability Database id, if one has been assigned. */
  euvdId?: string;
}

export interface EarlyWarningDraft {
  stage: 'early_warning';
  article: 'Art. 14(2)(a)';
  dueAt: string;
  vulnerabilityId: string;
  memberStates: string[];
}

export interface VulnerabilityNotificationDraft {
  stage: 'vulnerability_notification';
  article: 'Art. 14(2)(b)';
  dueAt: string;
  product: CraProductInfo & { affectedComponent: { name: string; version: string; purl?: string; cpe?: string } };
  natureOfExploitAndVulnerability: string;
  correctiveMeasuresTaken: string[];
  userMitigations: string[];
  sensitivity: Sensitivity;
}

export interface FinalReportDraft {
  stage: 'final_report';
  article: 'Art. 14(2)(c)';
  /** null until a corrective or mitigating measure is available. */
  dueAt: string | null;
  dueAtNote: string;
  description: string;
  severity: { cvss: CvssScore[]; priorityTier: PriorityTier; priorityScore: number; knownRansomwareUse: boolean };
  impact: string;
  maliciousActorInfo: string;
  securityUpdate: string;
}

export interface CraReportDraft {
  kind: 'actively_exploited_vulnerability';
  legalBasis: string;
  submission: { channel: 'ENISA Single Reporting Platform'; url: string; coordinatorCsirtMemberState: string };
  manufacturer: CraManufacturer;
  vulnerability: { id: string; aliases: string[]; euvdId?: string; summary: string };
  findingId: string;
  awareAt: string;
  exploitationSignals: string[];
  earlyWarning: EarlyWarningDraft;
  notification: VulnerabilityNotificationDraft;
  finalReport: FinalReportDraft;
  /** Art. 14(8): impacted users must be informed; this is the suggested text. */
  userInformation: string;
  /** True if any analysis in the draft is AI-derived (verdict.source === 'ai'). */
  aiDerived: boolean;
  markdown: { earlyWarning: string; notification: string; finalReport: string; full: string };
}

export type CraAssessment = { required: false; reasons: string[] } | { required: true; reasons: string[]; draft: CraReportDraft };

export class CraInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CraInputError';
  }
}

const ISO2 = /^[A-Z]{2}$/;

/** Collects the actively-exploited signals present on the finding/advisory. */
export function exploitationSignals(input: Pick<CraReportInput, 'finding' | 'advisory' | 'exploitationEvidence'>): string[] {
  const s: string[] = [];
  if (input.advisory.kev) s.push(`CISA KEV listing (added ${input.advisory.kev.dateAdded})`);
  else if (input.finding.priority.factors.kev) s.push('CISA KEV listing (from priority factors)');
  if (input.exploitationEvidence) s.push(`Manufacturer evidence: ${input.exploitationEvidence}`);
  return s;
}

function validate(input: CraReportInput): void {
  const { finding, advisory } = input;
  if (finding.advisoryId !== advisory.id && !advisory.aliases.includes(finding.advisoryId)) {
    throw new CraInputError('advisory does not match the finding');
  }
  if (Number.isNaN(Date.parse(input.awareAt))) throw new CraInputError('awareAt must be an ISO-8601 timestamp');
  if (input.correctiveMeasure && Number.isNaN(Date.parse(input.correctiveMeasure.availableAt))) {
    throw new CraInputError('correctiveMeasure.availableAt must be an ISO-8601 timestamp');
  }
  for (const ms of [...input.memberStates, input.manufacturer.mainEstablishment]) {
    if (!ISO2.test(ms)) throw new CraInputError(`not an ISO 3166-1 alpha-2 code: ${ms}`);
  }
}

/**
 * Decides whether Art. 14(1) applies to this finding and, if so, drafts all three stages.
 * Not required when there is no actively-exploited signal or the product is not affected.
 */
export function assessCraReport(input: CraReportInput): CraAssessment {
  validate(input);
  const signals = exploitationSignals(input);
  if (signals.length === 0) {
    return { required: false, reasons: ['No actively-exploited signal (KEV or manufacturer evidence); Art. 14(1) does not apply.'] };
  }
  if (input.finding.state === 'NOT_AFFECTED') {
    const reasons = ['Finding is NOT_AFFECTED: the vulnerability is not exploitable in this product.'];
    if (input.finding.verdict?.source === 'ai') reasons.push(`${AI_ASSISTED_LABEL}: confirm the not-affected verdict with a human before relying on it.`);
    return { required: false, reasons };
  }
  return { required: true, reasons: signals, draft: buildCraReportDraft(input, signals) };
}

function natureOf(input: CraReportInput): string {
  const { advisory, finding } = input;
  const parts = [`${advisory.id}: ${advisory.summary}.`];
  parts.push(`Vulnerable component ${finding.asset.name} ${finding.asset.version}${finding.asset.location.direct ? ' (direct dependency)' : ' (transitive dependency)'}.`);
  parts.push(`Exploitation: ${exploitationSignals(input).join('; ')}.`);
  const impact = impactStatement(finding.verdict);
  if (impact) parts.push(impact);
  return parts.join(' ');
}

function securityUpdateText(input: CraReportInput): string {
  if (input.correctiveMeasure) return input.correctiveMeasure.description;
  const fix = input.finding.fix;
  if (fix) return `Pending manufacturer update. Upstream fix: ${input.finding.asset.name} ${fix.targetVersion} (available since ${fix.foundAt}).`;
  return 'No corrective measure available yet.';
}

export function buildCraReportDraft(input: CraReportInput, signals = exploitationSignals(input)): CraReportDraft {
  validate(input);
  const { finding, advisory } = input;
  const memberStates = sortedUnique(input.memberStates);
  const aliases = sortedUnique([...advisory.aliases, ...finding.aliases, advisory.id].filter((a) => a !== finding.advisoryId));
  const aiDerived = finding.verdict?.source === 'ai';

  const measuresTaken: string[] = [];
  if (input.correctiveMeasure) measuresTaken.push(`${input.correctiveMeasure.description} (available ${input.correctiveMeasure.availableAt})`);
  if (finding.remediation) measuresTaken.push(`Remediation ${finding.remediation.kind} opened via ${finding.remediation.remediator}.`);
  if (finding.fix) measuresTaken.push(`Upgrade of ${finding.asset.name} from ${finding.fix.currentVersion} to ${finding.fix.targetVersion} identified.`);

  const userMitigations = [...(input.userMitigations ?? [])];
  if (finding.fix) userMitigations.push(`Update to a product version that ships ${finding.asset.name} >= ${finding.fix.targetVersion}.`);

  const finalDue = input.correctiveMeasure ? addHours(input.correctiveMeasure.availableAt, FINAL_REPORT_DAYS_AFTER_MEASURE * 24) : null;
  const impact = impactStatement(finding.verdict) ?? `Priority ${finding.priority.tier} (score ${finding.priority.score}); exploitability analysis pending.`;

  const draft: Omit<CraReportDraft, 'markdown'> = {
    kind: 'actively_exploited_vulnerability',
    legalBasis: CRA_LEGAL_BASIS,
    submission: { channel: 'ENISA Single Reporting Platform', url: ENISA_SRP_URL, coordinatorCsirtMemberState: input.manufacturer.mainEstablishment },
    manufacturer: input.manufacturer,
    vulnerability: { id: finding.advisoryId, aliases, ...(input.euvdId ? { euvdId: input.euvdId } : {}), summary: advisory.summary },
    findingId: finding.id,
    awareAt: new Date(Date.parse(input.awareAt)).toISOString(),
    exploitationSignals: signals,
    earlyWarning: {
      stage: 'early_warning',
      article: 'Art. 14(2)(a)',
      dueAt: addHours(input.awareAt, EARLY_WARNING_HOURS),
      vulnerabilityId: finding.advisoryId,
      memberStates,
    },
    notification: {
      stage: 'vulnerability_notification',
      article: 'Art. 14(2)(b)',
      dueAt: addHours(input.awareAt, NOTIFICATION_HOURS),
      product: {
        ...input.product,
        affectedComponent: {
          name: finding.asset.name,
          version: finding.asset.version,
          ...(finding.asset.purl ? { purl: finding.asset.purl } : {}),
          ...(finding.asset.cpe ? { cpe: finding.asset.cpe } : {}),
        },
      },
      natureOfExploitAndVulnerability: natureOf(input),
      correctiveMeasuresTaken: measuresTaken,
      userMitigations,
      sensitivity: input.sensitivity ?? 'TLP:AMBER',
    },
    finalReport: {
      stage: 'final_report',
      article: 'Art. 14(2)(c)',
      dueAt: finalDue,
      dueAtNote: finalDue
        ? `${FINAL_REPORT_DAYS_AFTER_MEASURE} days after the corrective measure became available.`
        : `Due ${FINAL_REPORT_DAYS_AFTER_MEASURE} days after a corrective or mitigating measure is available; not yet available.`,
      description: `${advisory.id}: ${advisory.summary}${advisory.details ? `. ${advisory.details}` : ''}`,
      severity: {
        cvss: [...advisory.cvss].sort((a, b) => (a.version < b.version ? -1 : a.version > b.version ? 1 : 0)),
        priorityTier: finding.priority.tier,
        priorityScore: finding.priority.score,
        knownRansomwareUse: advisory.kev?.knownRansomwareUse ?? false,
      },
      impact,
      maliciousActorInfo: input.maliciousActorInfo ?? (advisory.kev?.knownRansomwareUse ? 'Known use in ransomware campaigns (CISA KEV).' : 'No information available.'),
      securityUpdate: securityUpdateText(input),
    },
    userInformation:
      `${input.product.name}${input.product.version ? ` ${input.product.version}` : ''} contains ${finding.asset.name} ${finding.asset.version}, ` +
      `affected by actively exploited vulnerability ${finding.advisoryId}. ` +
      (userMitigations.length ? `Recommended action: ${userMitigations.join(' ')}` : 'A corrective update is being prepared.'),
    aiDerived,
  };
  return { ...draft, markdown: renderCraMarkdown(draft) };
}

function list(items: readonly string[]): string {
  return items.length ? items.map((i) => `- ${i}`).join('\n') : '- (none)';
}

function header(title: string, d: Omit<CraReportDraft, 'markdown'>): string[] {
  const lines = [
    `## ${title}`,
    '',
    `> DRAFT generated by cvecatcher Comply. Review before submitting via the ENISA Single Reporting Platform (${d.submission.url}), ` +
      `CSIRT coordinator: ${d.submission.coordinatorCsirtMemberState}. Legal basis: ${d.legalBasis}.`,
  ];
  if (d.aiDerived) lines.push(`> ${AI_ASSISTED_LABEL}: parts of this draft are based on an AI-derived verdict and must be verified by a human.`);
  lines.push('', `- Manufacturer: ${d.manufacturer.name} (contact: ${d.manufacturer.contactPoint})`, `- Vulnerability: ${d.vulnerability.id}${d.vulnerability.aliases.length ? ` (aliases: ${d.vulnerability.aliases.join(', ')})` : ''}`);
  if (d.vulnerability.euvdId) lines.push(`- EUVD id: ${d.vulnerability.euvdId}`);
  lines.push(`- Aware since: ${d.awareAt}`);
  return lines;
}

export function renderCraMarkdown(d: Omit<CraReportDraft, 'markdown'>): CraReportDraft['markdown'] {
  const ew = d.earlyWarning;
  const n = d.notification;
  const fr = d.finalReport;
  const earlyWarning = [
    ...header('Early warning (24 hours)', d),
    `- Article: ${ew.article}`,
    `- Due: ${ew.dueAt}`,
    `- Member States where the product is made available: ${ew.memberStates.length ? ew.memberStates.join(', ') : '(none recorded)'}`,
    '- Exploitation signals:',
    ...d.exploitationSignals.map((x) => `  - ${x}`),
  ].join('\n');
  const c = n.product.affectedComponent;
  const notification = [
    ...header('Vulnerability notification (72 hours)', d),
    `- Article: ${n.article}`,
    `- Due: ${n.dueAt}`,
    `- Product: ${n.product.name}${n.product.version ? ` ${n.product.version}` : ''}${n.product.description ? `: ${n.product.description}` : ''}`,
    `- Affected component: ${c.name} ${c.version}${c.purl ? ` (${c.purl})` : ''}`,
    `- Sensitivity: ${n.sensitivity}`,
    '',
    '### General nature of the exploit and the vulnerability',
    n.natureOfExploitAndVulnerability,
    '',
    '### Corrective or mitigating measures taken',
    list(n.correctiveMeasuresTaken),
    '',
    '### Corrective or mitigating measures users can take',
    list(n.userMitigations),
  ].join('\n');
  const finalReport = [
    ...header('Final report', d),
    `- Article: ${fr.article}`,
    `- Due: ${fr.dueAt ?? 'not yet determined'} (${fr.dueAtNote})`,
    '',
    '### Description, severity and impact',
    fr.description,
    '',
    `- Priority: ${fr.severity.priorityTier} (score ${fr.severity.priorityScore})`,
    ...fr.severity.cvss.map((s) => `- CVSS ${s.version}: ${s.score ?? 'n/a'} (${s.vector})`),
    `- Known ransomware use: ${fr.severity.knownRansomwareUse ? 'yes' : 'no'}`,
    `- Impact: ${fr.impact}`,
    '',
    '### Malicious actor',
    fr.maliciousActorInfo,
    '',
    '### Security update or other corrective measures',
    fr.securityUpdate,
    '',
    '### Information to impacted users (Art. 14(8))',
    d.userInformation,
  ].join('\n');
  return { earlyWarning, notification, finalReport, full: [`# CRA Article 14 report: ${d.vulnerability.id}`, earlyWarning, notification, finalReport].join('\n\n') + '\n' };
}
