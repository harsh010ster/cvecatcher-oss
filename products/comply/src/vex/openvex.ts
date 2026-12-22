import type { Evidence, Finding, OpenVexDocument, OpenVexStatement, Verdict, VexBuilder } from '@cvecatcher/contracts';
import { canonicalJson } from '@cvecatcher/contracts';
import { cmp, productId, sortedUnique } from '../util.js';

export type OpenVexStatus = OpenVexStatement['status'];

/** Label appended whenever a verdict came from the AI analyzer (EU AI Act transparency). */
export const AI_ASSISTED_LABEL = 'AI-assisted analysis';

/** Finding state -> OpenVEX status. The finding state is the source of truth; the verdict only adds detail. */
export function vexStatusFor(f: Finding): OpenVexStatus {
  switch (f.state) {
    case 'NOT_AFFECTED':
      return 'not_affected';
    case 'FIXED':
      return 'fixed';
    case 'NEW':
    case 'NEEDS_HUMAN':
      return 'under_investigation';
    // AUTO_MERGED is not yet confirmed by a fresh inventory run, so it stays "affected" until FIXED.
    case 'AFFECTED':
    case 'FIX_AVAILABLE':
    case 'PR_OPEN':
    case 'AWAITING_REVIEW':
    case 'AUTO_MERGED':
      return 'affected';
  }
}

function evidenceLine(e: Evidence): string {
  const loc = e.file ? ` ${e.file}${e.line !== undefined ? `:${e.line}` : ''}` : '';
  return `${e.kind}${loc}: ${e.detail}`;
}

function sortEvidence(ev: readonly Evidence[]): Evidence[] {
  return [...ev].sort((a, b) => cmp(canonicalJson(a), canonicalJson(b)));
}

/**
 * Human-readable impact statement built from verdict evidence.
 * Only evidence kinds, file:line references and details are used (never actorRef: that is personal data).
 */
export function impactStatement(v: Verdict | undefined): string | undefined {
  if (!v) return undefined;
  const parts: string[] = [];
  const ev = sortEvidence(v.evidence);
  if (ev.length) parts.push(`Evidence: ${ev.map(evidenceLine).join('; ')}.`);
  if (v.source === 'ai') {
    const model = v.modelId ? `, model ${v.modelId}` : '';
    parts.push(`${AI_ASSISTED_LABEL} (analyzer ${v.analyzer}${model}, confidence ${v.confidence}).`);
  } else if (v.source === 'human') {
    parts.push('Verdict confirmed by a human reviewer.');
  } else {
    parts.push(`Deterministic analysis (analyzer ${v.analyzer}).`);
  }
  return parts.join(' ');
}

function actionStatement(f: Finding): string {
  if (f.fix) return `Upgrade ${f.asset.name} from ${f.fix.currentVersion} to ${f.fix.targetVersion} (${f.fix.bump}).`;
  // contracts v0.5 fixStatus: only claim "no fix" when the advisory data says so (owner decision: no-fix lane).
  if (f.fixStatus === 'not-released') return `No fix has been released for ${f.asset.name} yet; it is tracked and will be updated as soon as one is. Mitigate or accept the risk meanwhile.`;
  if (f.fixStatus === 'released') return `A fix has been released upstream; the upgrade path (package or base-image update) is being determined.`;
  return 'No fixed version is available yet; the vendor is tracking an upstream fix.';
}

export function statementFor(f: Finding): OpenVexStatement {
  const status = vexStatusFor(f);
  const aliases = sortedUnique(f.aliases.filter((a) => a !== f.advisoryId));
  const s: OpenVexStatement = {
    vulnerability: aliases.length ? { name: f.advisoryId, aliases } : { name: f.advisoryId },
    products: [{ '@id': productId(f.asset) }],
    status,
    timestamp: f.updatedAt,
  };
  const impact = impactStatement(f.verdict);
  if (status === 'not_affected') {
    if (f.verdict?.justification) s.justification = f.verdict.justification;
    // OpenVEX requires a justification or an impact_statement for not_affected.
    s.impact_statement = impact ?? 'Determined not affected; no further evidence recorded.';
  } else if (impact) {
    s.impact_statement = impact;
  }
  if (status === 'affected') s.action_statement = actionStatement(f);
  return s;
}

function statementSortKey(s: OpenVexStatement): string {
  return [s.vulnerability.name, s.products.map((p) => p['@id']).join(','), canonicalJson(s)].join('\u0000');
}

/**
 * OpenVEX v0.2.0 builder. Pure and deterministic: input order is irrelevant, identical statements are
 * de-duplicated, and serialization goes through canonicalJson.
 */
export class OpenVexBuilder implements VexBuilder {
  build(findings: Finding[], meta: { author: string; timestamp: string; docId: string }): OpenVexDocument {
    const byKey = new Map<string, OpenVexStatement>();
    for (const f of findings) {
      const s = statementFor(f);
      byKey.set(statementSortKey(s), s);
    }
    const statements = [...byKey.entries()].sort(([a], [b]) => cmp(a, b)).map(([, s]) => s);
    return {
      '@context': 'https://openvex.dev/ns/v0.2.0',
      '@id': meta.docId,
      author: meta.author,
      timestamp: meta.timestamp,
      version: 1,
      statements,
    };
  }
}

/** Byte-stable JSON for an OpenVEX document (what DependencyTrackClient.pushVex expects). */
export function serializeOpenVex(doc: OpenVexDocument): string {
  return canonicalJson(doc);
}
