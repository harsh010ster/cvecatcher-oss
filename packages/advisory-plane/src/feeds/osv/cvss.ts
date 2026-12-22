/**
 * CVSS v3.x base score from a vector string (FIRST CVSS v3.1 specification, section 7).
 * OSV only publishes vectors, while the domain model needs a numeric score.
 * v3.0 vectors use the same base equations and are reported with version '3.0'.
 * v4.0 vectors are kept even without a score (CvssScore.score is optional since contracts v0.2).
 */
import type { CvssScore } from '@cvecatcher/contracts';
import * as cvssNs from 'ae-cvss-calculator';

// The package ships CommonJS; under ESM interop the classes may sit on the namespace or on `default`.
type CvssCtor = new (vector: string) => { calculateScores(): unknown };
const cvssLib = ((cvssNs as unknown as { Cvss4P0?: CvssCtor }).Cvss4P0 ? cvssNs : (cvssNs as unknown as { default: unknown }).default) as { Cvss4P0: CvssCtor; Cvss2: CvssCtor };

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
} as const;

/** Spec "Roundup": smallest number with one decimal >= input, robust to floating point error. */
function roundUp(x: number): number {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
}

export function parseCvssVector(vector: string): Map<string, string> {
  const m = new Map<string, string>();
  for (const part of vector.split('/').slice(1)) {
    const [k, v] = part.split(':');
    if (k && v) m.set(k, v);
  }
  return m;
}

/** Returns null for anything that is not a complete CVSS v3.0/v3.1 vector. */
export function cvss3BaseScore(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const m = parseCvssVector(vector);
  const av = W.AV[m.get('AV') as keyof typeof W.AV];
  const ac = W.AC[m.get('AC') as keyof typeof W.AC];
  const ui = W.UI[m.get('UI') as keyof typeof W.UI];
  const s = m.get('S');
  const c = W.CIA[m.get('C') as keyof typeof W.CIA];
  const i = W.CIA[m.get('I') as keyof typeof W.CIA];
  const a = W.CIA[m.get('A') as keyof typeof W.CIA];
  const prRaw = m.get('PR');
  if (av === undefined || ac === undefined || ui === undefined || c === undefined || i === undefined || a === undefined) return null;
  if (s !== 'U' && s !== 'C') return null;
  const changed = s === 'C';
  const pr = prRaw === 'N' ? 0.85 : prRaw === 'L' ? (changed ? 0.68 : 0.62) : prRaw === 'H' ? (changed ? 0.5 : 0.27) : undefined;
  if (pr === undefined) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploitability = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  return changed ? roundUp(Math.min(1.08 * (impact + exploitability), 10)) : roundUp(Math.min(impact + exploitability, 10));
}

/** Builds a CvssScore from a vector (and an optional score supplied by the source). */
export function cvssFromVector(vector: string, providedScore?: number | null): CvssScore | null {
  const v = vector.trim();
  if (/^CVSS:3\.[01]\//.test(v)) {
    const score = typeof providedScore === 'number' && providedScore > 0 ? providedScore : cvss3BaseScore(v);
    return score === null ? null : { version: v.startsWith('CVSS:3.0/') ? '3.0' : '3.1', score, vector: v };
  }
  if (/^CVSS:4\.0\//.test(v)) {
    // Dogfood finding: OSV often ships v4 vectors without a score, which left priorities under-estimated.
    const score = typeof providedScore === 'number' && providedScore > 0 ? providedScore : externalBaseScore('4.0', v);
    return score === null ? { version: '4.0', vector: v } : { version: '4.0', score, vector: v };
  }
  if (/^(\(?)AV:[LAN]\/AC:[HML]\/Au:[MSN]\//.test(v)) {
    const score = typeof providedScore === 'number' && providedScore > 0 ? providedScore : externalBaseScore('2.0', v.replace(/^\(|\)$/g, ''));
    return score === null ? { version: '2.0', vector: v } : { version: '2.0', score, vector: v };
  }
  return null;
}

/** CVSS v4.0 / v2 base score via ae-cvss-calculator (Apache-2.0, FIRST reference tables). null for invalid vectors. */
export function externalBaseScore(version: '4.0' | '2.0', vector: string): number | null {
  try {
    const Cls = version === '4.0' ? cvssLib.Cvss4P0 : cvssLib.Cvss2;
    const r = new Cls(vector).calculateScores() as { base?: number };
    return typeof r.base === 'number' && Number.isFinite(r.base) ? r.base : null;
  } catch {
    return null;
  }
}
