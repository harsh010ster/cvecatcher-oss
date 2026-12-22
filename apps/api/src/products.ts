/**
 * Single import seam for Wave-2 product packages built in parallel with this app.
 * TODO(integration): replace the local `countFixable` with `export { countFixable } from '@cvecatcher/watch'`
 * once WP-22 is merged (brief: "export a pure countFixable(findings) ... counts only, no fix details").
 */
import type { Finding, FindingState } from '@cvecatcher/contracts';

const OPEN_AFFECTED: readonly FindingState[] = ['AFFECTED', 'FIX_AVAILABLE'];

/** Number of open, affected findings for which a fixed version is known. Pure; returns a count only. */
export function countFixable(findings: readonly Finding[]): number {
  return findings.filter((f) => OPEN_AFFECTED.includes(f.state) && (f.state === 'FIX_AVAILABLE' || f.fix !== undefined)).length;
}
