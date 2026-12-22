/**
 * WP-115 scan progress tracker (status sample 2): four stations from "In line" to "Writing the report" for each repo
 * whose scan is running; the last station links to that repo's report once it is written. Stages come from
 * ApiClient.getScanProgress; "unknown" (no scan-status endpoint yet) shows the scan as running without claiming a step.
 *
 * With GET /v1/scan-progress (apps/api routes/scan-progress.ts) a big repository shows real sub-progress under
 * the current station ("Reading 312 of 901 dependency files", "Matching 12,000 packages") and a scan that stopped
 * shows its plain reason ("This repository is too large for one scan: ..."). Counts come from the API; nothing here
 * invents a percentage. The extra fields are optional, so the coverage-inferred progress renders as before.
 */
import type { ScanProgress, ScanProgressDetail, ScanStage, TrackedStage } from '../../api/types.js';
import { h } from '../dom.js';

export const SCAN_STEPS = ['In line', 'Fetching dependency files', 'Matching advisories', 'Writing the report'] as const;
const SUB = ['Waiting for a free scanner', 'Dependency files only', 'Against current advisories', 'Your report'] as const;
const INDEX: Record<Exclude<ScanStage, 'failed'>, number> = { queued: 0, fetching: 1, matching: 2, writing: 3, done: 4, unknown: 1 };

export type StepState = 'done' | 'now' | 'todo' | 'fail';

/** The detail fields live on ScanProgress (api/types.ts); re-exported under their tracker names. */
export type { ScanProgressDetail, TrackedStage };

/** Where a failed scan stopped: matching when the reason says so, else while fetching/reading the files. */
function failedAt(p: ScanProgressDetail): number {
  return /^Matching/.test(p.reason ?? '') ? 2 : 1;
}

export function stepStates(stage: TrackedStage, p?: ScanProgressDetail): StepState[] {
  if (stage === 'failed') {
    const at = p ? failedAt(p) : 1;
    return SCAN_STEPS.map((_, i) => (i < at ? 'done' : i === at ? 'fail' : 'todo'));
  }
  const at = INDEX[stage];
  return SCAN_STEPS.map((_, i) => (i < at ? 'done' : i === at ? 'now' : 'todo'));
}

const PREFIX: Record<StepState, string> = { done: 'Done. ', todo: 'Not started. ', now: '', fail: 'Stopped. ' };

export function renderScanTracker(p: ScanProgress | ScanProgressDetail, name: string, reportHref: string): HTMLElement {
  const d = p as ScanProgressDetail;
  const states = stepStates(d.stage, d);
  const done = d.stage === 'done';
  const failed = d.stage === 'failed';
  const detail = typeof d.detail === 'string' && d.detail ? d.detail : null;
  const skipped = typeof d.skippedFixtures === 'number' && d.skippedFixtures > 0 ? d.skippedFixtures : 0;
  return h(
    'li',
    { class: `tracker ${done ? 'finished' : ''}${failed ? 'stopped' : ''}`, 'data-scan-target': d.targetId, 'data-stage': d.stage },
    h('p', { class: 'tracker-title' }, h('span', { class: 'mono' }, name),
      h('span', { class: `badge ${done ? 'ok' : failed ? 'bad' : 'progress'}` }, done ? 'Report ready' : failed ? 'Not scanned' : 'Scanning')),
    h(
      'ol',
      { class: 'stp' },
      SCAN_STEPS.map((step, i) => {
        const st = states[i]!;
        const now = st === 'now' ? (detail ?? (d.stage === 'unknown' ? 'In progress' : i === 0 ? 'Starting soon' : 'In progress')) : null;
        const sub = st === 'fail' ? (d.reason ?? detail ?? 'The scan stopped here') : now ?? SUB[i]!;
        const last = i === SCAN_STEPS.length - 1;
        return h(
          'li',
          { class: st, 'aria-current': st === 'now' ? 'step' : null },
          h('span', { class: 'dot', 'aria-hidden': 'true' }, st === 'done' ? '✓' : st === 'fail' ? '!' : String(i + 1)),
          h('span', null, last && done ? h('a', { href: reportHref }, 'Open the report') : step, h('small', null, `${PREFIX[st]}${last && done ? 'Written' : sub}`)),
        );
      }),
    ),
    skipped
      ? h('p', { class: 'tracker-note' }, `Skipped ${skipped.toLocaleString('en-US')} dependency ${skipped === 1 ? 'file' : 'files'} in test fixtures.`)
      : null,
  );
}
