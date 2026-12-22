/**
 * WP-140 scan progress that proves work. Per repository: live steps with the real numbers the API sends (in line,
 * dependency files found, dependency files read, packages found, matching, done), the time since the scan started,
 * and a final line ("Done in 48 s: 12 problems, 9 with a fix" with a link to the report). Once done, the steps fold
 * away under "Show the steps".
 *
 * A scan that stops shows its cause in plain words (WP-141 cause codes; a generic sentence otherwise), "Try again"
 * (WP-141 POST /v1/scans/:targetId/retry) and "Report this problem" (the suggestion form, prefilled). A scan with no update for
 * 10 minutes says "This is taking longer than usual" with Try again. Never a raw status code.
 *
 * The numbers of earlier steps are remembered across polls (the API sends only the current step's counts), so a
 * finished step keeps saying what it found.
 */
import type { ScanProgress } from '../../api/types.js';
import { h } from '../dom.js';

/** A scan that has not moved for this long is "taking longer than usual". */
export const STALE_AFTER_MS = 10 * 60_000;

/** Plain words per cause code. Unknown codes fall back to the API's reason, then to GENERIC_FAILURE. */
export const CAUSE_TEXT: Readonly<Record<string, string>> = {
  too_many_files: 'This repository has more dependency files than one scan can read.',
  took_too_long: 'The scan took too long, so we stopped it.',
  github_access_lost: 'We can no longer read this repository on GitHub. Check that our GitHub App still has access to it.',
  repo_not_found: 'We could not find this repository. It may have been renamed, deleted or made private.',
  rate_limited: 'GitHub asked us to slow down for a while.',
  internal: 'Something went wrong on our side.',
};
export const GENERIC_FAILURE = 'The scan stopped before it finished. Nothing on your side caused this.';

/** The plain sentence for a stopped scan. */
export function failureText(p: Pick<ScanProgress, 'cause' | 'reason'>): string {
  if (p.cause && CAUSE_TEXT[p.cause]) return CAUSE_TEXT[p.cause]!;
  const r = (p.reason ?? '').trim();
  // A reason that looks like a code or a status line is not shown as is.
  if (r && !/\b[1-5]\d\d\b|[_{}]|^[a-z_]+$/.test(r)) return r;
  return GENERIC_FAILURE;
}

/** "48 s", "2 min 5 s", "1 h 3 min". */
export function duration(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return s % 60 ? `${m} min ${s % 60} s` : `${m} min`;
  return `${Math.floor(m / 60)} h${m % 60 ? ` ${m % 60} min` : ''}`;
}

const n = (x: number) => x.toLocaleString('en-US');
const pl = (x: number, one: string, many: string) => `${n(x)} ${x === 1 ? one : many}`;

export type StepState = 'done' | 'now' | 'todo' | 'fail';
export interface ScanStep { label: string; state: StepState; note: string }

/** What one repository's scan has shown so far (kept across polls). */
export interface ScanMemory {
  files?: number;
  read?: number;
  packages?: number;
}

/** Folds a progress reading into the memory (counts only grow within one scan). */
export function remember(m: ScanMemory, p: ScanProgress): ScanMemory {
  const out = { ...m };
  if (typeof p.total === 'number') out.files = p.total;
  if (typeof p.done === 'number') out.read = Math.max(out.read ?? 0, p.done);
  if (typeof p.packages === 'number') out.packages = p.packages;
  return out;
}

const ORDER = ['queued', 'files', 'read', 'packages', 'matching', 'done'] as const;
type StepKey = (typeof ORDER)[number];

/** Which step a reading is at. `unknown` (no progress recorded) counts as reading the files. */
function stepOf(p: ScanProgress, m: ScanMemory): StepKey {
  switch (p.stage) {
    case 'queued': return 'queued';
    case 'fetching':
    case 'unknown': return m.files === undefined ? 'files' : 'read';
    case 'matching': return 'matching';
    case 'writing': return 'done';
    case 'done': return 'done';
    case 'failed': return /^Matching/.test(p.reason ?? '') || m.packages !== undefined ? 'matching' : m.files === undefined ? 'files' : 'read';
  }
}

/** The six steps with their state and the real numbers known so far. Pure. */
export function scanSteps(p: ScanProgress, m: ScanMemory): ScanStep[] {
  const at = ORDER.indexOf(stepOf(p, m));
  const finished = p.stage === 'done';
  const failed = p.stage === 'failed';
  const state = (i: number): StepState => (finished || i < at ? 'done' : i === at ? (failed ? 'fail' : 'now') : 'todo');
  const notes: Record<StepKey, [string, string, string]> = {
    // [label, note while now, note when done]
    queued: ['In line', 'Waiting for a free scanner', 'Started'],
    files: ['Dependency files found', 'Looking for dependency files', m.files === undefined ? 'Found' : `Found ${pl(m.files, 'file', 'files')}`],
    read: ['Dependency files read', m.files === undefined ? 'Reading' : `Read ${n(Math.min(m.read ?? 0, m.files))} of ${n(m.files)}`, m.files === undefined ? 'Read' : `Read all ${n(m.files)}`],
    packages: ['Packages found', 'Listing packages', m.packages === undefined ? 'Listed' : `Found ${pl(m.packages, 'package', 'packages')}`],
    matching: ['Matching against known problems', m.packages === undefined ? 'Matching' : `Checking ${pl(m.packages, 'package', 'packages')}`, 'Checked'],
    done: ['Done', p.stage === 'writing' ? 'Writing your report' : 'Writing your report', 'Report written'],
  };
  return ORDER.map((k, i) => {
    const st = state(i);
    const [label, now, done] = notes[k];
    return { label, state: st, note: st === 'done' ? done : st === 'now' ? now : st === 'fail' ? 'Stopped here' : '' };
  });
}

export interface ScanResult { open: number; withFix: number | null }

/** "Done in 48 s: 12 problems, 9 with a fix". */
export function doneLine(elapsedMs: number | null, r: ScanResult | null): string {
  const head = elapsedMs === null ? 'Done' : `Done in ${duration(elapsedMs)}`;
  if (!r) return `${head}.`;
  if (r.open === 0) return `${head}: no known problems.`;
  const fix = r.withFix === null ? '' : r.withFix === r.open ? `, all with a fix` : `, ${n(r.withFix)} with a fix`;
  return `${head}: ${pl(r.open, 'problem', 'problems')}${fix}.`;
}

export interface ScanCardOptions {
  name: string;
  reportHref: string;
  /** When this scan started (client clock), for the elapsed time. */
  startedAt: number;
  now: number;
  memory: ScanMemory;
  /** When the scan last moved (client clock): the later of the API's updatedAt and the last change seen. */
  lastMovedAt: number;
  /** The finished report's counts, once loaded. */
  result?: ScanResult | null;
  /** The person may start a new scan. */
  canRetry: boolean;
  onRetry?: (button: HTMLButtonElement) => void;
  onReport?: (button: HTMLButtonElement) => void;
}

/** Is this scan "taking longer than usual"? */
export function isStale(p: ScanProgress, lastMovedAt: number, now: number): boolean {
  return p.stage !== 'done' && p.stage !== 'failed' && now - lastMovedAt >= STALE_AFTER_MS;
}

/** One repository's scan, as a list item. */
export function renderScanCard(p: ScanProgress, o: ScanCardOptions): HTMLElement {
  const steps = scanSteps(p, o.memory);
  const done = p.stage === 'done';
  const failed = p.stage === 'failed';
  const stale = isStale(p, o.lastMovedAt, o.now);
  const elapsed = Math.max(0, (done && p.updatedAt ? Math.min(o.now, Date.parse(p.updatedAt)) : o.now) - o.startedAt);
  const list = h(
    'ol',
    { class: 'scan-steps' },
    steps.map((s, i) =>
      h(
        'li',
        { class: `scan-step ${s.state}`, 'aria-current': s.state === 'now' ? 'step' : null },
        h('span', { class: 'scan-step-dot', 'aria-hidden': 'true' }, s.state === 'done' ? '✓' : s.state === 'fail' ? '!' : String(i + 1)),
        h('span', { class: 'scan-step-text' }, h('span', { class: 'scan-step-label' }, s.label), s.note ? h('span', { class: 'scan-step-note' }, s.note) : null),
        h('span', { class: 'visually-hidden' }, s.state === 'done' ? ' (done)' : s.state === 'now' ? ' (now)' : s.state === 'fail' ? ' (stopped)' : ''),
      ),
    ),
  );
  const retry = () => {
    if (!o.canRetry || !o.onRetry) return null;
    const b = h('button', { type: 'button', class: 'button primary', 'data-retry': p.targetId }, 'Try again');
    b.addEventListener('click', () => o.onRetry!(b));
    return b;
  };
  const report = () => {
    if (!o.onReport) return null;
    const b = h('button', { type: 'button', class: 'button subtle', 'data-report-problem': p.targetId }, 'Report this problem');
    b.addEventListener('click', () => o.onReport!(b));
    return b;
  };
  let footer: HTMLElement;
  if (done) {
    footer = h('div', { class: 'scan-final' }, h('p', { class: 'scan-final-line' }, doneLine(elapsed, o.result ?? null)), h('a', { class: 'button primary', href: o.reportHref }, 'Open the report'));
  } else if (failed) {
    footer = h('div', { class: 'scan-final failed', role: 'alert' }, h('p', null, failureText(p)), h('p', { class: 'muted' }, 'Try again, or tell us and we will look into it.'), h('div', { class: 'form-actions' }, report(), retry()));
  } else if (stale) {
    footer = h('div', { class: 'scan-final slow', role: 'status' }, h('p', null, 'This is taking longer than usual.'), h('p', { class: 'muted' }, 'It may still finish. You can also start it again.'), h('div', { class: 'form-actions' }, retry()));
  } else {
    footer = h('p', { class: 'scan-running muted' }, `Running for ${duration(elapsed)}.`);
  }
  return h(
    'li',
    { class: `scan-card${done ? ' finished' : ''}${failed ? ' stopped' : ''}${stale ? ' slow' : ''}`, 'data-scan-target': p.targetId, 'data-stage': p.stage },
    h('h3', { class: 'scan-card-title' }, h('span', { class: 'repo-name' }, o.name), h('span', { class: `pill ${done ? 'ok' : failed ? 'bad' : 'pending'}` }, done ? 'Done' : failed ? 'Stopped' : 'Scanning')),
    done ? h('details', { class: 'scan-steps-done' }, h('summary', null, 'Show the steps'), list) : list,
    footer,
  );
}
