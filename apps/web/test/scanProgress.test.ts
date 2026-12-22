// @vitest-environment happy-dom
/**
 * WP-140 scan progress that proves work: the steps with real numbers, the elapsed time and the final line; a stopped
 * scan's cause in plain words with "Try again" and "Report this problem"; "taking longer than usual" after 10 minutes
 * without an update. Never a raw status code.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { MockApiClient, type MockApiOptions } from '../src/api/mock.js';
import { ApiError, type ApiClient, type ScanProgress } from '../src/api/types.js';
import { mountApp, type MountedApp } from '../src/client/app.js';
import {
  CAUSE_TEXT,
  GENERIC_FAILURE,
  STALE_AFTER_MS,
  doneLine,
  duration,
  failureText,
  isStale,
  remember,
  renderScanCard,
  scanSteps,
} from '../src/client/components/scanProgress.js';

const T0 = Date.parse('2026-12-03T09:00:00.000Z');
const ID = 'repo-github-acme-docs';
const p = (o: Partial<ScanProgress>): ScanProgress => ({ targetId: ID, stage: 'queued', ...o });
const notes = (x: ScanProgress, m = remember({}, x)) => scanSteps(x, m).map((s) => `${s.state}:${s.label}${s.note ? ` (${s.note})` : ''}`);

describe('scan steps with real numbers', () => {
  it('queued: in line, everything else to do', () => {
    expect(notes(p({ stage: 'queued' }))).toEqual([
      'now:In line (Waiting for a free scanner)',
      'todo:Dependency files found',
      'todo:Dependency files read',
      'todo:Packages found',
      'todo:Matching against known problems',
      'todo:Done',
    ]);
  });

  it('fetching without a count: looking for the files; with counts: found N, read d of N', () => {
    expect(notes(p({ stage: 'fetching' })).slice(0, 3)).toEqual(['done:In line (Started)', 'now:Dependency files found (Looking for dependency files)', 'todo:Dependency files read']);
    expect(notes(p({ stage: 'fetching', done: 3, total: 14 })).slice(0, 4)).toEqual([
      'done:In line (Started)',
      'done:Dependency files found (Found 14 files)',
      'now:Dependency files read (Read 3 of 14)',
      'todo:Packages found',
    ]);
    expect(notes(p({ stage: 'fetching', done: 1, total: 1 }))[1]).toBe('done:Dependency files found (Found 1 file)');
  });

  it('matching keeps what earlier steps found (remembered across polls)', () => {
    let m = remember({}, p({ stage: 'fetching', done: 14, total: 14 }));
    m = remember(m, p({ stage: 'matching', packages: 1_250 }));
    expect(m).toEqual({ files: 14, read: 14, packages: 1_250 });
    expect(notes(p({ stage: 'matching', packages: 1_250 }), m).slice(1)).toEqual([
      'done:Dependency files found (Found 14 files)',
      'done:Dependency files read (Read all 14)',
      'done:Packages found (Found 1,250 packages)',
      'now:Matching against known problems (Checking 1,250 packages)',
      'todo:Done',
    ]);
  });

  it('writing: the last step is running; done: every step done', () => {
    expect(notes(p({ stage: 'writing', packages: 3 })).at(-1)).toBe('now:Done (Writing your report)');
    expect(scanSteps(p({ stage: 'done', packages: 3 }), { files: 2, packages: 3 }).every((s) => s.state === 'done')).toBe(true);
  });

  it('a stopped scan marks the step it stopped at', () => {
    expect(scanSteps(p({ stage: 'failed', reason: 'x' }), { files: 9, read: 2 }).map((s) => s.state)).toEqual(['done', 'done', 'fail', 'todo', 'todo', 'todo']);
    expect(scanSteps(p({ stage: 'failed', reason: 'Matching took too long' }), {}).map((s) => s.state)).toEqual(['done', 'done', 'done', 'done', 'fail', 'todo']);
  });

  it('the read count never goes backwards and never passes the total', () => {
    const m = remember(remember({}, p({ stage: 'fetching', done: 9, total: 14 })), p({ stage: 'fetching', done: 4, total: 14 }));
    expect(m.read).toBe(9);
    expect(notes(p({ stage: 'fetching', done: 99, total: 14 }))[2]).toBe('now:Dependency files read (Read 14 of 14)');
  });
});

describe('the final line and the plain words', () => {
  it('"Done in 48 s: 12 problems, 9 with a fix", or no problems, or all with a fix', () => {
    expect(doneLine(48_000, { open: 12, withFix: 9 })).toBe('Done in 48 s: 12 problems, 9 with a fix.');
    expect(doneLine(48_000, { open: 0, withFix: 0 })).toBe('Done in 48 s: no known problems.');
    expect(doneLine(125_000, { open: 3, withFix: 3 })).toBe('Done in 2 min 5 s: 3 problems, all with a fix.');
    expect(doneLine(1_000, { open: 1, withFix: null })).toBe('Done in 1 s: 1 problem.');
    expect(doneLine(null, null)).toBe('Done.');
    expect(duration(3_600_000 + 180_000)).toBe('1 h 3 min');
  });

  it('cause codes become plain sentences; a reason is used when there is no code; codes and status lines never show', () => {
    for (const [code, sentence] of Object.entries(CAUSE_TEXT)) expect(failureText({ cause: code, reason: 'ignored' })).toBe(sentence);
    expect(failureText({ cause: 'too_many_files' })).toBe('This repository has more dependency files than one scan can read.');
    expect(failureText({ cause: 'something_new', reason: 'Fetching the files took too long (more than 10 minutes).' })).toBe('Fetching the files took too long (more than 10 minutes).');
    for (const raw of ['HTTP 502 from GitHub', 'internal_error', '{"error":"x"}', '', null]) expect(failureText({ reason: raw })).toBe(GENERIC_FAILURE);
  });

  it('stale after 10 minutes without an update, never once finished', () => {
    expect(isStale(p({ stage: 'fetching' }), T0, T0 + STALE_AFTER_MS - 1)).toBe(false);
    expect(isStale(p({ stage: 'fetching' }), T0, T0 + STALE_AFTER_MS)).toBe(true);
    expect(isStale(p({ stage: 'done' }), T0, T0 + 3 * STALE_AFTER_MS)).toBe(false);
    expect(isStale(p({ stage: 'failed' }), T0, T0 + 3 * STALE_AFTER_MS)).toBe(false);
  });

  it('a card never shows a raw status code or cause code', () => {
    const card = renderScanCard(p({ stage: 'failed', cause: 'rate_limited', reason: 'HTTP 429 secondary rate limit' }), { name: 'acme/docs', reportHref: '/r', startedAt: T0, now: T0, memory: {}, lastMovedAt: T0, canRetry: true, onRetry: () => undefined, onReport: () => undefined });
    expect(card.textContent).toContain('GitHub asked us to slow down for a while.');
    expect(card.textContent).not.toMatch(/429|rate_limited|HTTP/);
  });
});

// ---------------------------------------------------------------- in the app (/repos and /repos/add)

let root: HTMLElement;
let app: MountedApp | undefined;
let clock: number;
let timers: (() => void)[];

beforeEach(() => {
  root = document.createElement('div');
  document.body.appendChild(root);
  clock = T0;
  timers = [];
});
afterEach(() => {
  app?.destroy();
  app = undefined;
  document.body.replaceChildren();
});

const mock = (o: MockApiOptions = {}) => new MockApiClient({ products: ['detect'], now: () => clock, scanMs: 100_000, ...o });
async function settle(): Promise<void> {
  for (let i = 0; i < 30; i++) await new Promise((r) => setTimeout(r, 0));
}
async function start(api: ApiClient, path: string): Promise<MountedApp> {
  app = mountApp(root, api, { path, history: false, listen: false, now: () => clock, pollMs: 3000, setTimeout: (fn) => timers.push(fn), redirect: () => undefined });
  await app.ready;
  await settle();
  return app;
}
async function tick(ms: number): Promise<void> {
  clock += ms;
  const due = timers.splice(0);
  for (const fn of due) fn();
  await settle();
}
const card = () => document.querySelector<HTMLElement>(`[data-scan-target="${ID}"]`)!;
const buttonIn = (el: ParentNode, name: string) => [...el.querySelectorAll<HTMLButtonElement>('button')].find((b) => b.textContent!.trim() === name);

async function withDocs(o: MockApiOptions = {}): Promise<MockApiClient> {
  const api = mock(o);
  await api.addRepos([{ connectionId: 'conn-github-acme', fullName: 'acme/docs', environment: 'prod', internetFacing: false }]);
  return api;
}

describe('a scan that stops', () => {
  it('shows the cause in plain words, "Try again" and "Report this problem"; no raw codes', async () => {
    const api = await withDocs();
    api.failScans.set(ID, { cause: 'too_many_files', reason: 'too_many_files: 41,000 > 20,000' });
    await start(api, '/repos');
    await tick(60_000);
    expect(card().dataset['stage']).toBe('failed');
    expect(card().querySelector('.pill')!.textContent).toBe('Stopped');
    expect(card().querySelector('[role="alert"]')!.textContent).toContain('This repository has more dependency files than one scan can read.');
    expect(card().textContent).not.toMatch(/too_many_files|20,000/);
    expect(buttonIn(card(), 'Try again')).toBeTruthy();
    expect(buttonIn(card(), 'Report this problem')).toBeTruthy();
    expect(card().querySelector('.scan-step.fail')).toBeTruthy();
    expect(timers).toHaveLength(0); // a stopped scan is not polled any more
  });

  it('"Report this problem" opens the suggestion form on "Report a problem", with the text filled in', async () => {
    const api = await withDocs();
    api.failScans.set(ID, { cause: 'github_access_lost', reason: 'x' });
    await start(api, '/repos');
    await tick(60_000);
    buttonIn(card(), 'Report this problem')!.click();
    await settle();
    const dialog = document.querySelector('.dialog')!;
    expect(dialog.querySelector<HTMLInputElement>('input[value="problem"]')!.checked).toBe(true);
    const textArea = dialog.querySelector<HTMLTextAreaElement>('textarea')!;
    expect(textArea.value).toContain('The scan of acme/docs did not finish.');
    expect(textArea.value).toContain('We can no longer read this repository on GitHub.');
    dialog.querySelector<HTMLFormElement>('form')!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    await settle();
    expect(api.suggestions).toEqual([expect.objectContaining({ topic: 'problem' })]);
  });

  it('"Try again" starts a new scan and the card starts over', async () => {
    const api = await withDocs();
    api.failScans.set(ID, { cause: 'internal', reason: 'x' });
    await start(api, '/repos');
    await tick(60_000);
    buttonIn(card(), 'Try again')!.click();
    await settle();
    expect(api.calls).toContain(`rescanRepo ${ID}`);
    expect(document.querySelector('.toast')!.textContent).toBe('A new scan of acme/docs started.');
    expect(card().dataset['stage']).toBe('queued');
    expect(card().querySelector('[role="alert"]')).toBeNull();
    await tick(110_000);
    expect(card().dataset['stage']).toBe('done');
  });

  it('"Try again" too soon counts down on the button and turns it back on by itself (never stuck)', async () => {
    const api = await withDocs();
    api.failScans.set(ID, { cause: 'internal', reason: 'x' });
    await start(api, '/repos');
    await tick(60_000);
    const real = api.rescanRepo.bind(api);
    api.rescanRepo = async () => { throw new ApiError(429, 'wait', 'retry_too_soon', { code: 'retry_too_soon', retryAfterSeconds: 2 }); };
    const b = buttonIn(card(), 'Try again')!;
    b.click();
    await settle();
    expect(b.disabled).toBe(true);
    expect(b.textContent).toBe('Try again in 2 s');
    await tick(1_000);
    expect(b.textContent).toBe('Try again in 1 s');
    await tick(1_000);
    expect(b.disabled).toBe(false);
    expect(b.textContent).toBe('Try again');
    expect(document.querySelector('.scan-poll-error')!.textContent).toBe('');
    api.rescanRepo = real;
    b.click();
    await settle();
    expect(card().dataset['stage']).toBe('queued');
  });

});

describe('a scan that stalls', () => {
  it('after 10 minutes without an update: "This is taking longer than usual" with Try again', async () => {
    const api = await withDocs();
    api.stallScans.add(ID);
    await start(api, '/repos');
    expect(card().classList.contains('slow')).toBe(true);
    expect(card().textContent).toContain('This is taking longer than usual.');
    expect(buttonIn(card(), 'Try again')).toBeTruthy();
    // It may still finish: still polled.
    expect(timers.length).toBeGreaterThan(0);
  });

  it('a scan that moves recently is not stale', async () => {
    await start(await withDocs(), '/repos');
    await tick(30_000);
    expect(card().classList.contains('slow')).toBe(false);
    expect(card().textContent).toMatch(/Running for \d+ s\./);
  });
});

describe('a scan that finishes', () => {
  it('folds the steps away and shows "Done in …: N problems, M with a fix" with the report link', async () => {
    const api = mock({ world: 'new', scanMs: 48_000 });
    await start(api, '/repos/add');
    const form = document.querySelector<HTMLFormElement>('.paste-form')!;
    form.querySelector<HTMLInputElement>('input')!.value = 'https://github.com/acme/web';
    form.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    await settle();
    const c = () => document.querySelector<HTMLElement>('.scan-card')!;
    expect(c().querySelector('details')).toBeNull();
    for (let i = 0; i < 20 && timers.length; i++) await tick(3_000);
    expect(c().dataset['stage']).toBe('done');
    expect(c().querySelector('details.scan-steps-done > summary')!.textContent).toBe('Show the steps');
    expect(c().querySelectorAll('details .scan-step.done')).toHaveLength(6);
    // The demo findings of acme/web in a new workspace: the real report counts.
    const summary = await api.getReportSummary(c().dataset['scanTarget']);
    const open = summary.tiles.open;
    expect(c().querySelector('.scan-final-line')!.textContent).toBe(doneLine(48_000, { open, withFix: summary.tiles.withFix }));
    expect(c().querySelector('.scan-final a')!.getAttribute('href')).toBe(`/repos/${c().dataset['scanTarget']}`);
  });
});
