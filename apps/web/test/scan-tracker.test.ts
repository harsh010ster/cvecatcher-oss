// @vitest-environment happy-dom
/**
 * The scan tracker shows real sub-progress for big repositories ("Reading 312 of 901 dependency files",
 * "Matching 12,000 packages"), a stopped scan's plain reason, and the skipped fixture files; never a percentage.
 * Without the new fields (progress inferred from coverage) it renders exactly as before.
 */
import { describe, expect, it } from 'vitest';
import { renderScanTracker, stepStates, type ScanProgressDetail } from '../src/client/components/scanTracker.js';

const T = 'repo-aaaaaaaaaaaa';
const subs = (el: HTMLElement) => [...el.querySelectorAll('ol.stp > li small')].map((s) => s.textContent);
const classes = (el: HTMLElement) => [...el.querySelectorAll('ol.stp > li')].map((li) => li.className);

describe('scan tracker sub-progress', () => {
  it('reading N of M dependency files under "Fetching dependency files"', () => {
    const p: ScanProgressDetail = { targetId: T, stage: 'fetching', detail: 'Reading 312 of 901 dependency files', skippedFixtures: 880 };
    const el = renderScanTracker(p, 'acme/big', '/r');
    expect(classes(el)).toEqual(['done', 'now', 'todo', 'todo']);
    expect(subs(el)[1]).toBe('Reading 312 of 901 dependency files');
    expect(el.querySelector('.tracker-note')?.textContent).toBe('Skipped 880 dependency files in test fixtures.');
    expect(el.textContent).not.toMatch(/%/);
  });

  it('matching P packages under "Matching advisories"', () => {
    const el = renderScanTracker({ targetId: T, stage: 'matching', detail: 'Matching 12,000 packages' }, 'acme/big', '/r');
    expect(classes(el)).toEqual(['done', 'done', 'now', 'todo']);
    expect(subs(el)[2]).toBe('Matching 12,000 packages');
    expect(el.querySelector('.tracker-note')).toBeNull();
  });

  it('a stopped scan shows where and why, with a "Not scanned" badge', () => {
    const tooLarge = 'This repository is too large for one scan: 45,000 packages; the limit is 50,000.';
    const el = renderScanTracker({ targetId: T, stage: 'failed', reason: tooLarge, detail: tooLarge }, 'acme/big', '/r');
    expect(el.getAttribute('data-stage')).toBe('failed');
    expect(el.querySelector('.badge')?.textContent).toBe('Not scanned');
    expect(classes(el)).toEqual(['done', 'fail', 'todo', 'todo']);
    expect(subs(el)[1]).toBe(`Stopped. ${tooLarge}`);
    const slowMatch = renderScanTracker({ targetId: T, stage: 'failed', reason: 'Matching the packages against advisories took too long (more than 9 minutes).' }, 'x', '/r');
    expect(classes(slowMatch)).toEqual(['done', 'done', 'fail', 'todo']);
    expect(stepStates('failed')).toEqual(['done', 'fail', 'todo', 'todo']);
  });

  it('without sub-progress (coverage-inferred) it is unchanged', () => {
    const el = renderScanTracker({ targetId: T, stage: 'unknown' }, 'acme/web', '/r');
    expect(subs(el)).toEqual(['Done. Waiting for a free scanner', 'In progress', 'Not started. Against current advisories', 'Not started. Your report']);
    expect(el.querySelector('.badge')?.textContent).toBe('Scanning');
    const done = renderScanTracker({ targetId: T, stage: 'done' }, 'acme/web', '/r');
    expect(done.querySelector('a')?.getAttribute('href')).toBe('/r');
    expect(done.querySelector('.badge')?.textContent).toBe('Report ready');
  });
});
