// @vitest-environment happy-dom
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Finding, Product } from '@cvecatcher/contracts';
import { demoDataset } from '../src/api/mock.js';
import { parseHistory } from '../src/api/parse.js';
import type { FindingItem } from '../src/api/types.js';
import { renderFacts, renderFix, renderVerdict, renderVex } from '../src/client/components/findingDetail.js';
import { applyFilters, renderFindingsTable, type FindingFilters } from '../src/client/components/findingsTable.js';
import { openTriageDialog } from '../src/client/components/triage.js';
import { modal, openDialog, type AppContext } from '../src/client/ui.js';
import { renderFiles } from '../src/client/views/finding.js';

const { findings: raw, teams } = demoDataset();
const findings: FindingItem[] = raw.map((f) => ({ ...f, suppression: null }));
const repos = [...new Set(findings.map((f) => f.targetRef))].sort();
const byAdvisoryState = (adv: string, state: Finding['state']) => findings.find((f) => f.advisoryId === adv && f.state === state)!;
const ALL: ReadonlySet<Product> = new Set<Product>(['detect', 'watch', 'fix', 'comply']);

afterEach(() => {
  document.body.replaceChildren();
});

function mount<T extends HTMLElement>(el: T): T {
  document.body.appendChild(el);
  return el;
}

const table = (over: Partial<Parameters<typeof renderFindingsTable>[0]> = {}) => mount(renderFindingsTable({ findings, teams, repos, filters: {}, ...over }));

describe('findings table: the Team column and filter', () => {
  const headers = (el: HTMLElement) => [...el.querySelectorAll('thead th')].map((t) => t.textContent);
  const teamFilter = (el: HTMLElement) => [...el.querySelectorAll('.filters label')].some((l) => l.textContent === 'Team');

  it.each([['no team', 0], ['one team', 1]] as const)('%s: no Team column and no Team filter', (_name, n) => {
    expect(teams.length).toBeGreaterThan(1);
    const el = table({ teams: teams.slice(0, n) });
    expect(headers(el)).not.toContain('Team');
    expect(teamFilter(el)).toBe(false);
    expect(el.querySelector('select[name="team"], [id*="team"]')).toBeNull();
    // Every body row has one cell per header (the column is gone, not just its heading).
    const width = el.querySelectorAll('thead th').length;
    for (const r of el.querySelectorAll('tbody tr')) expect(r.children.length).toBe(width);
    // The other filters stay.
    for (const l of ['Priority', 'Repo', 'Fix available']) expect([...el.querySelectorAll('.filters label')].map((x) => x.textContent)).toContain(l);
  });

  it('two or more teams: both the Team column and the Team filter', () => {
    const el = table({ teams: teams.slice(0, 2) });
    expect(headers(el)).toEqual(['Advisory', 'Package', 'Repo', 'Team', 'Status', 'Priority', 'Fix', 'Assigned', 'Added', 'Updated']);
    expect(teamFilter(el)).toBe(true);
    const width = el.querySelectorAll('thead th').length;
    for (const r of el.querySelectorAll('tbody tr')) expect(r.children.length).toBe(width);
  });
});

describe('findings table', () => {
  it('lists every finding, known-exploited first, each linking to its own page', () => {
    const el = table();
    const rows = [...el.querySelectorAll('tbody tr')];
    expect(rows).toHaveLength(findings.length);
    const kev = rows.map((r) => r.querySelector('.badge.kev') !== null);
    expect(kev.indexOf(false)).toBeGreaterThan(0);
    expect(kev.slice(kev.indexOf(false)).every((k) => !k)).toBe(true);
    const link = rows[0]!.querySelector('th a')!;
    expect(link.textContent).toBe('CVE-2021-44228');
    expect(link.getAttribute('href')).toMatch(/^\/findings\/finding%3A/);
    expect(el.querySelector('[role="status"]')!.textContent).toBe(`Showing ${findings.length} findings.`);
  });

  it('is deterministic regardless of input order', () => {
    const ids = (el: HTMLElement) => [...el.querySelectorAll('tbody tr')].map((r) => r.getAttribute('data-finding-id'));
    expect(ids(table())).toEqual(ids(table({ findings: [...findings].reverse() })));
  });

  it('shows team names, the default-team gap marker, the AI label and suppression', () => {
    const ai = byAdvisoryState('CVE-2023-32681', 'NOT_AFFECTED');
    const snoozed = { ...findings[2]!, suppression: { kind: 'snooze' as const, until: '2027-03-03T00:00:00Z', reason: 'r', at: 'x' } };
    const el = table({ findings: [...findings.filter((f) => f.id !== snoozed.id), snoozed] });
    const aiRow = el.querySelector(`tr[data-finding-id="${CSS.escape(ai.id)}"]`)!;
    expect(aiRow.textContent).toContain('Data');
    expect(aiRow.querySelector('.badge.ai')!.textContent).toBe('AI-assisted');
    expect([...el.querySelectorAll('tbody tr')].filter((r) => r.querySelector('.badge.gap'))).toHaveLength(2);
    const sRow = el.querySelector(`tr[data-finding-id="${CSS.escape(snoozed.id)}"]`)!;
    expect(sRow.classList.contains('is-suppressed')).toBe(true);
    expect(sRow.textContent).toContain('Snoozed until 3 Mar 2027');
  });

  it('has labelled priority, repo, team, fix and suppressed filters that report changes', () => {
    const onFilterChange = vi.fn<(f: FindingFilters) => void>();
    const el = table({ filters: { team: 'payments' }, onFilterChange, entitled: ALL });
    const ids = ['filter-priority', 'filter-repo', 'filter-team', 'filter-fix', 'filter-suppressed'];
    for (const id of ids) expect(el.querySelector(`label[for="${id}"]`), id).not.toBeNull();
    const sel = (id: string) => el.querySelector<HTMLSelectElement>(`#${id}`)!;
    expect(sel('filter-team').value).toBe('payments');
    expect(sel('filter-suppressed').value).toBe('hide');
    expect([...sel('filter-repo').options].map((o) => o.value)).toEqual(['', ...repos]);

    const change = (id: string, v: string) => {
      sel(id).value = v;
      sel(id).dispatchEvent(new Event('change'));
    };
    change('filter-priority', 'critical');
    expect(onFilterChange).toHaveBeenLastCalledWith({ team: 'payments', priority: 'critical' });
    change('filter-repo', 'acme/web');
    expect(onFilterChange).toHaveBeenLastCalledWith({ team: 'payments', repo: 'acme/web' });
    change('filter-fix', 'no');
    expect(onFilterChange).toHaveBeenLastCalledWith({ team: 'payments', fix: 'no' });
    change('filter-suppressed', 'only');
    expect(onFilterChange).toHaveBeenLastCalledWith({ team: 'payments', suppressed: 'only' });
    change('filter-suppressed', 'hide');
    expect(onFilterChange).toHaveBeenLastCalledWith({ team: 'payments' });
    el.querySelector<HTMLButtonElement>('.filters button')!.click();
    expect(onFilterChange).toHaveBeenLastCalledWith({});
  });

  it('shows the fix filter and column to a detect-only workspace', () => {
    const el = table({ entitled: new Set<Product>(['detect']) });
    expect(el.querySelector('#filter-fix')).not.toBeNull();
    expect([...el.querySelectorAll('thead th')].map((t) => t.textContent)).toContain('Fix');
  });

  it('filters client-side: suppressed hidden by default, team matches owner or assignment', () => {
    const items: FindingItem[] = [
      { ...findings[0]!, suppression: { kind: 'accepted-risk', until: '2099-01-01T00:00:00Z', reason: 'r', at: 'x' } },
      { ...findings[1]!, assignment: { teamId: 'web' } },
      findings[2]!,
    ];
    expect(applyFilters(items, {}).map((f) => f.id)).toEqual([items[1]!.id, items[2]!.id]);
    expect(applyFilters(items, { suppressed: 'only' }).map((f) => f.id)).toEqual([items[0]!.id]);
    expect(applyFilters(items, { suppressed: 'include' })).toHaveLength(3);
    expect(applyFilters(items, { team: 'web' }).map((f) => f.id)).toContain(items[1]!.id);
    expect(applyFilters(items, { fix: 'yes', suppressed: 'include' }).every((f) => !!f.fix)).toBe(true);
    expect(applyFilters(items, { priority: 'critical', suppressed: 'include' }).every((f) => f.priority.tier === 'critical')).toBe(true);
  });

  it('selects rows and all shown rows with labelled checkboxes; Act buttons open the dialog', () => {
    const onSelect = vi.fn();
    const onAct = vi.fn();
    const selected = new Set([findings[0]!.id]);
    const el = table({ selected, onSelect, onAct });
    const all = el.querySelector<HTMLInputElement>('#select-all')!;
    expect(all.getAttribute('aria-label')).toBe('Select all findings shown');
    expect(all.indeterminate).toBe(true);
    const boxes = [...el.querySelectorAll<HTMLInputElement>('tbody .row-select')];
    expect(boxes.every((b) => b.getAttribute('aria-label')!.startsWith('Select CVE-'))).toBe(true);
    expect(new Set(boxes.map((b) => b.id)).size).toBe(boxes.length);
    boxes[1]!.checked = true;
    boxes[1]!.dispatchEvent(new Event('change'));
    expect(onSelect).toHaveBeenLastCalledWith([boxes[1]!.closest('tr')!.getAttribute('data-finding-id')], true);
    all.checked = true;
    all.dispatchEvent(new Event('change'));
    expect(onSelect.mock.lastCall![0]).toHaveLength(findings.length);
    const act = el.querySelector<HTMLButtonElement>('tbody button')!;
    expect(act.textContent).toBe('Manage');
    expect(act.getAttribute('aria-label')).toMatch(/^Manage CVE-2021-44228 in /);
    expect(act.closest('td')!.classList.contains('action-cell')).toBe(true);
    act.click();
    expect(onAct.mock.calls[0]![1]).toBe(act);
  });

  it('has no checkboxes or Manage buttons for people who cannot act', () => {
    const el = table();
    expect(el.querySelector('input[type="checkbox"]')).toBeNull();
    expect(el.querySelector('tbody button')).toBeNull();
  });

  it('offers no clear button without filters and an empty-state message without rows', () => {
    const el = table({ findings: [], emptyText: 'No findings yet.' });
    expect(el.querySelector('.filters button')).toBeNull();
    expect(el.querySelector('table')).toBeNull();
    expect(el.querySelector('[role="status"]')!.textContent).toBe('No findings yet.');
  });

  it('renders API text as text, never as markup', () => {
    const evil = { ...findings[0]!, id: 'x', advisoryId: '<img src=x onerror=alert(1)>', targetRef: '<script>bad()</script>' };
    const el = table({ findings: [evil] });
    expect(el.querySelector('img')).toBeNull();
    expect(el.querySelector('script')).toBeNull();
    expect(el.textContent).toContain('<script>bad()</script>');
  });
});

describe('findings table: one row per advisory + package version + repository', () => {
  const base = findings.find((f) => f.asset.location.manifestPath)!;
  const inFile = (path: string, over: Partial<FindingItem> = {}): FindingItem => ({
    ...base,
    id: `${base.id}|${path}`,
    asset: { ...base.asset, id: `asset-${path}`, location: { ...base.asset.location, manifestPath: path } },
    ...over,
  });
  const three = [
    inFile('package.json', { createdAt: '2026-03-03T00:00:00.000Z', updatedAt: '2026-04-01T00:00:00.000Z' }),
    inFile('web/package.json', { createdAt: '2026-02-01T00:00:00.000Z', updatedAt: '2026-05-09T00:00:00.000Z' }),
    inFile('package-lock.json', { createdAt: '2026-03-01T00:00:00.000Z', updatedAt: '2026-03-01T00:00:00.000Z' }),
  ];
  const otherVersion = inFile('legacy/package.json', { asset: { ...base.asset, id: 'asset-old', version: '0.0.1', location: { ...base.asset.location, manifestPath: 'legacy/package.json' } } });

  it('groups the files of one version into one row with "in N files" and Added / Updated', () => {
    const el = table({ findings: [...three, otherVersion] });
    const rows = [...el.querySelectorAll('tbody tr')];
    expect(rows).toHaveLength(2);
    expect(el.querySelector('[role="status"]')!.textContent).toBe('Showing 2 findings.');
    const row = rows.find((r) => r.querySelector('details'))!;
    expect(row.querySelector('summary')!.textContent).toBe('in 3 files');
    expect([...row.querySelectorAll('.files li')].map((li) => li.textContent)).toEqual(['package-lock.json', 'package.json', 'web/package.json']);
    const dates = [...row.querySelectorAll('time')].map((t) => t.getAttribute('datetime'));
    expect(dates).toEqual(['2026-02-01T00:00:00.000Z', '2026-05-09T00:00:00.000Z']);
    expect(row.textContent).toContain('1 Feb 2026');
    expect(row.textContent).toContain('9 May 2026');
    // The other version is its own row and lists no files.
    expect(rows.find((r) => r !== row)!.querySelector('details')).toBeNull();
  });

  it('selecting a row selects all its findings; Manage acts on all of them', () => {
    const onSelect = vi.fn();
    const onAct = vi.fn();
    const el = table({ findings: three, selected: new Set([three[0]!.id]), onSelect, onAct });
    const box = el.querySelector<HTMLInputElement>('tbody .row-select')!;
    expect(box.indeterminate).toBe(true);
    box.checked = true;
    box.dispatchEvent(new Event('change'));
    expect([...onSelect.mock.lastCall![0]].sort()).toEqual(three.map((f) => f.id).sort());
    el.querySelector<HTMLButtonElement>('tbody button')!.click();
    expect(onAct.mock.calls[0]![0]).toHaveLength(3);
    const all = table({ findings: three, selected: new Set(three.map((f) => f.id)), onSelect, onAct });
    expect(all.querySelectorAll<HTMLInputElement>('tbody .row-select')[0]!.checked).toBe(true);
  });
});

describe('finding page: the files of its row', () => {
  const f: FindingItem = {
    ...findings[0]!,
    files: [
      { findingId: findings[0]!.id, manifestPath: 'package.json', state: 'AFFECTED' },
      { findingId: 'finding:other', manifestPath: 'web/package.json', state: 'NOT_AFFECTED' },
    ],
  };

  it('lists every file, linking the others', () => {
    const el = mount(renderFiles(f)!);
    expect(el.querySelector('h2')!.textContent).toBe('Found in 2 files');
    expect(el.querySelector('[aria-current="page"]')!.textContent).toBe('package.json');
    expect(el.querySelector('a')!.getAttribute('href')).toBe('/findings/finding%3Aother');
    expect(el.textContent).toContain('Not affected');
    expect(renderFiles({ ...f, files: [f.files![0]!] })).toBeNull();
  });

  it('its actions apply to every file of the row', async () => {
    const suppress = vi.fn(async (ids: readonly string[]) => ({ results: ids.map((id) => ({ id, ok: true as const })), succeeded: ids.length, failed: 0 }));
    const announce = vi.fn();
    const ctx = { api: { suppress }, teams, now: () => Date.parse('2026-06-01T00:00:00Z'), announce } as unknown as AppContext;
    const onDone = vi.fn();
    openTriageDialog({ ctx, findings: [f], alsoIds: f.files!.map((x) => x.findingId), kind: 'snooze', onDone });
    const dialog = document.querySelector<HTMLElement>('[role="dialog"]')!;
    expect(dialog.querySelector('.triage-subject')!.textContent).toContain('(in 2 files)');
    dialog.querySelector<HTMLTextAreaElement>('textarea[name="reason"]')!.value = 'planned';
    dialog.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }));
    for (let i = 0; i < 10; i++) await new Promise((r) => setTimeout(r, 0));
    expect(suppress.mock.calls[0]![0]).toEqual([findings[0]!.id, 'finding:other']);
    // One row changed, whatever the number of files.
    expect(announce.mock.calls[0]![0]).toMatch(/^Snoozed 1 finding until /);
  });
});

describe('finding detail sections', () => {
  it('shows evidence, VEX status and the AI-assisted source of an AI verdict', () => {
    const f = byAdvisoryState('CVE-2023-32681', 'NOT_AFFECTED');
    expect(mount(renderVex(f)).textContent).toContain('Not affected · Vulnerable code not in execute path');
    const v = mount(renderVerdict(f));
    expect(v.querySelector('.badge.ai')!.textContent).toBe('AI-assisted');
    expect(v.querySelector('.evidence')!.textContent).toContain('pipeline/fetch.py:12');
    expect(v.textContent).toContain('claude-sonnet');
  });

  it('labels deterministic verdicts', () => {
    const v = mount(renderVerdict(byAdvisoryState('CVE-2021-44228', 'AFFECTED')));
    expect(v.textContent).toContain('Deterministic analysis');
    expect(v.textContent).toContain('JndiLookup.lookup');
  });

  it('links the fix PR (new tab, no referrer) when Fix is held, and flags AI-authored changes', () => {
    const f = byAdvisoryState('CVE-2021-23337', 'PR_OPEN');
    const el = mount(renderFix({ ...f, remediation: { ...f.remediation!, aiAuthored: true } }, ALL)!);
    const a = el.querySelector<HTMLAnchorElement>('.pr a')!;
    expect(a.textContent).toContain('Open the fix PR (118)');
    expect(a.getAttribute('href')).toBe('https://github.com/acme/web/pull/118');
    expect(a.getAttribute('rel')).toBe('noopener noreferrer');
    expect(el.querySelector('.pr .badge.ai')!.textContent).toContain('needs human review');
    expect(el.textContent).toContain('Yes: only the lockfile changes');
  });

  it('shows fix advice and the PR link to every workspace; no upgrade wording for fix advice', () => {
    const f = byAdvisoryState('CVE-2021-23337', 'PR_OPEN');
    const detect = mount(renderFix(f, new Set<Product>(['detect']))!);
    expect(detect.textContent).toContain('4.17.19 → 4.17.21');
    expect(detect.querySelector('a[href*="pull/118"]')).not.toBeNull();
    expect(detect.querySelector('a[href="/unlock/watch"]')).toBeNull();
    expect(detect.textContent).not.toContain('part of Watch');
    const watch = mount(renderFix(f, new Set<Product>(['detect', 'watch']))!);
    expect(watch.textContent).toContain('4.17.19 → 4.17.21');
    expect(watch.querySelector('a[href*="pull/118"]')).not.toBeNull();
  });

  it('drops non-http PR links and says no PR exists yet', () => {
    const f = byAdvisoryState('CVE-2021-23337', 'PR_OPEN');
    const el = mount(renderFix({ ...f, remediation: { ...f.remediation!, url: 'javascript:alert(1)' } }, ALL)!);
    expect(el.querySelector('.pr')).toBeNull();
    expect(el.textContent).toContain('No fix PR yet');
  });

  it('shows an assignee only as "Assigned", never the personal ref; an assigned team by name', () => {
    const el = mount(renderFacts({ ...findings[0]!, assigneeRef: 'pref_7f3a', assignment: { teamId: 'web' } }, teams));
    expect(el.textContent).toContain('Assigned');
    expect(el.textContent).not.toContain('pref_7f3a');
    expect(el.textContent).toContain('Assigned toWeb');
  });
});

describe('dialogs', () => {
  it('trap focus, close on Escape and return focus to the trigger', () => {
    const trigger = mount(document.createElement('button'));
    trigger.focus();
    const onClose = vi.fn();
    const first = document.createElement('a');
    first.href = '/x';
    const m = modal('Title', [first, document.createElement('button')], { returnFocus: trigger, onClose });
    expect(m.el.getAttribute('role')).toBe('dialog');
    expect(m.el.getAttribute('aria-modal')).toBe('true');
    expect(m.el.getAttribute('aria-labelledby')).toBe(m.el.querySelector('h2')!.id);
    const close = m.el.querySelector<HTMLButtonElement>('button[aria-label="Close"]')!;
    expect(document.activeElement).toBe(close);
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true }));
    const focusables = [...m.el.querySelectorAll<HTMLElement>('a[href], button')];
    expect(document.activeElement).toBe(focusables[focusables.length - 1]);
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(m.el.isConnected).toBe(false);
    expect(document.activeElement).toBe(trigger);
  });

  it('close from the backdrop', () => {
    const d = document.createElement('div');
    d.appendChild(document.createElement('button'));
    openDialog(d);
    document.querySelector<HTMLElement>('[data-testid="backdrop"]')!.click();
    expect(d.isConnected).toBe(false);
  });
});

describe('reasons, filter labels, package column', () => {
  it('shows the decision with its reason in the status cell', () => {
    const f = { ...findings[0]!, suppression: { kind: 'snooze' as const, until: '2026-12-18T23:59:59.000Z', reason: 'Fix planned', at: '2026-12-01T00:00:00Z' } };
    const el = table({ findings: [f], filters: { suppressed: 'include' } });
    expect(el.querySelector('tbody tr')!.textContent).toContain('Snoozed until 18 Dec 2026 · Fix planned');
  });

  it('orders the snoozed-and-accepted options Hide, Show only these, Show all', () => {
    const el = table();
    expect([...el.querySelectorAll<HTMLOptionElement>('#filter-suppressed option')].map((o) => [o.value, o.textContent])).toEqual([['hide', 'Hide'], ['only', 'Show only these'], ['include', 'Show all']]);
  });

  it('keeps the version in one unbreakable piece, breakable only before it', () => {
    const el = table();
    const pkg = el.querySelector('tbody .pkg')!;
    expect(pkg.querySelector('.pkg-version')!.textContent).toMatch(/^@/);
    expect(pkg.querySelector('wbr')).not.toBeNull();
    expect(pkg.textContent).toBe(`${pkg.querySelector('.pkg-name')!.textContent}${pkg.querySelector('.pkg-version')!.textContent}`);
  });

  it('reads the reason, kind and date of a decision the api nests under `suppression`', () => {
    const page = parseHistory({
      findingId: 'f1',
      state: 'NEW',
      current: { suppression: null, assignment: null },
      items: [{ id: 'e1', type: 'suppressed', at: '2026-12-01T00:00:00Z', by: 'u1', suppression: { kind: 'not-affected', justification: 'vulnerable_code_not_present', reason: 'Not bundled', at: '2026-12-01T00:00:00Z', by: 'u1' } }],
      nextCursor: null,
    });
    expect(page.items[0]).toMatchObject({ kind: 'not-affected', justification: 'vulnerable_code_not_present', reason: 'Not bundled' });
  });
});
