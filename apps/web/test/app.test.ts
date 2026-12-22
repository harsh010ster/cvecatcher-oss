// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MockApiClient, type MockApiOptions } from '../src/api/mock.js';
import { ApiError, type ApiClient } from '../src/api/types.js';
import { mountApp, type MountedApp } from '../src/client/app.js';

let root: HTMLElement;
let app: MountedApp | undefined;
let clock: number;
let timers: (() => void)[];
let redirects: string[];

const T0 = Date.parse('2026-06-01T09:00:00.000Z');

beforeEach(() => {
  root = document.createElement('div');
  document.body.appendChild(root);
  clock = T0;
  timers = [];
  redirects = [];
  try {
    window.localStorage.clear();
  } catch {
    /* ignore */
  }
});
afterEach(() => {
  app?.destroy();
  app = undefined;
  document.body.replaceChildren();
});

const mock = (o: MockApiOptions = {}) => new MockApiClient({ products: ['detect', 'watch', 'fix'], now: () => clock, ...o });

async function start(api: ApiClient, path = '/'): Promise<MountedApp> {
  app = mountApp(root, api, {
    path,
    history: false,
    listen: false,
    now: () => clock,
    pollMs: 3000,
    setTimeout: (fn) => timers.push(fn),
    redirect: (url) => redirects.push(url),
  });
  await app.ready;
  await settle();
  return app;
}

/** Lets pending promise chains (clicks -> api -> re-render) finish. */
async function settle(): Promise<void> {
  for (let i = 0; i < 30; i++) await new Promise((r) => setTimeout(r, 0));
}

const all = (sel: string) => [...document.querySelectorAll<HTMLElement>(sel)];
const text = (sel = 'main') => document.querySelector(sel)?.textContent ?? '';
function button(name: string | RegExp): HTMLButtonElement {
  const b = all('button').find((x) => {
    // The accessible name: aria-label when present, else the text.
    const label = x.getAttribute('aria-label') ?? x.textContent!.trim();
    return typeof name === 'string' ? label === name : name.test(label);
  });
  if (!b) throw new Error(`no button ${name}: ${all('button').map((x) => x.textContent).join(' | ')}`);
  return b as HTMLButtonElement;
}
function link(name: string): HTMLAnchorElement {
  const a = all('a').find((x) => x.textContent!.trim() === name);
  if (!a) throw new Error(`no link ${name}`);
  return a as HTMLAnchorElement;
}
function labelled<T extends HTMLElement = HTMLInputElement>(label: string, scope: ParentNode = document): T {
  const l = [...scope.querySelectorAll('label')].find((x) => x.textContent!.trim() === label);
  if (!l) throw new Error(`no label ${label}`);
  return document.getElementById(l.htmlFor) as T;
}
const type = (el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement, v: string) => {
  el.focus();
  el.value = v;
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
};
const check = (el: HTMLInputElement, on = true) => {
  el.checked = on;
  el.dispatchEvent(new Event('change', { bubbles: true }));
};
async function click(el: HTMLElement): Promise<void> {
  el.click();
  await settle();
}
async function submit(form: HTMLFormElement | null): Promise<void> {
  form!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
  await settle();
}

describe('report', () => {
  it('Overview: what we found (Findings rows), the latest report per repository, a link to Findings; no ranking', async () => {
    await start(mock());
    expect(document.title).toBe('Overview · cvecatcher');
    expect(all('main h2').map((h) => h.textContent)).toEqual(['What we found', 'Latest report per repository']);
    expect(text('.found')).toContain('7 findings across 6 repositories: 5 open, 1 not affected, 1 fixed.');
    expect(all('.tile').map((t) => t.textContent)).toEqual(['Known exploited2', 'Critical2', 'High3', 'Medium0', 'Low0']);
    expect(link('See all findings').getAttribute('href')).toBe('/findings');
    // No "Fix first", no upgrade list, no table on the overview.
    expect(document.querySelector('main .fix-first, main .upgrade, main table')).toBeNull();
    expect(text()).not.toContain('Fix first');
    expect(all('.latest-reports li').map((li) => li.textContent)).toContain('acme/web · 1 Jan 2026 00:00 UTC · found 1, 1 open');
    expect(link('acme/web').getAttribute('href')).toBe('/reports/rpt_repo-github-acme-web_last');
    expect(link('All reports').getAttribute('href')).toBe('/reports');
    expect(document.querySelector('nav a[aria-current="page"]')!.textContent).toBe('Overview');
    expect((document.querySelector('#workspace-switcher') as HTMLSelectElement).value).toBe('t-acme');
  });

  it('Findings page: every finding in one table, with how we rank them', async () => {
    await start(mock(), '/findings');
    expect(document.title).toBe('Findings · cvecatcher');
    expect(text('main h1')).toBe('Findings');
    expect(all('tbody tr')).toHaveLength(7);
    expect(document.querySelector('nav a[aria-current="page"]')!.textContent).toBe('Findings');
    expect(link('Back to the overview').getAttribute('href')).toBe('/');
    expect(text('.ranking-details summary')).toBe('How we rank');
    expect(all('.ranking-list dt').map((d) => d.textContent)).toEqual(['How severe it is', 'Used in attacks today', 'How likely an attack is', 'Where it runs', 'How long it has been open']);
    expect(text('.ranking-list')).toContain('exploited 2 days, critical 7, high 30, medium 90, low none');
  });

  it('filters by priority, repo and fix, instantly and without refetching', async () => {
    const api = mock();
    await start(api, '/findings');
    const before = api.calls.length;
    type(document.querySelector<HTMLSelectElement>('#filter-priority')!, 'critical');
    await settle();
    expect(all('tbody tr')).toHaveLength(2);
    expect(document.activeElement?.id).toBe('filter-priority');
    type(document.querySelector<HTMLSelectElement>('#filter-repo')!, 'acme/orders');
    await settle();
    expect(all('tbody tr')).toHaveLength(1);
    await click(button('Clear filters'));
    type(document.querySelector<HTMLSelectElement>('#filter-fix')!, 'no');
    await settle();
    expect(all('tbody tr').map((r) => r.querySelector('th a')!.textContent)).toEqual(['CVE-2023-32681', 'CVE-2021-23337']);
    expect(api.calls.length).toBe(before);
  });

  it('bulk: selects the findings of one upgrade and snoozes them; they leave the open count and show under "only"', async () => {
    const api = mock();
    // The upgrade link (from the audit document and old bookmarks) opens the Findings page with its findings ticked.
    await start(api, '/findings?upgrade=npm%7Clodash%7C4.17.21');
    expect(text('.bulk-count')).toBe('2 findings selected');
    await click(button('Snooze…'));
    const dialog = document.querySelector('.dialog')!;
    expect(dialog.querySelector('h2')!.textContent).toBe('Snooze');
    expect(text('.triage-subject')).toBe('2 selected findings');
    const until = labelled('Snooze until', dialog);
    expect(until.getAttribute('type')).toBe('date');
    expect(until.value).toBe('2026-06-15');
    // A reason is needed: plain sentence, no api call.
    await submit(dialog.querySelector('form'));
    expect(text('.dialog [role="alert"]')).toContain('A short reason is needed.');
    expect(api.calls.some((c) => c.startsWith('suppress'))).toBe(false);
    type(labelled<HTMLTextAreaElement>('Reason', dialog), 'Bump scheduled for the next release');
    await submit(dialog.querySelector('form'));
    expect(api.calls).toContain('suppress snooze 2');
    expect(document.querySelector('.dialog')).toBeNull();
    expect(text('.toast')).toBe('Snoozed 2 findings until 15 Jun 2026.');
    expect(all('tbody tr')).toHaveLength(5);
    expect(document.querySelector('.bulk-bar')).toBeNull();
    await app!.navigate('/');
    await settle();
    expect(text('.found')).toContain('7 findings across 6 repositories: 3 open, 2 snoozed or accepted, 1 not affected, 1 fixed.');
    await app!.navigate('/findings');
    await settle();
    type(document.querySelector<HTMLSelectElement>('#filter-suppressed')!, 'only');
    await settle();
    expect(all('tbody tr')).toHaveLength(2);
    expect(text('tbody')).toContain('Snoozed until 15 Jun 2026');
  });

  it('bulk: reports partial failures in plain words and keeps the dialog open', async () => {
    const api = mock();
    await start(api, '/findings');
    // One of the selected findings disappears server-side before the call.
    const orig = api.assign.bind(api);
    vi.spyOn(api, 'assign').mockImplementation(async (ids, to) => {
      const r = await orig(ids.slice(1), to);
      return { results: [{ id: ids[0]!, ok: false, status: 404, code: 'not_found', error: 'finding not found' }, ...r.results], succeeded: r.succeeded, failed: r.failed + 1 };
    });
    check(document.querySelector<HTMLInputElement>('#select-all')!);
    await settle();
    await click(button('Assign…'));
    const dialog = document.querySelector('.dialog')!;
    type(labelled<HTMLSelectElement>('Team', dialog), 'platform');
    await submit(dialog.querySelector('form'));
    expect(text('.toast')).toBe('Assigned 6 findings to Platform.');
    expect(text('.dialog [role="alert"]')).toContain('1 finding was not changed:');
    expect(text('.dialog [role="alert"]')).toContain('1: We could not find this. It may have been removed. Go back and reload.');
  });

  it('acts on one finding: not affected needs a VEX justification', async () => {
    const api = mock();
    await start(api, '/findings');
    await click(button(/^Manage CVE-2021-44228 in org\.apache\.logging\.log4j:log4j-core@2\.14\.1/));
    const dialog = document.querySelector('.dialog')!;
    expect(all('.dialog input[type="radio"]').map((r) => (r as HTMLInputElement).value)).toEqual(['not-affected', 'snooze', 'accepted-risk']);
    type(labelled<HTMLTextAreaElement>('Reason', dialog), 'JNDI lookups disabled by flag');
    await submit(dialog.querySelector('form'));
    expect(text('.dialog [role="alert"]')).toContain('Pick why the finding does not affect you.');
    type(labelled<HTMLSelectElement>('Why is it not affected?', dialog), 'inline_mitigations_already_exist');
    await submit(dialog.querySelector('form'));
    expect(api.calls).toContain('suppress not-affected 1');
    expect(text('.toast')).toBe('Marked 1 finding not affected.');
  });

  it('every api error shows a plain sentence and a next step', async () => {
    const api = mock();
    vi.spyOn(api, 'listFindings').mockRejectedValue(new ApiError(503, 'triage store missing', 'triage_not_configured'));
    await start(api);
    expect(text('[role="alert"]')).toBe('Triage actions are not set up on this server yet.Ask your cvecatcher administrator.');
    expect(text()).not.toContain('triage store missing');
  });

  it('an empty workspace points owners to the add-repo screen with one button, others to an admin (QA N6)', async () => {
    await start(mock({ world: 'new' }));
    expect(text('h1')).toBe('Add a repository to get your first report');
    expect(link('Add repositories').getAttribute('href')).toBe('/repos/add');
    expect(all('main .button.primary')).toHaveLength(1);
    // No wall of zeros: no tiles, filters or tables before anything exists.
    expect(document.querySelector('main table, main .stats, main #filter-priority')).toBeNull();
    app!.destroy();
    root = document.createElement('div');
    document.body.appendChild(root);
    await start(mock({ world: 'new', role: 'viewer' }));
    expect(text()).toContain('Ask a workspace owner or admin to add your repositories.');
  });

  it('repositories added but none scanned yet: "Your first report is on its way" with a link to the progress', async () => {
    const api = mock({ world: 'new' });
    await api.addRepoByUrl({ gitUrl: 'https://github.com/acme/webshop' });
    await start(api);
    expect(text('h1')).toBe('Your first report is on its way');
    expect(link('See the scan progress').getAttribute('href')).toBe('/repos');
  });

  it('Reports: every saved scan report, newest first, filtered by repository; one report is a plain printable page', async () => {
    const api = mock();
    await start(api, '/reports');
    expect(document.title).toBe('Reports · cvecatcher');
    expect(document.querySelector('nav a[aria-current="page"]')!.textContent).toBe('Reports');
    expect(all('.scan-report-list li')).toHaveLength(6);
    type(document.querySelector<HTMLSelectElement>('#reports-repo')!, 'repo-github-acme-web');
    await settle();
    expect(app!.path).toBe('/reports?repo=repo-github-acme-web');
    expect(all('.scan-report-list li').map((li) => li.textContent)).toEqual(['acme/web · 1 Jan 2026 00:00 UTC · found 1, 1 open']);
    await click(link('acme/web'));
    expect(app!.path).toBe('/reports/rpt_repo-github-acme-web_last');
    expect(text('.audit-title')).toBe('acme/web');
    expect(text('.scan-report-summary')).toBe('We found 1 finding in acme/web: 1 open.');
    expect(text('.audit-ref')).toContain('Revisiona1b2c3d');
    expect(all('.scan-report-findings tbody tr').map((r) => [...r.children].map((c) => c.textContent))).toEqual([['CVE-2021-23337', 'lodash', '4.17.19', 'High', 'Open', '4.17.21', 'web/package.json']]);
    // Dropdown filters above the table (not printed).
    expect(document.querySelector('.scan-report-filters form.filters.no-print')).not.toBeNull();
    type(document.querySelector<HTMLSelectElement>('#filter-priority')!, 'low');
    expect(all('.scan-report-findings tbody tr')).toHaveLength(0);
    expect(text('.scan-report-shown')).toBe('Showing 0 of 1 finding (filtered).');
    expect(document.activeElement?.id).toBe('filter-priority');
    type(document.querySelector<HTMLSelectElement>('#filter-priority')!, 'high');
    expect(all('.scan-report-findings tbody tr')).toHaveLength(1);
    expect(text('.scan-report-gaps')).toContain('Nothing was skipped');
    expect(text()).not.toMatch(/Fix first|easiest first/);
    const print = vi.fn();
    vi.stubGlobal('print', print);
    await click(button('Download PDF'));
    expect(print).toHaveBeenCalledTimes(1);
    vi.unstubAllGlobals();
    expect(link('Findings of this repository now').getAttribute('href')).toBe('/findings?repo=acme%2Fweb');
  });

  it('a report lists what could not be checked, grouped by kind', async () => {
    await start(mock(), '/reports/rpt_repo-github-acme-legacy-reports_last');
    expect(text('.scan-report-gaps li')).toBe('Packages without an exact version: 24 components (maven) in build.gradle.');
    expect(text('.scan-report-summary')).toContain('24 components could not be checked.');
  });

  it('the Findings link of a report opens the list filtered to that repository', async () => {
    await start(mock(), '/findings?repo=acme%2Fweb');
    expect(all('tbody tr')).toHaveLength(1);
    expect((document.querySelector('#filter-repo') as HTMLSelectElement).value).toBe('acme/web');
  });

  it('viewers see findings but cannot act', async () => {
    await start(mock({ role: 'viewer' }), '/findings?upgrade=npm%7Clodash%7C4.17.21');
    expect(all('tbody tr')).toHaveLength(7);
    expect(document.querySelector('.bulk-bar')).toBeNull();
    expect(document.querySelector('#select-all')).toBeNull();
    expect(all('button').some((b) => b.textContent === 'Manage')).toBe(false);
  });
});

describe('finding page', () => {
  it('shows details, acts, and lists the history in plain words', async () => {
    const api = mock();
    await start(api, '/findings');
    const a = link('CVE-2021-44228');
    const href = a.getAttribute('href')!;
    // A finding opens in a new tab, so the list keeps its scroll and filters.
    expect(a.getAttribute('target')).toBe('_blank');
    await app!.navigate(href);
    await settle();
    expect(app!.path).toBe(href);
    expect(text('h1')).toBe('CVE-2021-44228KEV');
    expect(text()).toContain('No triage actions yet.');
    expect(document.querySelector('[role="group"][aria-label="Actions on this finding"]')).not.toBeNull();
    await click(button('Accept risk…'));
    const dialog = document.querySelector('.dialog')!;
    expect(labelled('Review the risk on', dialog).value).toBe('2026-08-30');
    type(labelled<HTMLTextAreaElement>('Reason', dialog), 'Internal only, behind VPN');
    await submit(dialog.querySelector('form'));
    expect(text('.history')).toBe('1 Jun 2026 You accepted the risk until 30 Aug 2026. Reason: Internal only, behind VPN');
    expect(text('.facts')).toContain('Risk accepted until 30 Aug 2026 · Internal only, behind VPN');
    // Changing the decision starts from the earlier one (reason pre-filled, shown as current).
    await click(button('Snooze…'));
    const again = document.querySelector('.dialog')!;
    expect(labelled<HTMLTextAreaElement>('Reason', again).value).toBe('Internal only, behind VPN');
    expect(again.textContent).toContain('Current decision: Risk accepted until 30 Aug 2026');
    type(labelled<HTMLTextAreaElement>('Reason', again), 'Fix planned next sprint');
    await submit(again.querySelector('form'));
    expect(text('.history')).toContain('You snoozed it until 15 Jun 2026. Reason: Fix planned next sprint');
    expect(text('.history')).toContain('You accepted the risk until 30 Aug 2026. Reason: Internal only, behind VPN');
    await click(button('Undo snooze or acceptance…'));
    await submit(document.querySelector('.dialog form'));
    expect(text('.history')).toContain('You ended the snooze; it is back in the report.');
    await click(button('Assign…'));
    type(labelled<HTMLSelectElement>('Team', document.querySelector('.dialog')!), 'web');
    await submit(document.querySelector('.dialog form'));
    expect(text('.history')).toContain('You assigned it to Web.');
    expect(text('.facts')).toContain('Assigned toWeb');
  });

  // WP-106's feedback components mounted on the finding page and under the report.
  it('asks "Is this finding wrong?" and sends the reason; the report has no second feedback box', async () => {
    const api = mock();
    await start(api);
    // Redesign: "Is this report useful?" is gone; feedback goes through "Help us shape this" and the page foot.
    expect(document.querySelector('[data-feedback="report"]')).toBeNull();
    await app!.navigate('/findings');
    await settle();
    await app!.navigate(link('CVE-2021-44228').getAttribute('href')!);
    await settle();
    const box = document.querySelector<HTMLElement>('[data-feedback="finding"]')!;
    expect(box.querySelector('summary')!.textContent).toBe('Is this finding wrong?');
    check(box.querySelector<HTMLInputElement>('input[type="radio"]')!);
    await submit(box.querySelector('form'));
    expect(api.feedback).toEqual([expect.objectContaining({ kind: 'finding-wrong', advisoryId: 'CVE-2021-44228', surface: 'finding' })]);
  });

  it('shows a plain error for an unknown finding with a way back', async () => {
    await start(mock(), '/findings/nope');
    expect(text('[role="alert"]')).toContain('We could not find this.');
    expect(link('← Back').getAttribute('href')).toBe('/findings');
  });
});

describe('page foot', () => {
  it('has the feedback button and no links to pages that do not exist', async () => {
    await start(mock());
    expect(button('Suggest a feature or report a problem').hidden).toBe(false);
    expect(document.querySelector('.footer nav')).toBeNull();
  });
});

describe('sign-in', () => {
  it('sends signed-out people to sign-in and back to where they were going', async () => {
    const api = mock({ signedIn: false });
    await start(api, '/repos');
    expect(app!.path).toBe('/sign-in?returnTo=%2Frepos');
    expect(document.querySelector('nav')).toBeNull();
    const buttons = all('.provider-buttons > a');
    // The mock has every login-* flag on here; WP-135 wording: "Sign in with <host>".
    expect(buttons.map((a) => a.textContent)).toEqual(['Sign in with GitHub', 'Sign in with GitLab', 'Sign in with Bitbucket', 'Sign in with Microsoft', 'Sign in with Google']);
    expect(buttons[0]!.getAttribute('href')).toBe('/v1/auth/github/start?returnTo=%2Frepos');
    // Self-managed GitLab: validated, then a full-page navigation with the host.
    const host = labelled('Your GitLab server address');
    type(host, 'gitlab.example.com');
    await submit(host.closest('form'));
    expect(text('.self-managed [role="alert"]')).toContain('That is not the address of a GitLab server.');
    type(host, 'https://gitlab.example.com/');
    await submit(host.closest('form'));
    expect(redirects).toEqual(['/v1/auth/gitlab/start?returnTo=%2Frepos&host=https%3A%2F%2Fgitlab.example.com']);
  });

  it('emails a magic link', async () => {
    const api = mock({ signedIn: false });
    await start(api, '/sign-in');
    const email = labelled('Work email');
    type(email, 'not-an-email');
    await submit(email.closest('form'));
    expect(text('.email-sign-in [role="alert"]')).toContain('That is not an email address.');
    expect(email.getAttribute('aria-invalid')).toBe('true');
    type(email, 'you@acme.example');
    await submit(email.closest('form'));
    expect(api.lastMagicLink?.email).toBe('you@acme.example');
    expect(text('.email-sign-in')).toContain('Check your inbox: we sent a sign-in link to you@acme.example.');
  });

  it('explains a failed sign-in from ?error=', async () => {
    await start(mock({ signedIn: false }), '/sign-in?error=provider_denied');
    expect(text('[role="alert"]')).toBe('Sign-in did not work.The sign-in was cancelled at the provider.Try again, and approve access when the provider asks.');
  });

  it('the magic-link landing page asks for one click and POSTs the token', async () => {
    await start(mock({ signedIn: false }), '/sign-in/email?token=mock-magic-link-9');
    const form = document.querySelector<HTMLFormElement>('form.magic-form')!;
    expect(form.getAttribute('method')).toBe('post');
    expect(form.getAttribute('action')).toBe('/auth/email/verify');
    expect(form.querySelector<HTMLInputElement>('input[name="token"]')!.value).toBe('mock-magic-link-9');
    expect(form.querySelector('button')!.textContent).toBe('Sign in to cvecatcher');
    app!.destroy();
    root = document.createElement('div');
    document.body.appendChild(root);
    await start(mock({ signedIn: false }), '/sign-in/email');
    expect(text('[role="alert"]')).toContain('This sign-in link has expired or was already used.');
  });

  it('signed-in people never see the sign-in page', async () => {
    await start(mock(), '/sign-in?returnTo=%2Fbilling');
    expect(app!.path).toBe('/billing');
  });

  it('signs out', async () => {
    const api = mock();
    await start(api);
    await click(button('Sign out'));
    expect(api.calls).toContain('signOut');
    expect(redirects).toEqual(['/sign-in']);
  });
});

describe('workspaces and invites', () => {
  it('accepts an invite, switches to that workspace and lands on its dashboard', async () => {
    const api = mock();
    const inv = api.seedInvite('member');
    await start(api, `/invite/${inv.id}?token=${inv.token}`);
    await click(button('Accept and open the workspace'));
    expect(api.calls).toContain(`acceptInvite ${inv.id}`);
    expect(api.calls).toContain('switchWorkspace t-globex');
    expect(app!.path).toBe('/');
    const sw = document.querySelector<HTMLSelectElement>('#workspace-switcher')!;
    expect([...sw.options].map((o) => o.textContent)).toEqual(['Acme (owner)', 'Globex (member)', 'New workspace…']);
    expect(sw.value).toBe('t-globex');
  });

  it('an invalid invite explains itself', async () => {
    const api = mock();
    await start(api, '/invite/inv-x?token=t');
    await click(button('Accept and open the workspace'));
    expect(text('[role="alert"]')).toContain('This invite is no longer valid');
  });

  it('signed-out invitees sign in with the invite as returnTo', async () => {
    await start(mock({ signedIn: false }), '/invite/inv-1?token=tok');
    expect(text('h1')).toBe('You are invited to a workspace');
    expect(link('Sign in with GitHub').getAttribute('href')).toBe('/v1/auth/github/start?returnTo=%2Finvite%2Finv-1%3Ftoken%3Dtok');
  });

  it('creates a workspace from the switcher and opens the add-repo screen', async () => {
    const api = mock();
    await start(api);
    type(document.querySelector<HTMLSelectElement>('#workspace-switcher')!, '__new');
    await settle();
    const dialog = document.querySelector('.dialog')!;
    type(labelled('Workspace name', dialog), 'Side project');
    await submit(dialog.querySelector('form'));
    expect(api.calls).toContain('createWorkspace');
    expect(app!.path).toBe('/repos/add');
    expect(document.querySelector<HTMLSelectElement>('#workspace-switcher')!.selectedOptions[0]!.textContent).toBe('Side project (owner)');
  });
});

describe('adding repositories (WP-140 one screen)', () => {
  /** Simulated time a person needs per step (reading, clicking). Conservative. */
  const THINK_MS = 20_000;

  it('takes a new workspace from sign-up to first findings in under 5 minutes (measured with the mock)', async () => {
    const api = mock({ world: 'new', products: ['detect', 'watch'], scanMs: 90_000 });
    const think = () => (clock += THINK_MS);
    const signUp = clock;
    await start(api, '/onboarding'); // where the api sends a new sign-up: the old address opens the one screen
    expect(app!.path).toBe('/repos/add');
    think();
    expect(text('h1')).toBe('Add repositories');
    await click(button('Give read access to your repositories'));
    expect(redirects).toHaveLength(1);
    expect(redirects[0]).toMatch(/^\/connect\/callback\?installation_id=\d+&setup_action=install&state=/);
    think(); // installing the GitHub App on GitHub
    await app!.show(redirects[0]!); // GitHub sends the browser back
    await settle();
    expect(app!.path).toBe('/repos/add');
    expect(text('.toast')).toBe('GitHub is connected. Pick the repositories to add.');
    expect(all('.add-row').map((li) => li.textContent)).toContain('acme/old-sitePublicArchived');
    await click(button('Add acme/orders'));
    await click(button('Add acme/web'));
    think();
    expect(all('.add-row.is-added').map((li) => li.querySelector('.repo-name')!.textContent)).toEqual(['acme/orders', 'acme/web']);
    expect(all('.scan-card')).toHaveLength(2);
    // Poll until the scans finish: each tick advances the clock by the poll interval.
    for (let i = 0; i < 200 && timers.length; i++) {
      clock += 3000;
      timers.shift()!();
      await settle();
    }
    expect(all('.scan-card.finished')).toHaveLength(2);
    expect(text('.scan-card .scan-final-line')).toMatch(/^Done in 1 min 3\d s: \d+ problems?/);
    await click(all('.scan-card a').find((a) => a.textContent === 'Open the report')!);
    expect(app!.path).toBe('/repos/repo-github-acme-orders');
    const elapsed = clock - signUp;
    expect(elapsed).toBeLessThan(5 * 60_000);
  });

  it('explains a limit of the installation', async () => {
    const api = mock({ world: 'new', limits: { privateRepos: 1 } });
    await api.finishConnection({ installationId: '1', code: 'c' }); // a GitHub install without our state
    await start(api, '/repos/add');
    await click(button('Add acme/orders'));
    await click(button('Add acme/payments'));
    expect(text('[role="alert"]')).toContain('1 private repository');
    expect(all('[role="alert"] a')).toHaveLength(0);
  });

  it('adds a public GitHub link and explains a bad one', async () => {
    const api = mock({ world: 'new' });
    await start(api, '/repos/add');
    const form = document.querySelector<HTMLFormElement>('.paste-form')!;
    type(labelled('Or paste a public GitHub link', form), 'ftp://example.com/x');
    await submit(form);
    expect(text('.paste-errors [role="alert"]')).not.toBe('');
    expect(api.calls).not.toContain('addRepoByUrl');
    type(labelled('Or paste a public GitHub link', form), 'https://github.com/expressjs/express');
    await submit(form);
    expect(api.calls).toContain('addRepoByUrl');
    expect(all('.scan-card').map((c) => c.querySelector('.repo-name')!.textContent)).toEqual(['expressjs/express']);
  });

  it('the connect callback explains a rejected or incomplete connection', async () => {
    await start(mock({ world: 'new' }), '/connect/callback?state=forged&code=x');
    expect(text('[role="alert"]')).toContain('This connection attempt was started by someone else or in another workspace.');
    expect(link('Back to adding repositories').getAttribute('href')).toBe('/repos/add');
    await app!.show('/connect/callback?setup_action=request&state=s');
    expect(text('h1')).toBe('Waiting for approval');
    await app!.show('/connect/callback');
    expect(text()).toContain('GitHub sent you back here without the details we need.');
  });

  it('members cannot add repositories', async () => {
    await start(mock({ world: 'new', role: 'member' }), '/repos/add');
    expect(text()).toContain('Only workspace owners and admins add repositories.');
  });
});

describe('repositories', () => {
  it('lists repositories in plain words; removes one', async () => {
    const api = mock();
    await start(api, '/repos');
    const rows = all('.repo-row');
    expect(rows).toHaveLength(6);
    expect(text()).not.toMatch(/Free plan|Environment|Include test fixtures/);
    expect(document.querySelector('main input[type="checkbox"]')).toBeNull();
    expect(all('.pill').map((p) => p.textContent)).toContain('Checked 1 Jan 2026');
    await click(button('Remove acme/web'));
    expect(text('.dialog h2')).toBe('Remove acme/web?');
    await click(button('Remove'));
    expect(api.calls).toContain('removeRepo repo-github-acme-web');
    expect(all('.repo-row')).toHaveLength(5);
    expect(text('.toast')).toBe('Removed acme/web.');
  });

  it('the details view keeps environment, internet-facing and "Include test fixtures" and saves them', async () => {
    const api = mock();
    vi.spyOn(api, 'listRepos').mockImplementation(async () => {
      const page = await MockApiClient.prototype.listRepos.call(api);
      return { ...page, items: page.items.map((r) => (r.ref === 'acme/web' ? { ...r, includeTestFixtures: false, skippedTestFixtures: 880 } : r)) };
    });
    const update = vi.spyOn(api, 'updateRepo');
    await start(api, '/repos');
    await click(document.querySelector<HTMLAnchorElement>('a[aria-label="Details of acme/web"]')!);
    expect(app!.path).toBe('/repos/repo-github-acme-web/settings');
    expect(text('h1')).toBe('acme/web');
    expect(text()).toContain('The last scan skipped 880 test-fixture files.');
    const box = document.querySelector<HTMLInputElement>('#repo-fixtures')!;
    expect(box.checked).toBe(false);
    box.checked = true;
    type(document.querySelector<HTMLSelectElement>('#repo-environment')!, 'staging');
    await submit(document.querySelector('form.repo-settings'));
    expect(api.calls).toContain('updateRepo repo-github-acme-web');
    expect(text('[role="status"]')).toContain('Saved. It applies from the next scan on.');
    expect(update).toHaveBeenCalledWith('repo-github-acme-web', { environment: 'staging', internetFacing: true, includeTestFixtures: true });
    await click(button('Scan again now'));
    expect(api.calls).toContain('rescanRepo repo-github-acme-web');
    expect(app!.path).toBe('/repos');
  });

  it('cancelling the confirmation changes nothing', async () => {
    const api = mock();
    await start(api, '/repos');
    await click(button('Remove acme/web'));
    await click(button('Cancel'));
    expect(api.calls.some((c) => c.startsWith('removeRepo'))).toBe(false);
  });

  it('Settings shows the GitHub connection and disconnects it', async () => {
    const api = mock();
    await start(api, '/connections');
    expect(app!.path).toBe('/settings');
    expect(text('.connected')).toContain('GitHub, installation 4242, connected 1 Jan 2026');
    await click(button('Disconnect GitHub installation 4242'));
    expect(text('.dialog')).toContain('We stop reading the repositories this connection gives us');
    await click(button('Disconnect'));
    expect(text('.toast')).toBe('GitHub is disconnected.');
    expect(text('.connected')).toContain('Not connected.');
  });
});

describe('members', () => {
  it('invites by email with a role and shows the link once', async () => {
    const api = mock();
    await start(api, '/members');
    expect(all('tbody tr').map((r) => r.querySelector('th')!.textContent)).toEqual(['You (you)', 'Sam', 'Kim']);
    const form = document.querySelector<HTMLFormElement>('.invite-form')!;
    type(labelled('Email address', form), 'lee@acme.example');
    type(labelled<HTMLSelectElement>('Role', form), 'admin');
    await submit(form);
    expect(api.calls).toContain('createInvite admin');
    expect(text('.alert.success')).toContain('Invite sent to lee@acme.example.');
    expect(document.querySelector<HTMLInputElement>('#invite-link')!.value).toMatch(/\/invite\/inv-\d+\?token=tok-\d+$/);
    const pending = document.querySelector('tbody[data-invites] tr')!;
    expect(pending.textContent).toContain('lee@acme.example');
    expect(pending.textContent).toContain('Invited');
    expect(pending.textContent).toContain('Admin');
    expect(pending.textContent).toContain('Until 8 Jun 2026');
  });

  it('changes a role and explains the last-owner rule', async () => {
    const api = mock();
    await start(api, '/members');
    const kim = document.querySelector<HTMLSelectElement>('#role-u-3')!;
    expect(kim.getAttribute('aria-label')).toBe('Role of Kim');
    type(kim, 'viewer');
    await settle();
    expect(api.calls).toContain('setMemberRole u-3 viewer');
    expect(text('.toast')).toContain('Kim is now viewer.');
    await click(button('Leave this workspace'));
    await click(button('Leave'));
    expect(text('[role="alert"]')).toContain('A workspace needs at least one owner.');
  });

  it('members see the list but no invite form; a member limit is explained', async () => {
    await start(mock({ role: 'member' }), '/members');
    expect(document.querySelector('.invite-form')).toBeNull();
    expect(document.querySelector('#role-u-3')).toBeNull();
    app!.destroy();
    root = document.createElement('div');
    document.body.appendChild(root);
    await start(mock({ limits: { members: 3 } }), '/members');
    const form = document.querySelector<HTMLFormElement>('.invite-form')!;
    type(labelled('Email address', form), 'lee@acme.example');
    await submit(form);
    expect(text('[role="alert"]')).toContain('3 members');
  });
});

describe('notifications', () => {
  it('saves email and Slack per team', async () => {
    const api = mock();
    const update = vi.spyOn(api, 'updateTeam');
    await start(api, '/settings/notifications');
    const form = document.querySelector<HTMLFormElement>('form[aria-labelledby="team-platform-title"]')!;
    type(labelled<HTMLSelectElement>('Email', form), 'list');
    type(labelled('List address', form), 'nope');
    await submit(form);
    expect(text('form[aria-labelledby="team-platform-title"] [role="alert"]')).toContain('That is not an email address.');
    type(labelled('List address', form), 'platform-sec@acme.example');
    type(labelled('Slack channel', form), 'platform-alerts');
    type(labelled<HTMLSelectElement>('Notify about', form), 'critical');
    await submit(form);
    expect(update).toHaveBeenCalledWith(expect.objectContaining({ id: 'platform', notifyThreshold: 'critical', channels: { slack: '#platform-alerts', email: 'platform-sec@acme.example' } }));
    expect(text('form[aria-labelledby="team-platform-title"] .form-status')).toBe('Saved. Platform is notified about critical findings and above.');
  });

});

describe('shell', () => {
  it('in-app links navigate without a page load; /v1 links are left to the browser', async () => {
    await start(mock());
    await click(document.querySelector<HTMLAnchorElement>('nav a[href="/repos"]')!);
    expect(app!.path).toBe('/repos');
    expect(document.title).toBe('Repositories · cvecatcher');
    // Focus goes to the page heading (preventScroll), not to <main>.
    expect(document.activeElement).toBe(document.querySelector('main h1'));
  });

  it('unknown pages', async () => {
    await start(mock({ products: ['detect'] }), '/nope');
    expect(text('h1')).toBe('Page not found');
    await app!.show('/billing');
    expect(text('h1')).toBe('Page not found');
    await app!.show('/');
    expect(text('.todo')).not.toContain('part of Watch');
  });

  it('says so when entitlements could not be read, and shows Detect only', async () => {
    const api = mock();
    vi.spyOn(api, 'getSession').mockImplementation(async () => ({ ...(await MockApiClient.prototype.getSession.call(api)), products: ['detect'], entitlementsKnown: false }));
    await start(api, '/findings');
    expect(text('.banner')).toBe('Product entitlements could not be read; showing Detect features only.');
    expect(document.querySelector('#filter-fix')).not.toBeNull();
  });
});
