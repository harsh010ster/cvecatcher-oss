// @vitest-environment happy-dom
/**
 * The web app with every feature flag off and with everything on: only GitHub (repos and sign-in) unless a host-* /
 * login-* flag says otherwise; operators get a flags page.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { FEATURE_FLAGS } from '@cvecatcher/contracts';
import { BUILT_IN_FLAG_DEFAULTS } from '../../../packages/platform-core/src/flags/index.js';
import { HttpApiClient, type FetchLike } from '../src/api/client.js';
import { MockApiClient, createMockUpstream, type MockApiOptions } from '../src/api/mock.js';
import { ApiError, FEATURE_FLAG_KEYS, type ApiClient } from '../src/api/types.js';
import { mountApp, type MountedApp } from '../src/client/app.js';
import { explainError } from '../src/client/errors.js';
import { ALL_FLAGS_ON, DEFAULT_FLAGS, hostEnabled, parseFlags, productsAllowed } from '../src/client/flags.js';
import { ALL_FLAGS_OFF } from './flag-sets.js';

let root: HTMLElement;
let app: MountedApp | undefined;
let redirects: string[];
const T0 = Date.parse('2026-06-01T09:00:00.000Z');

beforeEach(() => {
  root = document.createElement('div');
  document.body.appendChild(root);
  redirects = [];
});
afterEach(() => {
  app?.destroy();
  app = undefined;
  document.body.replaceChildren();
});

const flagsOff = (o: MockApiOptions = {}) => new MockApiClient({ products: ['detect'], now: () => T0, flags: ALL_FLAGS_OFF, ...o });
const allOn = (o: MockApiOptions = {}) => new MockApiClient({ products: ['detect', 'watch', 'fix'], now: () => T0, ...o });

async function settle(): Promise<void> {
  for (let i = 0; i < 30; i++) await new Promise((r) => setTimeout(r, 0));
}
async function start(api: ApiClient, path = '/'): Promise<MountedApp> {
  app = mountApp(root, api, { path, history: false, listen: false, now: () => T0, pollMs: 3000, setTimeout: () => 0, redirect: (u) => redirects.push(u) });
  await app.ready;
  await settle();
  return app;
}
const all = (sel: string) => [...document.querySelectorAll<HTMLElement>(sel)];
const text = (sel = 'main') => document.querySelector(sel)?.textContent ?? '';
// The sidebar list (daily pages) plus the profile menu's page links, in screen order.
const navLabels = () => all('.sidebar nav a, .profile-menu a[role="menuitem"]').map((a) => a.textContent);
function button(name: string | RegExp): HTMLButtonElement {
  const b = all('button').find((x) => (typeof name === 'string' ? x.textContent!.trim() === name : name.test(x.textContent!.trim())));
  if (!b) throw new Error(`no button ${String(name)}: ${all('button').map((x) => x.textContent).join(' | ')}`);
  return b as HTMLButtonElement;
}
function labelled<T extends HTMLElement = HTMLInputElement>(label: string): T {
  const l = all('label').find((x) => x.textContent!.trim() === label) as HTMLLabelElement | undefined;
  if (!l) throw new Error(`no label ${label}`);
  return document.getElementById(l.htmlFor) as T;
}

describe('flag helpers', () => {
  it('the web copies match contracts and platform-core', () => {
    expect([...FEATURE_FLAG_KEYS]).toEqual([...FEATURE_FLAGS]);
    expect(DEFAULT_FLAGS).toEqual(BUILT_IN_FLAG_DEFAULTS);
  });

  it('parseFlags: absent = everything on (no flags deployment); a flag the API did not send is off', () => {
    expect(parseFlags(undefined)).toEqual(ALL_FLAGS_ON);
    const p = parseFlags({ slack: true, comply: 'yes', unknown: true });
    expect(p.slack).toBe(true);
    expect(p.comply).toBe(false);
    expect(p['host-gitlab']).toBe(false);
    expect(Object.keys(p)).toEqual([...FEATURE_FLAG_KEYS]);
  });

  it('hosts and products follow their flags', () => {
    expect(hostEnabled(ALL_FLAGS_OFF, 'github')).toBe(true);
    expect(hostEnabled(ALL_FLAGS_OFF, 'gitlab')).toBe(false);
    expect(hostEnabled({ ...ALL_FLAGS_OFF, 'host-gitlab': true }, 'gitlab')).toBe(true);
    expect(productsAllowed(['detect', 'watch', 'fix', 'comply'], ALL_FLAGS_OFF)).toEqual(['detect', 'watch']);
    expect(productsAllowed(['detect', 'fix', 'comply'], ALL_FLAGS_ON)).toEqual(['detect', 'fix', 'comply']);
  });

  it('feature_disabled is explained plainly', () => {
    expect(explainError(new ApiError(404, 'x', 'feature_disabled', { flag: 'slack' })).message).toBe('This is not available in your workspace.');
  });
});

describe('every flag off', () => {
  it('the navigation has no Exports while comply is off', async () => {
    const api = flagsOff();
    await start(api, '/');
    expect(navLabels()).toEqual(['Overview', 'Findings', 'Assigned to me', 'Reports', 'Repositories', 'People', 'Settings']);
  });

  it('a new workspace: adding offers GitHub read access and a public link only', async () => {
    const api = flagsOff({ world: 'new' });
    await start(api, '/onboarding');
    expect(text()).toContain('Give read access to your repositories');
    expect(text()).toContain('Or paste a public GitHub link');
    expect(text()).not.toMatch(/GitLab|Bitbucket|Azure|Gitea|deploy key|Upload a lockfile/);
  });

  it('the empty report names only GitHub', async () => {
    await start(flagsOff({ world: 'new' }), '/');
    expect(text()).toContain('Add a repository from GitHub or paste a public link');
    expect(text()).not.toContain('GitLab');
  });

  it('notifications have no Slack field', async () => {
    await start(flagsOff(), '/settings/notifications');
    expect(all('label').map((l) => l.textContent)).not.toContain('Slack channel');
    expect(text()).not.toMatch(/slack/i);
  });

  it('sign-in shows GitHub only: no Google, no email form', async () => {
    await start(flagsOff({ signedIn: false }), '/sign-in');
    const buttons = all('main a, main button').map((b) => b.textContent!.trim()).filter((t) => /GitHub|Google|GitLab|Bitbucket|Microsoft|email/i.test(t));
    expect(buttons.some((b) => /GitHub/.test(b))).toBe(true);
    expect(buttons.some((b) => /Google/.test(b))).toBe(false);
    expect(buttons.some((b) => /GitLab|Bitbucket|Microsoft/.test(b))).toBe(false);
    expect(all('input[type=email]')).toHaveLength(0);
  });

  it('the mock api refuses flagged endpoints like the real one (feature_disabled)', async () => {
    const api = flagsOff();
    await expect(api.startConnection({ provider: 'gitlab' })).rejects.toMatchObject({ status: 404, code: 'feature_disabled' });
    await expect(api.addRepoByUrl({ gitUrl: 'https://git.example.test/a/b.git' })).rejects.toMatchObject({ code: 'feature_disabled' });
    await expect(api.uploadFiles('app', [{ path: 'package-lock.json', content: '{}' }])).rejects.toMatchObject({ code: 'feature_disabled' });
  });
});

describe('switched on (globally or for a beta workspace)', () => {
  it('with everything on: Exports in the navigation, other hosts named in the empty report, Slack', async () => {
    const api = allOn({ world: 'new' });
    await start(api, '/');
    expect(navLabels()).toContain('Exports');
    expect(text()).toContain('GitLab');
    // Any Git URL (host-generic) can be pasted.
    expect((await api.addRepoByUrl({ gitUrl: 'https://git.example.test/a/b.git' })).added).toHaveLength(1);
    await app!.show('/settings/notifications');
    expect(all('label').map((l) => l.textContent)).toContain('Slack channel');
  });

  it('a workspace override turns one capability on for that workspace only', async () => {
    const api = flagsOff({ world: 'new' });
    await api.setWorkspaceFlag('host-gitlab', 't-acme', true).catch(() => undefined); // operator only: refused
    expect(api.workspaceFlags.size).toBe(0);
    api.workspaceFlags.set('t-acme|host-gitlab', true);
    api.workspaceFlags.set('t-acme|comply', true);
    api.workspaceFlags.set('t-other|slack', true);
    await start(api, '/');
    expect(text()).toContain('GitHub or GitLab');
    expect(navLabels()).toContain('Exports');
    expect((await api.getSession()).flags.slack).toBe(false);
  });

  it('GET /v1/me without flags (self-hosted / older api) behaves as before flags existed', async () => {
    const api = allOn({ meWithoutFlags: true });
    const s = await new HttpApiClient({ fetch: fetchOver(api) }).getSession();
    expect(s.flags).toEqual(ALL_FLAGS_ON);
  });
});

describe('operator flags page', () => {
  it('only platform admins see it', async () => {
    await start(flagsOff(), '/admin/flags');
    expect(navLabels()).not.toContain('Admin');
    expect(text()).toContain('Page not found');
  });

  it('lists every flag; turns one on for everyone; sets and clears a workspace override', async () => {
    const api = flagsOff({ roles: ['tenant-admin', 'platform-admin'] });
    await start(api, '/admin/flags');
    expect(navLabels()).toContain('Admin');
    // One Admin entry; the operator pages are tabs.
    expect(all('nav.tabs a').map((a) => a.textContent)).toEqual(['Flags', 'Insights']);
    expect(document.querySelector('nav.tabs a[aria-current="page"]')!.textContent).toBe('Flags');
    expect(all('tr[data-flag-row]').map((r) => r.dataset['flagRow'])).toEqual([...FEATURE_FLAG_KEYS]);
    const effective = (f: string) => document.querySelector<HTMLElement>(`tr[data-flag-row="${f}"] td[data-effective]`)?.dataset['effective'];
    expect(effective('comply')).toBe('false');
    document.querySelector<HTMLButtonElement>('button[data-flag="comply"]')!.click();
    await settle();
    expect(api.calls).toContain('setGlobalFlags comply');
    expect(effective('comply')).toBe('true');

    (labelled<HTMLSelectElement>('Flag')).value = 'host-gitlab';
    labelled('Workspace id').value = 't-beta';
    (labelled<HTMLSelectElement>('Value')).value = 'on';
    button('Save override').closest('form')!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    await settle();
    expect(api.calls).toContain('setWorkspaceFlag host-gitlab t-beta true');
    expect(document.querySelector('tr[data-flag-row="host-gitlab"]')!.textContent).toContain('t-beta: on');
    (labelled<HTMLSelectElement>('Value')).value = 'clear';
    labelled('Workspace id').value = 't-beta';
    (labelled<HTMLSelectElement>('Flag')).value = 'host-gitlab';
    button('Save override').closest('form')!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    await settle();
    expect(api.calls).toContain('setWorkspaceFlag host-gitlab t-beta null');
    expect(api.workspaceFlags.size).toBe(0);
  });

  it('the HTTP client speaks the operator routes', async () => {
    const api = flagsOff({ roles: ['platform-admin'] });
    const client = new HttpApiClient({ fetch: fetchOver(api) });
    await client.getSession();
    await client.setGlobalFlags({ slack: true });
    await client.setWorkspaceFlag('comply', 't-acme', true);
    const admin = await client.getFlagAdmin();
    expect(admin.flags.find((f) => f.flag === 'slack')).toMatchObject({ global: true, effective: true });
    expect(admin.flags.find((f) => f.flag === 'comply')!.overrides).toEqual([expect.objectContaining({ tenantId: 't-acme', enabled: true })]);
    expect((await client.getSession()).flags).toMatchObject({ slack: true, comply: true, 'host-gitlab': false });
    const viewer = new HttpApiClient({ fetch: fetchOver(flagsOff()) });
    await viewer.getSession();
    await expect(viewer.getFlagAdmin()).rejects.toMatchObject({ status: 403 });
  });
});

/** fetch over the mock's HTTP routes (no socket), as apiClient.test.ts does. */
function fetchOver(api: MockApiClient): FetchLike {
  const upstream = createMockUpstream(api);
  return async (url, init) => {
    const res = await upstream({ method: init.method as 'GET', path: url, headers: init.headers, ...(init.body ? { body: new TextEncoder().encode(init.body) } : {}) });
    const text = new TextDecoder().decode(res.body);
    return { status: res.status, ok: res.status < 400, json: async () => JSON.parse(text) as unknown };
  };
}
