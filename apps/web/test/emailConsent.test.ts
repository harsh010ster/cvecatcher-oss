// @vitest-environment happy-dom
/**
 * E-mail opt-in, default off. A one-time card with one unticked checkbox on the first signed-in
 * screen, and the same checkbox in Settings → Notifications.
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { MockApiClient } from '../src/api/mock.js';
import { mountApp, type MountedApp } from '../src/client/app.js';
import { EMAIL_CONSENT_CARD_TITLE, EMAIL_CONSENT_LABEL } from '../src/client/emailConsent.js';
import { ALL_FLAGS_OFF } from './flag-sets.js';

let root: HTMLElement;
let app: MountedApp | undefined;
const T0 = Date.parse('2026-12-04T09:00:00.000Z');

beforeEach(() => {
  root = document.createElement('div');
  document.body.appendChild(root);
});
afterEach(() => {
  app?.destroy();
  app = undefined;
  document.body.replaceChildren();
});

const api = () => new MockApiClient({ products: ['detect'], now: () => T0, flags: ALL_FLAGS_OFF });
async function settle(): Promise<void> {
  for (let i = 0; i < 40; i++) await new Promise((r) => setTimeout(r, 0));
}
async function start(a: MockApiClient, path = '/'): Promise<MountedApp> {
  app?.destroy();
  app = mountApp(root, a, { path, history: false, listen: false, now: () => T0, pollMs: 3000, setTimeout: () => 0, redirect: () => undefined });
  await app.ready;
  await settle();
  return app;
}
const card = () => document.querySelector<HTMLFormElement>('.email-consent-card');
const box = (scope: ParentNode = document) => scope.querySelector<HTMLInputElement>('input[data-email-consent]');

describe('first-run card', () => {
  it('shows once with one unticked checkbox; saving it unticked records "no" and it does not come back', async () => {
    const a = api();
    a.emailConsent = { optedIn: false, asked: false };
    await start(a);
    expect(card()?.textContent).toContain(EMAIL_CONSENT_CARD_TITLE);
    expect(card()!.textContent).toContain(EMAIL_CONSENT_LABEL);
    expect(card()!.querySelectorAll('input[type="checkbox"]')).toHaveLength(1);
    expect(box(card()!)!.checked).toBe(false);
    card()!.requestSubmit();
    await settle();
    expect(a.calls).toContain('setEmailConsent:false');
    expect(a.emailConsent).toMatchObject({ optedIn: false, asked: true });
    expect(card()).toBeNull();
    await start(a, '/repos');
    expect(card()).toBeNull();
  });

  it('ticking the box opts in, with the time', async () => {
    const a = api();
    a.emailConsent = { optedIn: false, asked: false };
    await start(a);
    box(card()!)!.checked = true;
    card()!.requestSubmit();
    await settle();
    expect(a.emailConsent).toEqual({ optedIn: true, asked: true, optedInAt: new Date(T0).toISOString() });
    expect(card()).toBeNull();
  });

  it('is not shown to someone who already answered', async () => {
    await start(api());
    expect(card()).toBeNull();
  });
});

describe('Settings → Notifications', () => {
  it('shows the current choice and saves changes both ways', async () => {
    const a = api();
    await start(a, '/settings');
    const section = document.querySelector<HTMLElement>('[aria-labelledby="notify-title"]')!;
    const input = box(section)!;
    expect(section.textContent).toContain(EMAIL_CONSENT_LABEL);
    expect(input.checked).toBe(false);
    input.checked = true;
    input.dispatchEvent(new Event('change'));
    await settle();
    expect(a.emailConsent.optedIn).toBe(true);
    expect(section.textContent).toContain('Saved. We will e-mail you reminders');
    input.checked = false;
    input.dispatchEvent(new Event('change'));
    await settle();
    expect(a.emailConsent).toMatchObject({ optedIn: false, asked: true });
    expect(a.emailConsent.optedInAt).toBeUndefined();
  });
});
