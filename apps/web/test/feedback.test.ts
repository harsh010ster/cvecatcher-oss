// @vitest-environment happy-dom
import { afterEach, describe, expect, it } from 'vitest';
import {
  FEEDBACK_REASONS, FEEDBACK_TEXT_MAX, FeedbackError, cleanFeedbackText, httpFeedbackSender, renderFindingFeedback, renderReportFeedback, type FeedbackBody,
} from '../src/client/components/feedback.js';
import type { FetchInit } from '../src/api/client.js';

afterEach(() => document.body.replaceChildren());
const tick = () => new Promise((r) => setTimeout(r, 0));

function capture(fail?: number) {
  const sent: FeedbackBody[] = [];
  const send = async (b: FeedbackBody) => {
    if (fail) throw new FeedbackError(fail);
    sent.push(b);
  };
  return { sent, send };
}

describe('"Is this finding wrong?"', () => {
  it('offers the five reasons and sends advisory id, ecosystem, reason and the comment only', async () => {
    const { sent, send } = capture();
    const el = renderFindingFeedback({ advisoryId: 'GHSA-29mw-wpgm-hmr9', ecosystem: 'npm', send });
    document.body.appendChild(el);
    expect(el.querySelector('summary')!.textContent).toBe('Is this finding wrong?');
    const radios = [...el.querySelectorAll<HTMLInputElement>('input[type=radio]')];
    expect(radios.map((r) => r.value)).toEqual([...FEEDBACK_REASONS]);
    for (const r of radios) expect(el.querySelector(`label[for="${r.id}"]`)).not.toBeNull();
    radios[2]!.checked = true;
    el.querySelector<HTMLInputElement>('input.feedback-text')!.value = '  fixed\n in 4.17.21  ';
    el.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }));
    await tick();
    expect(sent).toEqual([{ kind: 'finding-wrong', advisoryId: 'GHSA-29mw-wpgm-hmr9', ecosystem: 'npm', reason: 'already-fixed', surface: 'finding', text: 'fixed in 4.17.21' }]);
    expect(el.querySelector('form')).toBeNull();
    expect(el.textContent).toContain('Thanks');
  });

  it('asks for a reason before sending', async () => {
    const { sent, send } = capture();
    const el = renderFindingFeedback({ advisoryId: 'CVE-2021-44228', send });
    document.body.appendChild(el);
    el.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }));
    await tick();
    expect(sent).toEqual([]);
    expect(el.querySelector('.feedback-status')!.textContent).toBe('Pick a reason first.');
  });

  it('keeps the form and explains when sending fails', async () => {
    const { send } = capture(429);
    const el = renderFindingFeedback({ advisoryId: 'CVE-2021-44228', send });
    document.body.appendChild(el);
    el.querySelector<HTMLInputElement>('input[type=radio]')!.checked = true;
    el.querySelector('form')!.dispatchEvent(new Event('submit', { cancelable: true }));
    await tick();
    expect(el.querySelector('form')).not.toBeNull();
    expect(el.querySelector('.feedback-status')!.textContent).toMatch(/try again/);
    expect(el.querySelector<HTMLButtonElement>('button[type=submit]')!.disabled).toBe(false);
  });
});

describe('report thumbs and comment', () => {
  it('sends a rating with an optional one-line comment', async () => {
    const { sent, send } = capture();
    const el = renderReportFeedback({ send });
    document.body.appendChild(el);
    const form = el.querySelector('form')!;
    expect(form.hidden).toBe(true);
    el.querySelector<HTMLButtonElement>('[data-rating="-1"]')!.click();
    expect(form.hidden).toBe(false);
    expect(el.querySelector('[data-rating="-1"]')!.getAttribute('aria-pressed')).toBe('true');
    expect(el.querySelector('[data-rating="1"]')!.getAttribute('aria-pressed')).toBe('false');
    const input = el.querySelector<HTMLInputElement>('input.feedback-text')!;
    expect(input.maxLength).toBe(FEEDBACK_TEXT_MAX);
    input.value = 'too many low alerts';
    form.dispatchEvent(new Event('submit', { cancelable: true }));
    await tick();
    expect(sent).toEqual([{ kind: 'thumbs', rating: -1, surface: 'report', text: 'too many low alerts' }]);
    expect(el.textContent).toContain('Thanks');
  });

  it('cleans comment text to one capped line', () => {
    expect(cleanFeedbackText('  a\n\tb  ')).toBe('a b');
    expect(cleanFeedbackText('   ')).toBeUndefined();
    expect(cleanFeedbackText('x'.repeat(999))).toHaveLength(FEEDBACK_TEXT_MAX);
  });
});

describe('httpFeedbackSender', () => {
  it('posts JSON with the CSRF token and maps errors', async () => {
    const calls: { url: string; init: FetchInit }[] = [];
    let status = 201;
    const send = httpFeedbackSender({ fetch: async (url, init) => { calls.push({ url, init }); return { status, ok: status < 300, json: async () => ({}) }; }, csrf: () => 'tok' });
    await send({ kind: 'thumbs', rating: 1, surface: 'report' });
    expect(calls[0]!.url).toBe('/v1/feedback');
    expect(calls[0]!.init).toMatchObject({ method: 'POST', credentials: 'same-origin', headers: { 'x-csrf-token': 'tok', 'content-type': 'application/json' } });
    expect(JSON.parse(calls[0]!.init.body!)).toEqual({ kind: 'thumbs', rating: 1, surface: 'report' });
    status = 429;
    await expect(send({ kind: 'thumbs', rating: 1, surface: 'report' })).rejects.toBeInstanceOf(FeedbackError);
  });
});
