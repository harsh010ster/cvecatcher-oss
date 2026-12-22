/**
 * The "fixes now available" e-mail after a daily re-match or scheduled rescan. Wording (singular and
 * plural), the list, the "and N more" line, validation, and the opt-out category (fix-released).
 */
import { describe, expect, it } from 'vitest';
import {
  FIX_AVAILABLE_MAX, FIX_AVAILABLE_SHOWN, fixAvailableHeadline, renderEmail, requiresEmailConsent, unsubscribeCategoryOf, type FixAvailableItem,
} from '../../src/email/index.js';
import { SAMPLE_DATA } from './fixtures.js';

const ctx = { productName: 'cvecatcher', sender: { companyName: 'Cvecatcher Ltd' }, unsubscribeUrl: 'https://app.cvecatcher.example/email/unsubscribe?token=t' };
const url = 'https://app.cvecatcher.example/repos/repo-0000000000a1';
const item = (i: number): FixAvailableItem => ({ advisoryId: `GHSA-0000-0000-${String(i).padStart(4, '0')}`, packageName: `pkg-${i}`, currentVersion: '1.0.0', fixVersion: '1.0.1' });

describe('fix-available e-mail', () => {
  it('subject: "Fixes now available in <repo>: N vulnerabilities", 1 vulnerability singular', () => {
    expect(fixAvailableHeadline('acme/web', 2)).toBe('Fixes now available in acme/web: 2 vulnerabilities');
    expect(fixAvailableHeadline('acme/web', 1)).toBe('Fixes now available in acme/web: 1 vulnerability');
  });

  it('lists advisory, package, current and fixed version, with one "Open the findings" link; no exclamation marks', () => {
    const r = renderEmail('fix-available', SAMPLE_DATA['fix-available'], ctx);
    expect(r.subject).toBe('Fixes now available in acme/web: 2 vulnerabilities');
    expect(r.text).toContain('- GHSA-aaaa-bbbb-cccc: lodash 4.17.20, fixed in 4.17.21');
    expect(r.text).toContain('- CVE-2026-1234: express 4.18.1, fixed in 4.21.2');
    expect(r.text).toContain(`Open the findings: ${url}`);
    expect(r.html.match(/>Open the findings<\/a>/g)).toHaveLength(1);
    expect(r.html).toContain(`href="${url}"`);
    expect(r.html).toContain('#e3c36f'); // the launch / scan-done look
    expect(r.html).toContain(ctx.unsubscribeUrl);
    expect(r.text).not.toContain('!');
    expect(r.subject).not.toContain('!');
    expect(r.text).not.toContain('And ');

    const one = renderEmail('fix-available', { repo: 'acme/web', findings: [item(1)], url }, ctx);
    expect(one.subject).toBe('Fixes now available in acme/web: 1 vulnerability');
    expect(one.text).toContain('found a fixed version for a vulnerability that had none before.');
  });

  it(`shows the first ${FIX_AVAILABLE_SHOWN} rows and counts the rest`, () => {
    const r = renderEmail('fix-available', { repo: 'acme/web', findings: Array.from({ length: FIX_AVAILABLE_SHOWN + 3 }, (_, i) => item(i)), url }, ctx);
    expect(r.subject).toBe(`Fixes now available in acme/web: ${FIX_AVAILABLE_SHOWN + 3} vulnerabilities`);
    expect(r.text.split('\n').filter((l) => l.startsWith('- GHSA-'))).toHaveLength(FIX_AVAILABLE_SHOWN);
    expect(r.text).toContain('And 3 more on the findings page.');
    expect(r.html).toContain('And 3 more on the findings page.');
  });

  it('escapes package names in HTML and strips line breaks', () => {
    const r = renderEmail('fix-available', { repo: 'acme/web', findings: [{ ...item(1), packageName: '<b>evil</b>\r\nx' }], url }, ctx);
    expect(r.html).toContain('&lt;b&gt;evil&lt;/b&gt; x');
    expect(r.html).not.toContain('<b>evil</b>');
  });

  it('validates: a non-empty list of complete rows, at most FIX_AVAILABLE_MAX, an https url', () => {
    expect(() => renderEmail('fix-available', { repo: 'acme/web', findings: [], url }, ctx)).toThrow(/findings/);
    expect(() => renderEmail('fix-available', { repo: 'acme/web', url }, ctx)).toThrow(/findings/);
    expect(() => renderEmail('fix-available', { repo: 'acme/web', findings: [{ ...item(1), fixVersion: '' }], url }, ctx)).toThrow(/findings\[0\]\.fixVersion/);
    expect(() => renderEmail('fix-available', { repo: 'acme/web', findings: [null], url }, ctx)).toThrow(/findings\[0\]/);
    expect(() => renderEmail('fix-available', { repo: 'acme/web', findings: Array.from({ length: FIX_AVAILABLE_MAX + 1 }, (_, i) => item(i)), url }, ctx)).toThrow(/at most/);
    expect(() => renderEmail('fix-available', { repo: 'acme/web', findings: [item(1)], url: 'http://evil.example/x' }, ctx)).toThrow(/url/);
    expect(() => renderEmail('fix-available', { repo: '', findings: [item(1)], url }, ctx)).toThrow(/repo/);
  });

  it('is optional e-mail under the existing fix-released opt-out', () => {
    expect(requiresEmailConsent('fix-available')).toBe(true);
    expect(unsubscribeCategoryOf('fix-available')).toBe('fix-released');
    expect(() => renderEmail('fix-available', SAMPLE_DATA['fix-available'], { ...ctx, unsubscribeUrl: undefined as unknown as string })).toThrow(/unsubscribeUrl/);
  });
});
