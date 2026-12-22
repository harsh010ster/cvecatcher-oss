import { describe, expect, it } from 'vitest';
import {
  EMAIL_TEMPLATES, EmailTemplateDataError, parseTemplate, renderEmail, renderTemplate, unsubscribeCategoryOf, type RenderContext,
} from '../../src/email/index.js';
import { SAMPLE_DATA } from './fixtures.js';

const CONTACT = 'https://cvecatcher.example/contact';

const ctx: RenderContext = {
  productName: 'cvecatcher',
  // No postal address is required, so the snapshots show the footer without one.
  sender: { companyName: 'Cvecatcher Ltd' },
  unsubscribeUrl: 'https://app.cvecatcher.example/email/unsubscribe?token=TOKEN',
  contactUrl: CONTACT,
};

describe('email templates', () => {
  for (const key of EMAIL_TEMPLATES) {
    describe(key, () => {
      const r = renderEmail(key, SAMPLE_DATA[key], ctx);

      it('matches the text and HTML snapshots', async () => {
        await expect(`Subject: ${r.subject}\n\n${r.text}`).toMatchFileSnapshot(`__snapshots__/${key}.txt`);
        await expect(r.html).toMatchFileSnapshot(`__snapshots__/${key}.html`);
      });

      it('has a footer with the sender identity, no address line when none is configured, and no remote content', () => {
        for (const body of [r.html, r.text]) {
          expect(body).toContain('Cvecatcher Ltd');
          expect(body).not.toMatch(/Cvecatcher Ltd,|postal|address line/i);
        }
        const withAddress = renderEmail(key, SAMPLE_DATA[key], { ...ctx, sender: { companyName: 'Cvecatcher Ltd', postalAddress: '1 Example Street, 10115 Berlin, Germany' } });
        for (const body of [withAddress.html, withAddress.text]) expect(body).toContain('Cvecatcher Ltd, 1 Example Street, 10115 Berlin, Germany');
        expect(r.html).not.toMatch(/<img|<link|<script|url\(|@import|src=/i);
        // Light only, with explicit colours: "light dark" let dark-mode clients draw unstyled text white on the white card.
        expect(r.html).toContain('<meta name="color-scheme" content="light">');
        expect(r.html).not.toMatch(/<style/i); // inline CSS only
      });

      it('has exactly one call to action', () => {
        const buttons = r.html.match(/border-radius:10px;background-color:#e3c36f;/g) ?? []; // the dark header band and gold rule are not buttons
        expect(buttons).toHaveLength(1);
      });

      it(unsubscribeCategoryOf(key) ? 'carries an unsubscribe link' : 'is an account email without unsubscribe', () => {
        const has = unsubscribeCategoryOf(key) !== null;
        expect(r.account).toBe(!has);
        expect(r.html.includes('email/unsubscribe?token=TOKEN')).toBe(has);
        expect(r.text.includes('Unsubscribe: https://app.cvecatcher.example/email/unsubscribe?token=TOKEN')).toBe(has);
      });

      it('carries the feedback link above the reason line when a contact address is configured, and none otherwise', () => {
        const link = `<a href="${CONTACT}" style="color:#3d4a44;text-decoration:underline;">Suggest a feature or report a problem</a>`;
        expect(r.html.split(link)).toHaveLength(2);
        expect(r.html).toContain(`${link}</p>\n<p style="margin:0 0 8px;color:#3d4a44;">`); // directly above the reason line
        expect(r.text).toContain(`\n--\nSuggest a feature or report a problem: ${CONTACT}\n`);
        const { contactUrl: _c, ...without } = ctx;
        const plain = renderEmail(key, SAMPLE_DATA[key], without);
        expect(plain.html + plain.text).not.toContain('Suggest a feature');
      });

      it('keeps the subject short and on one line', () => {
        expect(r.subject.length).toBeLessThanOrEqual(200);
        expect(r.subject).not.toMatch(/[\r\n]/);
      });
    });
  }

  it('escapes data in HTML and strips line breaks from the subject', () => {
    const r = renderEmail('invite', { ...SAMPLE_DATA.invite, workspaceName: '<script>alert(1)</script>', inviterName: 'Eve\r\nBcc: x@evil.example' }, ctx);
    expect(r.html).not.toContain('<script>alert(1)</script>');
    expect(r.html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(r.subject).not.toMatch(/[\r\n]/);
    expect(r.subject).toContain('Eve Bcc: x@evil.example');
  });

  it('rejects missing or wrongly typed fields, naming the field but not the value', () => {
    expect(() => renderEmail('magic-link', { expiresInMinutes: 15 }, ctx)).toThrow(EmailTemplateDataError);
    expect(() => renderEmail('finding-alert', { ...SAMPLE_DATA['finding-alert'], tier: 'urgent' }, ctx)).toThrow(/field "tier"/);
    try {
      renderEmail('magic-link', { url: 'javascript:alert(document.cookie)', expiresInMinutes: 15 }, ctx);
      expect.fail('should throw');
    } catch (e) {
      expect((e as Error).message).toContain('field "url"');
      expect((e as Error).message).not.toContain('javascript');
    }
  });

  it('refuses a notification email without an unsubscribe URL', () => {
    const { unsubscribeUrl: _u, ...noUnsub } = ctx;
    expect(() => renderEmail('finding-alert', SAMPLE_DATA['finding-alert'], noUnsub)).toThrow(/unsubscribeUrl/);
    expect(() => renderEmail('magic-link', SAMPLE_DATA['magic-link'], noUnsub)).not.toThrow();
  });

  it('renders the alert without a fix and without exploitation', () => {
    const { fixVersion: _f, ecosystem: _e, ...rest } = SAMPLE_DATA['finding-alert'];
    const r = renderEmail('finding-alert', { ...rest, exploited: false, tier: 'high' }, ctx);
    expect(r.subject).toBe('[High] CVE-2026-1234 in log4j-core 2.14.1 (acme/billing)');
    expect(r.text).toContain('Fix:      No fixed version yet');
    expect(r.text).not.toContain('exploited');
  });

  it('uses a configured contact URL and rejects one that is not https', () => {
    const r = renderEmail('magic-link', SAMPLE_DATA['magic-link'], { ...ctx, contactUrl: 'https://cvecatcher.example/contact?kind=suggestion' });
    expect(r.html).toContain('href="https://cvecatcher.example/contact?kind=suggestion"');
    expect(r.text).toContain('Suggest a feature or report a problem: https://cvecatcher.example/contact?kind=suggestion');
    expect(() => renderEmail('magic-link', SAMPLE_DATA['magic-link'], { ...ctx, contactUrl: 'javascript:alert(1)' })).toThrow(/field "contactUrl"/);
  });

  it('is deterministic', () => {
    for (const key of EMAIL_TEMPLATES) expect(renderEmail(key, SAMPLE_DATA[key], ctx)).toEqual(renderEmail(key, SAMPLE_DATA[key], ctx));
  });
});

describe('template engine', () => {
  const r = (src: string, view: object, mode: 'html' | 'text' = 'html') => renderTemplate(parseTemplate(src), view, mode);
  it('escapes in html mode only, raw with triple braces', () => {
    expect(r('{{a}}|{{{a}}}', { a: '<b>&' })).toBe('&lt;b&gt;&amp;|<b>&');
    expect(r('{{a}}', { a: '<b>' }, 'text')).toBe('<b>');
  });
  it('supports sections, inverted sections, dotted names and item scope', () => {
    expect(r('{{#xs}}[{{n}}:{{p}}]{{/xs}}{{^xs}}none{{/xs}}', { xs: [{ n: 1 }, { n: 2 }], p: 'P' })).toBe('[1:P][2:P]');
    expect(r('{{#xs}}x{{/xs}}{{^xs}}none{{/xs}}', { xs: [] })).toBe('none');
    expect(r('{{a.b}}{{#a.c}}!{{/a.c}}', { a: { b: 'B', c: 0 } })).toBe('B');
    expect(r('{{#xs}}{{.}},{{/xs}}', { xs: ['a', 'b'] })).toBe('a,b,');
  });
  it('fails loudly on missing variables and unbalanced sections', () => {
    expect(() => r('{{nope}}', {})).toThrow(/missing/);
    expect(() => parseTemplate('{{#a}}x')).toThrow(/unclosed/);
    expect(() => parseTemplate('{{/a}}')).toThrow(/unexpected/);
  });
});
