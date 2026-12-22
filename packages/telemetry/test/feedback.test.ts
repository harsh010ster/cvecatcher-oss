import { describe, expect, it } from 'vitest';
import { InvalidFeedbackError, MAX_FEEDBACK_TEXT, redactFeedbackText, validateFeedback } from '../src/index.js';
import { NOW, hash } from './helpers.js';

const base = { tenantId: 't-acme', actor: hash('u1'), at: NOW };

describe('feedback validation', () => {
  it('accepts a finding report with advisory id, ecosystem and reason', () => {
    expect(validateFeedback({ ...base, kind: 'finding-wrong', advisoryId: 'GHSA-29mw-wpgm-hmr9', ecosystem: 'npm', reason: 'not-used' }))
      .toEqual({ ...base, kind: 'finding-wrong', advisoryId: 'GHSA-29mw-wpgm-hmr9', ecosystem: 'npm', reason: 'not-used' });
  });

  it('rejects what does not fit each kind', () => {
    expect(() => validateFeedback({ ...base, kind: 'finding-wrong', advisoryId: 'CVE-2021-44228' })).toThrow(InvalidFeedbackError);
    expect(() => validateFeedback({ ...base, kind: 'finding-wrong', advisoryId: 'node_modules/lodash', reason: 'other' })).toThrow(/advisory/);
    expect(() => validateFeedback({ ...base, kind: 'finding-wrong', advisoryId: 'CVE-2021-44228', reason: 'other', ecosystem: 'javascript' })).toThrow(/ecosystem/);
    expect(() => validateFeedback({ ...base, kind: 'thumbs' })).toThrow(/rating/);
    expect(() => validateFeedback({ ...base, kind: 'thumbs', rating: 2 as 1 })).toThrow(/rating/);
    expect(() => validateFeedback({ ...base, kind: 'comment', text: '   ' })).toThrow(/text/);
    expect(() => validateFeedback({ ...base, actor: 'user-1', kind: 'thumbs', rating: 1 })).toThrow(/HMAC/);
  });

  it('redacts emails, URLs, paths, tokens and long numbers, keeps one line and caps the length', () => {
    const t = redactFeedbackText('Mail jane@acme.io or see https://acme.io/x and /home/jane/app\nghp_abcdefghijklmnopqrstuv 1234567');
    expect(t).toBe('Mail [email] or see [url] and [path] [secret] [number]');
    expect(redactFeedbackText('x'.repeat(1000))).toHaveLength(MAX_FEEDBACK_TEXT);
    expect(validateFeedback({ ...base, kind: 'comment', text: 'great, but email me at a@b.co' }).text).toBe('great, but email me at [email]');
  });
});
