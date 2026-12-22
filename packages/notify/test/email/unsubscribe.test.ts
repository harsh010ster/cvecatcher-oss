import { describe, expect, it } from 'vitest';
import { DEFAULT_UNSUBSCRIBE_TTL_SECONDS, UnsubscribeTokens, unsubscribeCategoryOf } from '../../src/email/index.js';
import { SECRET } from './helpers.js';

const NOW = Date.parse('2026-11-29T12:00:00Z') / 1000;

describe('unsubscribe tokens', () => {
  const tokens = new UnsubscribeTokens([SECRET]);

  it('round-trips recipient and category', () => {
    const t = tokens.sign('user:u-dana', 'weekly-digest', NOW);
    expect(t).toMatch(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    expect(tokens.verify(t, NOW + 60)).toEqual({ ok: true, payload: { recipient: 'user:u-dana', category: 'weekly-digest', exp: NOW + DEFAULT_UNSUBSCRIBE_TTL_SECONDS } });
  });

  it('expires exactly at exp', () => {
    const short = new UnsubscribeTokens([SECRET], 3600);
    const t = short.sign('user:u-dana', 'finding-alert', NOW);
    expect(short.verify(t, NOW + 3599).ok).toBe(true);
    expect(short.verify(t, NOW + 3600)).toEqual({ ok: false, reason: 'expired' });
  });

  it('rejects tampered payloads and signatures', () => {
    const t = tokens.sign('user:u-dana', 'finding-alert', NOW);
    const [body, sig] = t.split('.') as [string, string];
    const forged = Buffer.from(JSON.stringify({ r: 'user:u-eli', c: 'all', e: NOW + 999999 })).toString('base64url');
    expect(tokens.verify(`${forged}.${sig}`, NOW)).toEqual({ ok: false, reason: 'bad-signature' });
    expect(tokens.verify(`${body}.${sig.slice(0, -2)}AA`, NOW)).toEqual({ ok: false, reason: 'bad-signature' });
    expect(new UnsubscribeTokens(['another-secret-0123456789abcdef-xyz']).verify(t, NOW)).toEqual({ ok: false, reason: 'bad-signature' });
  });

  it('rejects malformed tokens', () => {
    for (const bad of ['', 'abc', 'a.b.c', 'a b.c', '..']) expect(tokens.verify(bad, NOW)).toEqual({ ok: false, reason: 'malformed' });
  });

  it('accepts tokens signed with an older secret during rotation', () => {
    const old = new UnsubscribeTokens([SECRET]);
    const rotated = new UnsubscribeTokens(['new-secret-0123456789abcdef-0123456789', SECRET]);
    expect(rotated.verify(old.sign('user:u-dana', 'all', NOW), NOW).ok).toBe(true);
    expect(old.verify(rotated.sign('user:u-dana', 'all', NOW), NOW).ok).toBe(false);
  });

  it('refuses short secrets', () => {
    expect(() => new UnsubscribeTokens([])).toThrow();
    expect(() => new UnsubscribeTokens(['short'])).toThrow();
  });

  it('maps templates to categories; account templates have none', () => {
    expect(unsubscribeCategoryOf('finding-alert')).toBe('finding-alert');
    expect(unsubscribeCategoryOf('weekly-digest')).toBe('weekly-digest');
    expect(unsubscribeCategoryOf('fix-released')).toBe('fix-released');
    for (const k of ['magic-link', 'invite', 'deletion-scheduled', 'deletion-completed', 'source-data-expiring'] as const) expect(unsubscribeCategoryOf(k)).toBeNull();
  });
});
