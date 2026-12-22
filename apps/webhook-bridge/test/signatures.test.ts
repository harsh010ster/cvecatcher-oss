import { describe, expect, it } from 'vitest';
import { safeEqual, signGitHub, signSlack, verifyGitHubSignature, verifySlackSignature } from '../src/signatures.js';

const body = Buffer.from('{"zen":"Keep it logically awesome."}');
const now = new Date('2026-01-01T00:00:00.000Z');
const nowSec = now.getTime() / 1000;

describe('GitHub X-Hub-Signature-256', () => {
  it('accepts a valid signature', () => {
    expect(verifyGitHubSignature('s3cret', body, signGitHub('s3cret', body))).toBe(true);
  });
  it('matches the GitHub documentation test vector', () => {
    // https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries#testing-the-webhook-payload-validation
    const sig = 'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17';
    expect(verifyGitHubSignature("It's a Secret to Everybody", Buffer.from('Hello, World!'), sig)).toBe(true);
  });
  it('rejects a wrong secret, a tampered body, a missing header and an empty secret', () => {
    expect(verifyGitHubSignature('other', body, signGitHub('s3cret', body))).toBe(false);
    expect(verifyGitHubSignature('s3cret', Buffer.from(body.toString() + ' '), signGitHub('s3cret', body))).toBe(false);
    expect(verifyGitHubSignature('s3cret', body, undefined)).toBe(false);
    expect(verifyGitHubSignature('', body, signGitHub('', body))).toBe(false);
    expect(verifyGitHubSignature('s3cret', body, 'sha256=abc')).toBe(false);
  });
});

describe('Slack v0 signature', () => {
  it('accepts a valid, fresh request', () => {
    expect(verifySlackSignature('sec', body, String(nowSec), signSlack('sec', nowSec, body), now)).toEqual({ ok: true });
  });
  it('accepts requests inside the 5 minute window and rejects stale or future ones', () => {
    const ok = nowSec - 299;
    expect(verifySlackSignature('sec', body, String(ok), signSlack('sec', ok, body), now).ok).toBe(true);
    const stale = nowSec - 301;
    expect(verifySlackSignature('sec', body, String(stale), signSlack('sec', stale, body), now)).toEqual({ ok: false, reason: 'stale' });
    const future = nowSec + 301;
    expect(verifySlackSignature('sec', body, String(future), signSlack('sec', future, body), now)).toEqual({ ok: false, reason: 'stale' });
  });
  it('rejects a bad signature, a replayed signature with a new timestamp and missing headers', () => {
    expect(verifySlackSignature('sec', body, String(nowSec), signSlack('other', nowSec, body), now)).toEqual({ ok: false, reason: 'mismatch' });
    expect(verifySlackSignature('sec', body, String(nowSec), signSlack('sec', nowSec - 10, body), now)).toEqual({ ok: false, reason: 'mismatch' });
    expect(verifySlackSignature('sec', body, undefined, signSlack('sec', nowSec, body), now)).toEqual({ ok: false, reason: 'missing' });
    expect(verifySlackSignature('sec', body, 'abc', signSlack('sec', nowSec, body), now)).toEqual({ ok: false, reason: 'missing' });
  });
});

describe('safeEqual', () => {
  it('compares strings of any length', () => {
    expect(safeEqual('abc', 'abc')).toBe(true);
    expect(safeEqual('abc', 'abd')).toBe(false);
    expect(safeEqual('abc', 'abcd')).toBe(false);
  });
});
