import { describe, expect, it } from 'vitest';
import { InvalidEventError, PROP_SPECS, looksPersonal, validateEvent, actorHasher, MIN_PEPPER_BYTES } from '../src/index.js';
import { NOW, hash } from './helpers.js';

const base = { name: 'scan_completed', tenantId: 't-acme', at: NOW } as const;
const rule = (f: () => unknown) => {
  try { f(); } catch (e) { expect(e).toBeInstanceOf(InvalidEventError); return (e as InvalidEventError).rule; }
  throw new Error('expected rejection');
};

describe('event schema', () => {
  it('accepts enumerations, counts, durations and booleans, and normalises', () => {
    const e = validateEvent({ ...base, actor: hash('u1'), props: { 'components.npm': 12, 'gaps.npm': 1, durationMs: 1234.6, ecosystem: 'npm', first: true } });
    expect(e.props).toEqual({ 'components.npm': 12, durationMs: 1235, ecosystem: 'npm', first: true, 'gaps.npm': 1 });
    expect(Object.keys(e.props!)).toEqual(['components.npm', 'durationMs', 'ecosystem', 'first', 'gaps.npm']);
  });

  it('rejects names outside ProductEventName and unknown fields', () => {
    expect(rule(() => validateEvent({ ...base, name: 'page_view' }))).toBe('unknown event name');
    expect(rule(() => validateEvent({ ...base, email: 'a@b.c' }))).toBe('unknown field');
  });

  it('rejects a raw user id or email as actor (only the HMAC passes)', () => {
    expect(rule(() => validateEvent({ ...base, actor: 'user-123' }))).toMatch(/HMAC/);
    expect(rule(() => validateEvent({ ...base, actor: 'jane@example.com' }))).toMatch(/HMAC/);
    expect(validateEvent({ ...base, actor: hash('user-123') }).actor).toMatch(/^[a-f0-9]{32}$/);
  });

  const personal = [
    'jane.doe@example.com', 'Jane Doe', 'https://github.com/acme/secret', 'github.com/acme/secret', 'acme/secret-repo',
    'src/index.ts', '../../etc/passwd', 'C:\\Users\\jane', '@acme/internal-lib', 'lodash@4.17.20', 'package-lock.json',
    'ghp_abcdefghijklmnop1234', 'pkg:npm/left-pad@1.0.0', 'left-pad', 'console.log("hi")',
  ];
  it('rejects personal data, URLs, paths, package names and code in every string prop', () => {
    for (const key of Object.keys(PROP_SPECS)) {
      for (const v of personal) expect(() => validateEvent({ ...base, props: { [key]: v } }), `${key}=${v}`).toThrow(InvalidEventError);
    }
  });

  it('rejects free-form prop keys (a name smuggled into the key)', () => {
    expect(rule(() => validateEvent({ ...base, props: { repo: 'x' } }))).toBe('unknown prop');
    const e = (() => { try { validateEvent({ ...base, props: { 'jane@example.com': 1 } }); } catch (x) { return x as InvalidEventError; } })();
    expect(e?.key).toBe('<redacted>');
    expect(e?.message).not.toContain('jane');
  });

  it('rejects counts that are not non-negative integers and absurd durations', () => {
    expect(() => validateEvent({ ...base, props: { components: -1 } })).toThrow(/count/);
    expect(() => validateEvent({ ...base, props: { components: 1.5 } })).toThrow(/count/);
    expect(() => validateEvent({ ...base, props: { components: '3' } })).toThrow(/count/);
    expect(() => validateEvent({ ...base, props: { durationMs: 1e12 } })).toThrow(/duration/);
    expect(() => validateEvent({ ...base, props: { 'components.notaneco': 1 } })).toThrow(/unknown prop/);
  });

  it('error messages never contain the rejected value', () => {
    try { validateEvent({ ...base, props: { ecosystem: 'jane@example.com' } }); } catch (e) { expect(String(e)).not.toContain('jane'); }
  });

  it('no enumerated value itself looks personal (guards future enumerations)', () => {
    for (const [k, spec] of Object.entries(PROP_SPECS)) if (spec.type === 'enum') for (const v of spec.values) expect(looksPersonal(v), `${k}=${v}`).toBeNull();
  });

  it('actor HMAC is stable, pepper-dependent and needs a long pepper', () => {
    expect(hash('u1')).toBe(hash('u1'));
    expect(hash('u1')).not.toBe(hash('u2'));
    expect(actorHasher('x'.repeat(MIN_PEPPER_BYTES))('u1')).not.toBe(hash('u1'));
    expect(() => actorHasher('short')).toThrow(/pepper/);
  });
});
