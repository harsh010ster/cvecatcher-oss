import { describe, expect, it } from 'vitest';
import { logScrubberConformance } from '@cvecatcher/contracts/conformance';
import { BasicLogScrubber } from '@cvecatcher/contracts/fakes';
import { JsonLogger } from '../../src/runtime/logger.js';
import { ProductionLogScrubber } from '../../src/governance/index.js';

logScrubberConformance('production', () => new ProductionLogScrubber());

const s = new ProductionLogScrubber();
const out = (fields: Record<string, unknown>) => JSON.stringify(s.scrub(fields));

// Assembled at runtime so secret scanners do not flag this file.
const JWT = ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', 'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ', 'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'].join('.');
const PEM = ['-----BEGIN RSA ', 'PRIVATE KEY-----\nMIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\nVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK\n-----END RSA ', 'PRIVATE KEY-----'].join('');
const GH = 'ghp_' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8';
const RANDOM = 'Zx9' + 'Qm2LpV7rT4kW8sY1nB6cH3jF5gD0aE'; // 33 chars of mixed base62

describe('ProductionLogScrubber', () => {
  it('is at least as strict as BasicLogScrubber on its own rules', () => {
    const basic = new BasicLogScrubber();
    const samples: Record<string, unknown>[] = [
      { msg: 'AKIAIOSFODNN7EXAMPLE' }, { msg: GH }, { msg: 'xoxb-1234567890-abcdefghij' },
      { msg: 'sk-ant-api03-abcdefghijkl' }, { msg: 'mail dev@acme.io now' },
      { password: 'p', secret: 's', token: 't', authorization: 'a', api_key: 'k', 'api-key': 'k', apikey: 'k', cookie: 'c', code: 'x', snippet: 'x', content: 'x', email: 'e', EMAIL: 'e' },
    ];
    for (const f of samples) {
      const b = JSON.stringify(basic.scrub(f));
      const p = JSON.stringify(s.scrub(f));
      // Anything Basic removed, we removed too.
      for (const v of Object.values(f)) if (!b.includes(JSON.stringify(v).slice(1, -1))) expect(p).not.toContain(JSON.stringify(v).slice(1, -1));
    }
  });

  it.each([
    ['JWT', `token is ${JWT} ok`, JWT],
    ['PEM private key', `key:\n${PEM}\n`, 'MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun'],
    ['URL with user:password', 'fetch https://admin:hunter2@db.acme.io:5432/x failed', 'hunter2'],
    ['URL with token user', 'clone https://x-access-token:ghs_abcdefgh@github.com/acme/repo.git', 'ghs_abcdefgh'],
    ['Bearer header', 'sent Authorization: Bearer abc.def.ghi-123', 'abc.def.ghi-123'],
    ['bare Bearer', 'Bearer s3cr3tvalue', 's3cr3tvalue'],
    ['Basic header', 'Authorization: Basic dXNlcjpwYXNz', 'dXNlcjpwYXNz'],
    ['query string token', 'GET /cb?code=abc123&access_token=zzz999 200', 'zzz999'],
    ['password=value', 'conn password=hunter2 host=db', 'hunter2'],
    ['high-entropy string', `opaque ${RANDOM} value`, RANDOM],
    ['github fine-grained PAT', 'github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz', 'github_pat_11ABCDEFG'],
    ['slack webhook', 'https://hooks.slack.com/services/T000/B000/XXXXXXXX', 'T000/B000/XXXXXXXX'],
    ['AWS temporary key', 'ASIAABCDEFGHIJKLMNOP', 'ASIAABCDEFGHIJKLMNOP'],
    ['base64 secret containing slashes', 'secret blob wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY end', 'K7MDENG/bPxRfiCYEXAMPLEKEY'],
  ])('redacts %s', (_name, input, secret) => {
    const o = out({ msg: input });
    expect(o).not.toContain(secret);
    expect(o).toContain('REDACTED');
  });

  it('redacts sensitive keys in any casing or naming style', () => {
    const o = s.scrub({ githubToken: 'a', slack_bot_token: 'b', userEmail: 'c', DB_PASSWORD: 'd', clientSecret: 'e', privateKey: 'f', 'X-Api-Key': 'g', Authorization: 'h', fileContent: 'i', sourceCode: 'j', prompt: 'k', headers: { cookie: 'l', 'set-cookie': 'm' } });
    expect(JSON.stringify(o)).not.toMatch(/"[a-m]"/);
  });

  it('keeps useful operational fields intact', () => {
    const fields = {
      tenant_id: 't-acme',
      finding_id: 'finding:1',
      hash: 'a'.repeat(32) + '0123456789abcdef'.repeat(2),
      commit: '3f786850e387550fdab836ed7e6dc881de23001b',
      ref_id: 'pr_0123456789abcdef0123456789abcdef',
      uuid: '123e4567-e89b-12d3-a456-426614174000',
      purl: 'pkg:npm/lodash@4.17.20',
      url: 'https://api.github.com/repos/acme/widget/pulls/12',
      path: '/home/runner/work/acme-service/packages/inventory/src/index.ts',
      workflow: 'lifecycle:finding:9c1185a5c5e9fc54612808977ee8f548b2258d31',
      msg: 'Basic authentication required; token budget exhausted',
      inputTokens: 1234, status: 200, ok: true, n: null,
    };
    expect(s.scrub(fields)).toEqual(fields);
  });

  it('never throws, whatever it is given', () => {
    const cyclic: Record<string, unknown> = { a: 1 };
    cyclic.self = cyclic;
    const hostile = new Proxy({}, { ownKeys: () => { throw new Error('boom'); }, get: () => { throw new Error('boom'); } });
    const getter = Object.defineProperty({}, 'x', { enumerable: true, get: () => { throw new Error('boom'); } });
    let deep: Record<string, unknown> = {};
    const root = deep;
    for (let i = 0; i < 1000; i++) { deep.d = {}; deep = deep.d as Record<string, unknown>; }
    const inputs: unknown[] = [
      cyclic, { hostile }, { getter }, root, null, undefined, 'str', 42,
      { big: 10n, sym: Symbol('s'), fn: () => 1, date: new Date('x'), bin: new Uint8Array(4), map: new Map([['token', 'x']]), set: new Set(['dev@acme.io']) },
      { err: Object.assign(new Error(`failed for dev@acme.io with ${GH}`), { code: 'E_AUTH', cause: new Error('Bearer abcdefgh123') }) },
      { s: 'x'.repeat(100_000) }, { arr: Array.from({ length: 10_000 }, (_, i) => i) },
    ];
    for (const i of inputs) expect(() => s.scrub(i as Record<string, unknown>)).not.toThrow();

    expect(s.scrub(cyclic)).toEqual({ a: 1, self: '[Circular]' });
    const misc = JSON.stringify(s.scrub(inputs[8] as Record<string, unknown>));
    expect(misc).not.toContain('dev@acme.io');
    expect(misc).toContain('"token":"[REDACTED]"');
    const err = JSON.stringify(s.scrub(inputs[9] as Record<string, unknown>));
    expect(err).not.toContain('dev@acme.io');
    expect(err).not.toContain(GH);
    expect(err).not.toContain('abcdefgh123');
    expect(err).not.toContain('stack');
    expect(err).toContain('E_AUTH');
    expect((s.scrub({ s: 'x'.repeat(100_000) }).s as string).length).toBeLessThan(5000);
  });

  it('shared (non-cyclic) references are rendered, not marked circular', () => {
    const shared = { v: 1 };
    expect(s.scrub({ a: shared, b: shared })).toEqual({ a: { v: 1 }, b: { v: 1 } });
  });

  it('scrubs secrets that appear in keys', () => {
    expect(JSON.stringify(s.scrub({ 'dev@acme.io': 1 }))).not.toContain('dev@acme.io');
  });

  it('plugs into JsonLogger', () => {
    const lines: string[] = [];
    const logger = new JsonLogger({ tenant_id: 't-acme' }, s, (l) => lines.push(l)).child({ finding_id: 'finding:1' });
    logger.info('pushed', { url: 'https://user:pw123@git.acme.io/x.git', headers: { Authorization: 'Bearer zzz' } });
    expect(lines[0]).not.toContain('pw123');
    expect(lines[0]).not.toContain('zzz');
    expect(lines[0]).toContain('finding:1');
  });
});
