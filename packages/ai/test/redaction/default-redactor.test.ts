import { describe, expect, it } from 'vitest';
import type { CommandRunner, SnippetBundle } from '@cvecatcher/contracts';
import { redactorConformance } from '@cvecatcher/contracts/conformance';
import { ScriptedCommandRunner } from '@cvecatcher/platform-core';
import { DefaultRedactor, GITLEAKS_SCAN_ARGS, applyRules, builtinRules, shannonEntropy } from '../../src/redaction/index.js';

const LIMITS = { maxFiles: 10, maxBytes: 100_000 };
const one = (content: string, notes: string[] = []): SnippetBundle => ({ files: [{ path: 'src/a.ts', startLine: 1, content }], notes });

/** gitleaks fake that answers per stdin, recording what it was sent. */
class FakeGitleaksRunner implements CommandRunner {
  readonly stdins: string[] = [];
  constructor(
    private readonly onScan: (stdin: string) => { exitCode?: number; stdout?: string },
    private readonly versionExit = 0,
  ) {}
  async run(cmd: Parameters<CommandRunner['run']>[0]) {
    if (cmd.args[0] === 'version') return { exitCode: this.versionExit, stdout: '8.21.0', stderr: '' };
    expect(cmd.args).toEqual([...GITLEAKS_SCAN_ARGS]);
    this.stdins.push(cmd.stdin ?? '');
    const r = this.onScan(cmd.stdin ?? '');
    return { exitCode: r.exitCode ?? 0, stdout: r.stdout ?? '[]', stderr: '' };
  }
}

redactorConformance('DefaultRedactor (built-in rules only)', () => new DefaultRedactor());
redactorConformance('DefaultRedactor (with gitleaks)', () => new DefaultRedactor({ commandRunner: new FakeGitleaksRunner(() => ({ stdout: '[]' })) }));

describe('DefaultRedactor built-in rules', () => {
  const r = new DefaultRedactor();
  const redact = async (content: string) => {
    const res = await r.redact(one(content), LIMITS);
    if (!res.ok) throw new Error(res.reason);
    return res.bundle;
  };

  it.each([
    ['AWS key', 'k = AKIAABCDEFGHIJKLMNOP', 'AKIAABCDEFGHIJKLMNOP'],
    ['GitHub token', 'ghp_abcdefghijklmnopqrstuvwxyz0123', 'ghp_abcdefghijklmnopqrstuvwxyz0123'],
    ['Slack token', 'xoxb-1234567890-abcdefghij', 'xoxb-1234567890-abcdefghij'],
    ['Anthropic key', 'sk-ant-api03-abcdefghijklmnop', 'sk-ant-api03-abcdefghijklmnop'],
    ['JWT', 'auth: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U', 'eyJhbGciOiJIUzI1NiJ9'],
    ['email', '// owner jane.doe@example.org', 'jane.doe@example.org'],
    ['phone (intl)', 'call +44 20 7946 0958 now', '7946 0958'],
    ['phone (US)', 'tel (415) 555-2671', '555-2671'],
    ['IPv4', 'host = "10.20.30.40"', '10.20.30.40'],
    ['password assignment', 'const password = "hunter2hunter2";', 'hunter2hunter2'],
    ['URL credentials', 'postgres://admin:s3cr3tP4ss@db.internal:5432/app', 's3cr3tP4ss'],
    ['bearer token', 'Authorization: Bearer abc123def456ghi789', 'abc123def456ghi789'],
    ['high-entropy string', 'const k = "Zx8Qp2Lm9Rt4Vb7Nc1Ks5Wd3";', 'Zx8Qp2Lm9Rt4Vb7Nc1Ks5Wd3'],
  ])('redacts %s', async (_name, content, secret) => {
    const b = await redact(content);
    expect(b.files[0]!.content).not.toContain(secret);
    expect(b.files[0]!.content).toContain('[REDACTED:');
    expect(b.redactions.length).toBeGreaterThan(0);
  });

  it('redacts multi-line private keys completely', async () => {
    const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAx\nabcdefgh\n-----END RSA PRIVATE KEY-----';
    const b = await redact(`const key = \`${pem}\`;`);
    expect(b.files[0]!.content).toBe('const key = `[REDACTED:private-key]`;');
    expect(b.redactions).toEqual([{ kind: 'secret', count: 1 }]);
  });

  it('leaves ordinary code, versions and identifiers alone', async () => {
    const code = [
      "import { merge } from 'lodash';",
      'export function applyDefaultConfiguration(input: Options) {',
      '  const version = "4.17.21"; // also 1.2.3.4-beta',
      '  return merge({}, input, { retries: 3, timeoutMs: 30000 });',
      '}',
      'const longIdentifierWithoutDigitsAtAll = someVeryLongFunctionNameForTesting();',
    ].join('\n');
    const b = await redact(code);
    expect(b.files[0]!.content).toBe(code);
    expect(b.redactions).toEqual([]);
    expect(b.__redacted).toBe(true);
  });

  it('counts by kind in a fixed order', async () => {
    const b = await redact('a@b.io c@d.io AKIAABCDEFGHIJKLMNOP 192.168.1.1');
    expect(b.redactions).toEqual([
      { kind: 'secret', count: 1 },
      { kind: 'email', count: 2 },
      { kind: 'pii', count: 1 },
    ]);
  });

  it('redacts notes and paths too', async () => {
    const res = await r.redact({ files: [{ path: 'home/bob@corp.com/a.js', startLine: 3, content: 'x' }], notes: ['reported by bob@corp.com'] }, LIMITS);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.bundle.files[0]!.path).toBe('home/[REDACTED:email]/a.js');
    expect(res.bundle.files[0]!.startLine).toBe(3);
    expect(res.bundle.notes).toEqual(['reported by [REDACTED:email]']);
  });

  it('is deterministic (byte-identical output for identical input)', async () => {
    const input = one('k=AKIAABCDEFGHIJKLMNOP e=x@y.io ip=1.2.3.4', ['n']);
    const a = await r.redact(input, LIMITS);
    const b = await new DefaultRedactor().redact(structuredClone(input), LIMITS);
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
  });

  it('is idempotent on its own output', () => {
    const rules = builtinRules();
    const once = applyRules('x AKIAABCDEFGHIJKLMNOP y@z.io', rules).text;
    const twice = applyRules(once, rules);
    expect(twice.text).toBe(once);
    expect(twice.counts.size).toBe(0);
  });

  it('computes Shannon entropy', () => {
    expect(shannonEntropy('aaaa')).toBe(0);
    expect(shannonEntropy('abcd')).toBe(2);
  });
});

describe('DefaultRedactor limits and fail-closed behaviour', () => {
  const r = new DefaultRedactor();
  it('refuses too many files', async () => {
    const res = await r.redact({ files: [1, 2, 3].map((i) => ({ path: `f${i}`, startLine: 1, content: 'x' })), notes: [] }, { maxFiles: 2, maxBytes: 1000 });
    expect(res).toEqual({ ok: false, reason: 'too many files (3 > 2)' });
  });
  it('counts bytes in UTF-8, including paths and notes', async () => {
    const res = await r.redact({ files: [{ path: 'p', startLine: 1, content: 'ééééé' }], notes: ['n'] }, { maxFiles: 1, maxBytes: 11 });
    expect(res.ok).toBe(false);
    const ok = await r.redact({ files: [{ path: 'p', startLine: 1, content: 'ééééé' }], notes: ['n'] }, { maxFiles: 1, maxBytes: 12 });
    expect(ok.ok).toBe(true);
  });
  it('refuses binary content', async () => {
    expect((await r.redact(one('ab\u0000cd'), LIMITS)).ok).toBe(false);
  });
  it('refuses content that is mostly secrets', async () => {
    const res = await new DefaultRedactor({ maxRedactionsPerBlock: 3 }).redact(one('a@b.io c@d.io e@f.io g@h.io'), LIMITS);
    expect(res.ok).toBe(false);
  });
  it('never returns the original content when refusing', async () => {
    const res = await r.redact(one('AKIAABCDEFGHIJKLMNOP\u0000'), LIMITS);
    expect(res.ok).toBe(false);
    expect(JSON.stringify(res)).not.toContain('AKIA');
  });
});

describe('DefaultRedactor + gitleaks', () => {
  const custom = 'customVendorSecret_9f8e7d';

  it('removes secrets reported by gitleaks (sent via stdin) before the built-in rules', async () => {
    const runner = new FakeGitleaksRunner((stdin) => ({
      stdout: stdin.includes(custom) ? JSON.stringify([{ RuleID: 'generic-api-key', Secret: custom, Match: `token: ${custom}`, StartLine: 1 }]) : '[]',
    }));
    const r = new DefaultRedactor({ commandRunner: runner });
    const res = await r.redact(one(`cfg = { vendor: ${custom} } // a@b.io`, ['note']), LIMITS);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.bundle.files[0]!.content).toBe('cfg = { vendor: [REDACTED:gitleaks] } // [REDACTED:email]');
    expect(res.bundle.redactions).toEqual([{ kind: 'secret', count: 1 }, { kind: 'email', count: 1 }]);
    expect(runner.stdins).toEqual([`cfg = { vendor: ${custom} } // a@b.io`, 'note']);
  });

  it('accepts a null report (no leaks)', async () => {
    const r = new DefaultRedactor({ commandRunner: new FakeGitleaksRunner(() => ({ stdout: 'null' })) });
    expect((await r.redact(one('hello'), LIMITS)).ok).toBe(true);
  });

  it('fails closed when gitleaks errors or emits garbage', async () => {
    for (const out of [{ exitCode: 2 }, { stdout: '{not json' }, { stdout: '{"a":1}' }, { stdout: '[{"RuleID":"x"}]' }]) {
      const r = new DefaultRedactor({ commandRunner: new FakeGitleaksRunner(() => out) });
      const res = await r.redact(one('hello'), LIMITS);
      expect(res.ok).toBe(false);
    }
  });

  it('fails closed when a reported secret cannot be located', async () => {
    const r = new DefaultRedactor({ commandRunner: new FakeGitleaksRunner(() => ({ stdout: JSON.stringify([{ Secret: 'not-in-content' }]) })) });
    expect(await r.redact(one('hello'), LIMITS)).toEqual({ ok: false, reason: 'gitleaks finding could not be located in content' });
  });

  it('auto mode falls back to built-in rules when gitleaks is not installed', async () => {
    const runner = new ScriptedCommandRunner({ 'gitleaks version': { exitCode: 127 } });
    const r = new DefaultRedactor({ commandRunner: runner });
    const res = await r.redact(one('AKIAABCDEFGHIJKLMNOP'), LIMITS);
    expect(res.ok).toBe(true);
    await r.redact(one('again'), LIMITS);
    expect(runner.calls).toEqual(['gitleaks version']); // probed once, cached
  });

  it('required mode refuses when gitleaks is not installed', async () => {
    const runner = new ScriptedCommandRunner({ 'gitleaks version': { exitCode: 127 } });
    const res = await new DefaultRedactor({ commandRunner: runner, gitleaks: 'required' }).redact(one('x'), LIMITS);
    expect(res).toEqual({ ok: false, reason: 'gitleaks required but unavailable' });
  });

  it('off mode never runs gitleaks', async () => {
    const runner = new ScriptedCommandRunner({});
    const res = await new DefaultRedactor({ commandRunner: runner, gitleaks: 'off' }).redact(one('x'), LIMITS);
    expect(res.ok).toBe(true);
    expect(runner.calls).toEqual([]);
  });
});
