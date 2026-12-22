import { describe, expect, it } from 'vitest';
import { ScriptedCommandRunner } from '@cvecatcher/platform-core';
import { GovulncheckAnalyzer, parseGovulncheckOutput, frameSymbol } from '../src/index.js';
import { ADV_XTEXT_ACCEPT, ADV_XTEXT_PARSE, CapturingRunner, advisory, fixture, goRequest, request } from './helpers.js';

const CMD = 'govulncheck -json ./...';

function analyzerFor(stdout: string, exitCode = 0) {
  const scripted = new ScriptedCommandRunner({ [CMD]: { stdout, exitCode, stderr: 'internal/x.go:3: secret source line' } });
  const runner = new CapturingRunner(scripted);
  return { analyzer: new GovulncheckAnalyzer({ runner, timeoutMs: 600_000 }), runner, scripted };
}

describe('parseGovulncheckOutput', () => {
  it('parses the indented message stream', () => {
    const r = parseGovulncheckOutput(fixture('govulncheck-called.jsonstream'));
    expect(r.scanLevel).toBe('symbol');
    expect(r.scanMode).toBe('source');
    expect([...r.osvIds.keys()].sort()).toEqual(['GO-2021-0113', 'GO-2022-1059']);
    expect(r.osvIds.get('GO-2021-0113')).toEqual(new Set(['GO-2021-0113', 'CVE-2021-38561', 'GHSA-PPP9-7JFF-5VJ2']));
    expect(r.findings).toHaveLength(5);
    const sym = r.findings.find((f) => f.trace[0]?.function);
    expect(sym?.trace.map(frameSymbol)).toEqual([
      'golang.org/x/text/language.Parse',
      'example.com/payments/internal/locale.Negotiate',
      'example.com/payments/internal/httpapi.(*Handler).ServeHTTP',
    ]);
  });

  it('throws on truncated output', () => {
    expect(() => parseGovulncheckOutput('{"config": {')).toThrow(SyntaxError);
  });
});

describe('GovulncheckAnalyzer', () => {
  it('supports only Go assets with a checkout', () => {
    const { analyzer } = analyzerFor('');
    expect(analyzer.key).toBe('govulncheck');
    expect(analyzer.supports(goRequest())).toBe(true);
    expect(analyzer.supports(goRequest(ADV_XTEXT_PARSE, null))).toBe(false);
    expect(analyzer.supports(request({ name: 'lodash', version: '4.17.20', ecosystem: 'npm', adv: ADV_XTEXT_PARSE }))).toBe(false);
    expect(analyzer.supports(request({ name: 'time', version: '0.1.43', ecosystem: 'cargo', adv: ADV_XTEXT_PARSE }))).toBe(false);
  });

  it('called symbol => affected with the call path as evidence', async () => {
    const { analyzer, runner } = analyzerFor(fixture('govulncheck-called.jsonstream'));
    const req = goRequest();
    const v = await analyzer.analyze(req);
    expect(runner.cmds).toEqual([{ bin: 'govulncheck', args: ['-json', './...'], cwd: '/work/checkout', timeoutMs: 600_000 }]);
    expect(v).toMatchObject({ verdict: 'affected', confidence: 1, source: 'deterministic', analyzer: 'govulncheck' });
    expect(v?.justification).toBeUndefined();
    expect(v?.evidence).toEqual([
      {
        kind: 'call_path',
        file: 'internal/httpapi/handler.go',
        line: 57,
        detail: 'GO-2021-0113: example.com/payments/internal/httpapi.(*Handler).ServeHTTP -> example.com/payments/internal/locale.Negotiate -> golang.org/x/text/language.Parse',
      },
    ]);
    expect(v?.inputHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it('imported but not called => not_affected / vulnerable_code_not_in_execute_path', async () => {
    // Same scan: GO-2022-1059 (CVE-2022-32149) has only module + package findings.
    const { analyzer } = analyzerFor(fixture('govulncheck-called.jsonstream'));
    const v = await analyzer.analyze(goRequest(ADV_XTEXT_ACCEPT));
    expect(v).toMatchObject({ verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', confidence: 1, source: 'deterministic' });
    expect(v?.evidence[0]?.kind).toBe('symbol_absent');
    expect(v?.evidence[0]?.detail).toContain('golang.org/x/text/language');

    const { analyzer: a2 } = analyzerFor(fixture('govulncheck-imported-not-called.jsonstream'));
    expect(await a2.analyze(goRequest())).toMatchObject({ verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path' });
  });

  it('required but never imported => not_affected / vulnerable_code_not_present', async () => {
    const { analyzer } = analyzerFor(fixture('govulncheck-required-not-imported.jsonstream'));
    expect(await analyzer.analyze(goRequest())).toMatchObject({ verdict: 'not_affected', justification: 'vulnerable_code_not_present' });
  });

  it('matches by the GO- id directly and by alias case-insensitively', async () => {
    const { analyzer } = analyzerFor(fixture('govulncheck-called.jsonstream'));
    expect((await analyzer.analyze(goRequest(advisory('GO-2021-0113', [], 'go', 'golang.org/x/text'))))?.verdict).toBe('affected');
    expect((await analyzer.analyze(goRequest(advisory('GHSA-ppp9-7jff-5vj2', [], 'go', 'golang.org/x/text'))))?.verdict).toBe('affected');
  });

  it('returns null when inconclusive', async () => {
    // Advisory unknown to the Go vuln DB.
    const unknown = advisory('CVE-2099-0001', [], 'go', 'golang.org/x/text');
    expect(await analyzerFor(fixture('govulncheck-called.jsonstream')).analyzer.analyze(goRequest(unknown))).toBeNull();
    // No vulnerabilities at all.
    expect(await analyzerFor(fixture('govulncheck-no-vulns.jsonstream')).analyzer.analyze(goRequest())).toBeNull();
    // Package-level scan cannot prove "not called".
    expect(await analyzerFor(fixture('govulncheck-package-level.jsonstream')).analyzer.analyze(goRequest())).toBeNull();
    // Finding belongs to another module than the asset.
    const other = request({ name: 'golang.org/x/net', version: 'v0.7.0', ecosystem: 'go', adv: ADV_XTEXT_PARSE });
    expect(await analyzerFor(fixture('govulncheck-called.jsonstream')).analyzer.analyze(other)).toBeNull();
    // Garbage output.
    expect(await analyzerFor('not json').analyzer.analyze(goRequest())).toBeNull();
    // Unsupported request: no command runs.
    const { analyzer, scripted } = analyzerFor('');
    expect(await analyzer.analyze(goRequest(ADV_XTEXT_PARSE, null))).toBeNull();
    expect(scripted.calls).toEqual([]);
  });

  it('tool failure => null, logs exit code but never stderr', async () => {
    const { analyzer } = analyzerFor('', 1);
    const req = goRequest();
    expect(await analyzer.analyze(req)).toBeNull();
    const warn = req.logger.lines.find((l) => l.level === 'warn');
    expect(warn?.fields).toMatchObject({ exit_code: 1, analyzer: 'govulncheck' });
    expect(JSON.stringify(req.logger.lines)).not.toContain('secret source line');
  });

  it('is deterministic: identical input => byte-identical verdict; different output => different inputHash', async () => {
    const a = await analyzerFor(fixture('govulncheck-called.jsonstream')).analyzer.analyze(goRequest());
    const b = await analyzerFor(fixture('govulncheck-called.jsonstream')).analyzer.analyze(goRequest(ADV_XTEXT_PARSE, '/tmp/other-checkout'));
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    const c = await analyzerFor(fixture('govulncheck-imported-not-called.jsonstream')).analyzer.analyze(goRequest());
    expect(c?.inputHash).not.toBe(a?.inputHash);
  });

  it('drops absolute positions outside the checkout and relativizes those inside', async () => {
    const out = fixture('govulncheck-called.jsonstream').replace('"internal/httpapi/handler.go"', '"/work/checkout/internal/httpapi/handler.go"');
    const v = await analyzerFor(out).analyzer.analyze(goRequest());
    expect(v?.evidence[0]?.file).toBe('internal/httpapi/handler.go');
    const out2 = fixture('govulncheck-called.jsonstream').replace('"internal/httpapi/handler.go"', '"/home/dev/go/pkg/mod/x.go"');
    const v2 = await analyzerFor(out2).analyzer.analyze(goRequest());
    expect(v2?.evidence[0]?.file).toBeUndefined();
    expect(v2?.evidence[0]?.line).toBeUndefined();
  });
});
