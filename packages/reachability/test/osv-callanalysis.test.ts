import { describe, expect, it } from 'vitest';
import { ScriptedCommandRunner } from '@cvecatcher/platform-core';
import { OsvCallAnalysisAnalyzer, parseOsvScannerOutput } from '../src/index.js';
import { ADV_XTEXT_ACCEPT, ADV_XTEXT_PARSE, CapturingRunner, advisory, fixture, goRequest, request } from './helpers.js';

const CMD = 'osv-scanner scan source --recursive --format json --call-analysis=go --call-analysis=rust .';

function analyzerFor(stdout: string, exitCode = 1) {
  const runner = new CapturingRunner(new ScriptedCommandRunner({ [CMD]: { stdout, exitCode } }));
  return { analyzer: new OsvCallAnalysisAnalyzer({ runner }), runner };
}

const ADV_TIME = advisory('CVE-2020-26235', ['GHSA-wcg3-cvx6-7396'], 'cargo', 'time');
const ADV_SMALLVEC = advisory('CVE-2021-25900', [], 'cargo', 'smallvec');
const ADV_OPENSSL = advisory('CVE-2023-0464', [], 'cargo', 'openssl');
const ADV_XNET = advisory('CVE-2023-3978', [], 'go', 'golang.org/x/net');

const crate = (name: string, version: string, adv = ADV_TIME) => request({ name, version, ecosystem: 'cargo', adv, purl: `pkg:cargo/${name}@${version}` });

describe('parseOsvScannerOutput', () => {
  it('flattens results/packages/groups with experimentalAnalysis', () => {
    const pkgs = parseOsvScannerOutput(fixture('osv-scanner-callanalysis.json'));
    expect(pkgs.map((p) => `${p.ecosystem}:${p.name}@${p.version}`)).toEqual([
      'Go:golang.org/x/text@0.3.5', 'Go:golang.org/x/net@0.7.0', 'crates.io:time@0.1.43', 'crates.io:smallvec@1.6.0', 'crates.io:openssl@0.10.38',
    ]);
    expect(pkgs[0]?.groups[0]?.analysis.get('GO-2021-0113')).toEqual({ called: true, unimported: false });
    expect(pkgs[4]?.groups[0]?.analysis.size).toBe(0);
  });
});

describe('OsvCallAnalysisAnalyzer', () => {
  it('supports Go and Rust assets with a checkout; languages are configurable', () => {
    const { analyzer } = analyzerFor('');
    expect(analyzer.key).toBe('osv-callanalysis');
    expect(analyzer.supports(goRequest())).toBe(true);
    expect(analyzer.supports(crate('time', '0.1.43'))).toBe(true);
    expect(analyzer.supports(goRequest(ADV_XTEXT_PARSE, null))).toBe(false);
    expect(analyzer.supports(request({ name: 'lodash', version: '4.17.20', ecosystem: 'npm', adv: ADV_XTEXT_PARSE }))).toBe(false);
    const goOnly = new OsvCallAnalysisAnalyzer({ runner: new ScriptedCommandRunner({}), languages: ['go'] });
    expect(goOnly.supports(crate('time', '0.1.43'))).toBe(false);
    expect(goOnly.args()).toEqual(['scan', 'source', '--recursive', '--format', 'json', '--call-analysis=go', '.']);
  });

  it('called => affected', async () => {
    const { analyzer, runner } = analyzerFor(fixture('osv-scanner-callanalysis.json'));
    const v = await analyzer.analyze(goRequest());
    expect(runner.cmds[0]?.cwd).toBe('/work/checkout');
    expect(v).toMatchObject({ verdict: 'affected', confidence: 1, source: 'deterministic', analyzer: 'osv-callanalysis' });
    expect(v?.evidence[0]).toMatchObject({ kind: 'call_path' });
    expect(v?.evidence[0]?.detail).toContain('GO-2021-0113');
    expect((await analyzer.analyze(crate('smallvec', '1.6.0', ADV_SMALLVEC)))?.verdict).toBe('affected');
  });

  it('not called => not_affected / vulnerable_code_not_in_execute_path', async () => {
    const { analyzer } = analyzerFor(fixture('osv-scanner-callanalysis.json'));
    expect(await analyzer.analyze(goRequest(ADV_XTEXT_ACCEPT))).toMatchObject({ verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path' });
    expect(await analyzer.analyze(crate('time', '0.1.43'))).toMatchObject({ verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path' });
  });

  it('unimported => not_affected / vulnerable_code_not_present', async () => {
    const { analyzer } = analyzerFor(fixture('osv-scanner-callanalysis.json'));
    const req = request({ name: 'golang.org/x/net', version: 'v0.7.0', ecosystem: 'go', adv: ADV_XNET });
    expect(await analyzer.analyze(req)).toMatchObject({ verdict: 'not_affected', justification: 'vulnerable_code_not_present' });
  });

  it('returns null when inconclusive', async () => {
    const out = fixture('osv-scanner-callanalysis.json');
    // No experimentalAnalysis (no function info).
    expect(await analyzerFor(out).analyzer.analyze(crate('openssl', '0.10.38', ADV_OPENSSL))).toBeNull();
    // Version mismatch.
    expect(await analyzerFor(out).analyzer.analyze(crate('time', '0.2.0'))).toBeNull();
    // Advisory not reported.
    expect(await analyzerFor(out).analyzer.analyze(goRequest(advisory('CVE-2099-0001', [], 'go', 'golang.org/x/text')))).toBeNull();
    // No packages found (exit 128), general error (127), garbage.
    expect(await analyzerFor('', 128).analyzer.analyze(goRequest())).toBeNull();
    expect(await analyzerFor('', 127).analyzer.analyze(goRequest())).toBeNull();
    expect(await analyzerFor('{"nope": true}').analyzer.analyze(goRequest())).toBeNull();
  });

  it('exit code 0 output is still analysed and verdicts are deterministic', async () => {
    const a = await analyzerFor(fixture('osv-scanner-callanalysis.json'), 0).analyzer.analyze(goRequest());
    const b = await analyzerFor(fixture('osv-scanner-callanalysis.json'), 1).analyzer.analyze(goRequest(ADV_XTEXT_PARSE, '/elsewhere'));
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
  });
});
