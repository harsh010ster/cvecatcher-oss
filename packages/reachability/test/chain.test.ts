import { describe, expect, it } from 'vitest';
import { canonicalJson, sha256Hex } from '@cvecatcher/contracts';
import type { ReachabilityAnalyzer, Verdict } from '@cvecatcher/contracts';
import { StubReachabilityAnalyzer } from '@cvecatcher/contracts/fakes';
import { ScriptedCommandRunner } from '@cvecatcher/platform-core';
import { createReachabilityRegistry, reachabilityInput, runReachabilityChain } from '../src/index.js';
import { ADV_XTEXT_ACCEPT, fixture, goRequest, request, ADV_XTEXT_PARSE } from './helpers.js';

const verdict = (analyzer: string, v: Verdict['verdict'] = 'affected'): Verdict => ({ verdict: v, confidence: 1, evidence: [], source: 'deterministic', analyzer, inputHash: 'x' });

describe('runReachabilityChain', () => {
  it('first non-null verdict wins, in order; unsupported analyzers are skipped', async () => {
    const unsupported = new StubReachabilityAnalyzer('govulncheck', () => verdict('govulncheck'), false);
    const inconclusive = new StubReachabilityAnalyzer('osv-callanalysis', () => null);
    const ai = new StubReachabilityAnalyzer('ai-reachability', () => verdict('ai-reachability', 'not_affected'));
    const v = await runReachabilityChain([unsupported, inconclusive, ai], goRequest());
    expect(v.analyzer).toBe('ai-reachability');
    expect(unsupported.calls).toEqual([]);
    expect(inconclusive.calls).toHaveLength(1);
    expect(ai.calls).toHaveLength(1);
  });

  it('stops at the first conclusive analyzer', async () => {
    const first = new StubReachabilityAnalyzer('govulncheck', () => verdict('govulncheck'));
    const second = new StubReachabilityAnalyzer('osv-callanalysis', () => verdict('osv-callanalysis'));
    expect((await runReachabilityChain([first, second], goRequest())).analyzer).toBe('govulncheck');
    expect(second.calls).toEqual([]);
  });

  it('no conclusive verdict => needs_human from "chain" with confidence 0 and a canonical inputHash', async () => {
    const req = goRequest();
    const analyzers = [new StubReachabilityAnalyzer('govulncheck', () => null), new StubReachabilityAnalyzer('ai-reachability', () => null, false)];
    const v = await runReachabilityChain(analyzers, req);
    expect(v).toMatchObject({ verdict: 'needs_human', confidence: 0, analyzer: 'chain', source: 'deterministic' });
    expect(v.evidence[0]?.detail).toBe('No reachability analyzer was conclusive. tried: [govulncheck]; failed: []; unsupported: [ai-reachability]');
    expect(v.inputHash).toBe(sha256Hex(canonicalJson({ analyzer: 'chain', analyzers: ['govulncheck', 'ai-reachability'], input: reachabilityInput(req) })));
    // Stable across checkouts (temp dir is not part of the input).
    expect((await runReachabilityChain(analyzers, goRequest(ADV_XTEXT_PARSE, '/tmp/x'))).inputHash).toBe(v.inputHash);
    expect((await runReachabilityChain(analyzers, goRequest(ADV_XTEXT_ACCEPT))).inputHash).not.toBe(v.inputHash);
  });

  it('empty chain => presence-based affected by default, needs_human when configured (contracts v0.3)', async () => {
    expect((await runReachabilityChain([], goRequest())).verdict).toBe('affected');
    expect((await runReachabilityChain([], goRequest(), { unanalyzed: 'needs_human' })).verdict).toBe('needs_human');
  });

  it('a throwing analyzer is inconclusive and the chain continues; error message is not logged', async () => {
    const boom: ReachabilityAnalyzer = { key: 'govulncheck', supports: () => true, analyze: async () => { throw new Error('leaky stderr: password=hunter2'); } };
    const next = new StubReachabilityAnalyzer('osv-callanalysis', () => null);
    const req = goRequest();
    const v = await runReachabilityChain([boom, next], req);
    expect(v.verdict).toBe('needs_human');
    expect(v.evidence[0]?.detail).toContain('failed: [govulncheck]');
    expect(next.calls).toHaveLength(1);
    expect(JSON.stringify(req.logger.lines)).not.toContain('hunter2');
  });
});

describe('createReachabilityRegistry + chain (recorded tool output end-to-end)', () => {
  const runner = () =>
    new ScriptedCommandRunner({
      'govulncheck -json ./...': { stdout: fixture('govulncheck-called.jsonstream') },
      'osv-scanner scan source *': { stdout: fixture('osv-scanner-callanalysis.json'), exitCode: 1 },
    });

  it('orders govulncheck before osv-callanalysis before extras', () => {
    const reg = createReachabilityRegistry({ runner: runner(), extra: [new StubReachabilityAnalyzer('ai-reachability', () => null)] });
    expect(reg.list().map((a) => a.key)).toEqual(['govulncheck', 'osv-callanalysis', 'ai-reachability']);
  });

  it('Go finding is decided by govulncheck', async () => {
    const r = runner();
    const v = await runReachabilityChain(createReachabilityRegistry({ runner: r }).list(), goRequest());
    expect(v).toMatchObject({ verdict: 'affected', analyzer: 'govulncheck' });
    expect(r.calls).toEqual(['govulncheck -json ./...']);
  });

  it('Rust finding falls through to osv-scanner', async () => {
    const r = runner();
    const req = request({ name: 'time', version: '0.1.43', ecosystem: 'cargo', adv: { ...ADV_XTEXT_PARSE, id: 'CVE-2020-26235', aliases: [] }, purl: 'pkg:cargo/time@0.1.43' });
    const v = await runReachabilityChain(createReachabilityRegistry({ runner: r }).list(), req);
    expect(v).toMatchObject({ verdict: 'not_affected', analyzer: 'osv-callanalysis', justification: 'vulnerable_code_not_in_execute_path' });
    expect(r.calls).toHaveLength(1);
  });

  it('npm finding: nothing supports it => presence-based affected without running tools', async () => {
    const r = runner();
    const v = await runReachabilityChain(createReachabilityRegistry({ runner: r }).list(), request({ name: 'lodash', version: '4.17.20', ecosystem: 'npm', adv: ADV_XTEXT_PARSE }));
    expect(v.verdict).toBe('affected');
    expect(v.analyzer).toBe('presence');
    expect(r.calls).toEqual([]);
  });
});
