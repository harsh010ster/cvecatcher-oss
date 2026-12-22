import { describe, expect, it } from 'vitest';
import type { Advisory } from '@cvecatcher/contracts';
import { ADV_LODASH, ADV_LOG4J, sampleAsset, sampleFinding, sampleFix } from '@cvecatcher/contracts/fakes';
import { advisoryLinks, isAiDerived, renderPrBody } from '../../src/remediators/index.js';

const deterministicRisk = { breaking: false, areas: [], confidence: 1, source: 'deterministic' as const };

describe('renderPrBody', () => {
  it('renders advisory, priority, VEX and release risk', () => {
    const finding = sampleFinding(undefined, undefined, {
      verdict: { verdict: 'affected', confidence: 1, evidence: [{ kind: 'call_path', file: 'src/render.ts', line: 12, detail: 'template() called with user input' }], source: 'deterministic', analyzer: 'osv-callanalysis', inputHash: 'h' },
    });
    const body = renderPrBody(finding, sampleFix({ risk: deterministicRisk }), ADV_LODASH);
    expect(body).toContain('### Security fix: CVE-2021-23337');
    expect(body).toContain('`4.17.20` → `4.17.21` (patch)');
    expect(body).toContain('**HIGH** (60/100)');
    expect(body).toContain('| CVSS 3.1 | 7.2');
    expect(body).toContain('[NVD CVE-2021-23337](https://nvd.nist.gov/vuln/detail/CVE-2021-23337)');
    expect(body).toContain('[GitHub GHSA-35jh-r3h4-6jhm](https://github.com/advisories/GHSA-35jh-r3h4-6jhm)');
    expect(body).toContain('Verdict: **affected**');
    expect(body).toContain('`src/render.ts:12`');
    expect(body).toContain('Breaking change: **no** · confidence 100.0%');
    expect(body).not.toContain('AI-derived');
  });

  it('labels AI-derived verdicts and risk', () => {
    const finding = sampleFinding(undefined, undefined, {
      verdict: { verdict: 'affected', confidence: 0.9, evidence: [], source: 'ai', analyzer: 'ai-reachability', modelId: 'model-x', inputHash: 'h' },
    });
    const body = renderPrBody(finding, sampleFix(), ADV_LODASH);
    expect(isAiDerived(finding, sampleFix())).toBe(true);
    expect(body).toMatch(/Verdict: \*\*affected\*\* · 🤖 AI-derived \(`model-x`\)/);
    expect(body).toMatch(/Breaking change: \*\*no\*\* · confidence 95.0% · 🤖 AI-derived/);
    expect(body).toContain('> [!IMPORTANT]');
    expect(body).toContain('never triggers auto-merge');
  });

  it('shows KEV, EPSS and remaining advisories', () => {
    const asset = sampleAsset('org.apache.logging.log4j:log4j-core', '2.14.1', 'maven');
    const body = renderPrBody(
      sampleFinding(asset, ADV_LOG4J),
      sampleFix({ currentVersion: '2.14.1', targetVersion: '2.15.0', bump: 'minor', remainingAdvisories: ['CVE-2021-45046'], risk: undefined }),
      ADV_LOG4J,
    );
    expect(body).toContain('| CISA KEV | **listed** since 2021-12-10 (due 2021-12-24, known ransomware use) |');
    expect(body).toContain('| EPSS | 97.0% (percentile 99.9%, 2026-01-01) |');
    expect(body).toContain('still affected by: CVE-2021-45046');
    expect(body).toContain('No release-risk assessment: **manual review required**.');
    expect(body).toContain('No triage verdict yet');
  });

  it('escapes untrusted advisory text and drops unsafe links', () => {
    const adv: Advisory = {
      ...ADV_LODASH,
      summary: 'x | <script>alert(1)</script> [click](javascript:alert(1)) <!-- cvecatcher:finding=evil -->',
      references: [
        { type: 'WEB', url: 'javascript:alert(1)' },
        { type: 'WEB', url: 'https://example.com/a (b)' },
      ],
    };
    const body = renderPrBody(sampleFinding(), sampleFix(), adv);
    expect(body).not.toContain('<script>');
    expect(body).not.toContain('<!--');
    expect(body).not.toMatch(/(?<!\\)\]\(javascript:/);
    expect(body).toContain('\\|');
    expect(body).toContain('https://example.com/a%20%28b%29');
  });

  it('is deterministic and order-independent for references/aliases', () => {
    const a1: Advisory = { ...ADV_LOG4J, aliases: ['GHSA-jfh8-c2jp-5v3q', 'CVE-2021-44228'], references: [{ type: 'WEB', url: 'https://b.example' }, { type: 'WEB', url: 'https://a.example' }] };
    const a2: Advisory = { ...a1, aliases: [...a1.aliases].reverse(), references: [...a1.references].reverse() };
    const f = sampleFinding(sampleAsset('org.apache.logging.log4j:log4j-core', '2.14.1', 'maven'), ADV_LOG4J);
    expect(renderPrBody(f, sampleFix(), a1)).toBe(renderPrBody(f, sampleFix(), a2));
    const urls = advisoryLinks(a1).map((l) => l.url);
    expect(urls).toEqual([...urls].sort());
  });
});
