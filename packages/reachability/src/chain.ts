import { sha256Hex, canonicalJson } from '@cvecatcher/contracts';
import type { ReachabilityAnalyzer, ReachabilityRequest, Verdict } from '@cvecatcher/contracts';
import { reachabilityInput } from './input.js';

/** What to conclude when NO analyzer supports the asset (e.g. npm/PyPI/Maven without AI). */
export type UnanalyzedPolicy = 'affected' | 'needs_human';

/**
 * Tries the supported analyzers in order; the first non-null verdict wins.
 * - If analyzers ran but none was conclusive: a `needs_human` verdict (analyzer "chain", confidence 0).
 * - If NO analyzer supports the asset: by default a presence-based `affected` verdict (analyzer "presence",
 *   confidence 0.5). The vulnerable version is present and nothing can say otherwise, so the finding proceeds to
 *   Watch/Fix instead of stalling. Dogfood finding: with AI off, every npm/PyPI/Maven finding waited for a person.
 *   `unanalyzed: 'needs_human'` restores the old behaviour.
 *
 * An analyzer that throws is treated as inconclusive (logged without the error message, which may
 * quote tool output) so a broken tool never blocks the remaining analyzers.
 */
export async function runReachabilityChain(
  analyzers: readonly ReachabilityAnalyzer[],
  req: ReachabilityRequest,
  opts: { unanalyzed?: UnanalyzedPolicy } = {},
): Promise<Verdict> {
  const log = req.ctx.logger.child({ component: 'reachability-chain', finding_id: req.finding.id });
  const tried: string[] = [];
  const skipped: string[] = [];
  const failed: string[] = [];
  for (const analyzer of analyzers) {
    if (!analyzer.supports(req)) {
      skipped.push(analyzer.key);
      continue;
    }
    tried.push(analyzer.key);
    let verdict: Verdict | null;
    try {
      verdict = await analyzer.analyze(req);
    } catch (err) {
      failed.push(analyzer.key);
      log.warn('reachability analyzer failed; treating as inconclusive', { analyzer: analyzer.key, error: (err as Error)?.name ?? 'Error' });
      continue;
    }
    if (verdict) {
      log.info('reachability verdict', { analyzer: analyzer.key, verdict: verdict.verdict });
      return verdict;
    }
  }

  if (tried.length === 0 && (opts.unanalyzed ?? 'affected') === 'affected') {
    const eco = req.finding.asset.ecosystem ?? 'this asset';
    log.info('no analyzer supports this asset; presence-based verdict', { ecosystem: eco });
    return {
      verdict: 'affected',
      confidence: 0.5,
      evidence: [{ kind: 'version', detail: `Vulnerable version ${req.finding.asset.name}@${req.finding.asset.version} is present; reachability is not analyzed for ${eco}.` }],
      source: 'deterministic',
      analyzer: 'presence',
      inputHash: sha256Hex(canonicalJson({ analyzer: 'presence', input: reachabilityInput(req) })),
    };
  }

  const detail =
    `No reachability analyzer was conclusive. tried: [${tried.join(', ')}]; ` +
    `failed: [${failed.join(', ')}]; unsupported: [${skipped.join(', ')}]`;
  log.info('reachability inconclusive; needs human', { tried: tried.length });
  return {
    verdict: 'needs_human',
    confidence: 0,
    evidence: [{ kind: 'note', detail }],
    source: 'deterministic',
    analyzer: 'chain',
    inputHash: sha256Hex(canonicalJson({ analyzer: 'chain', analyzers: analyzers.map((a) => a.key), input: reachabilityInput(req) })),
  };
}
