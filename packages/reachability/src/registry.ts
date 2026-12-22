import { FactoryRegistry } from '@cvecatcher/contracts';
import type { CommandRunner, ReachabilityAnalyzer, ReachabilityKey } from '@cvecatcher/contracts';
import { GovulncheckAnalyzer, type GovulncheckAnalyzerOptions } from './govulncheck.js';
import { OsvCallAnalysisAnalyzer, type OsvCallAnalysisOptions } from './osv-callanalysis.js';

export interface ReachabilityRegistryOptions {
  runner: CommandRunner;
  govulncheck?: Omit<GovulncheckAnalyzerOptions, 'runner'>;
  osvCallAnalysis?: Omit<OsvCallAnalysisOptions, 'runner'>;
  /** Appended after the deterministic analyzers, e.g. ai-reachability from @cvecatcher/ai. */
  extra?: ReachabilityAnalyzer[];
}

/** Ordered registry: govulncheck, osv-callanalysis, then any extras. Pass `.list()` to runReachabilityChain. */
export function createReachabilityRegistry(opts: ReachabilityRegistryOptions): FactoryRegistry<ReachabilityKey, ReachabilityAnalyzer> {
  const reg = new FactoryRegistry<ReachabilityKey, ReachabilityAnalyzer>('reachability');
  reg.register(new GovulncheckAnalyzer({ runner: opts.runner, ...opts.govulncheck }));
  reg.register(new OsvCallAnalysisAnalyzer({ runner: opts.runner, ...opts.osvCallAnalysis }));
  for (const a of opts.extra ?? []) reg.register(a);
  return reg;
}
