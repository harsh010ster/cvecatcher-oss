import { sha256Hex } from '@cvecatcher/contracts';
import type { Asset, CommandRunner, Ecosystem, ReachabilityAnalyzer, ReachabilityRequest, Verdict } from '@cvecatcher/contracts';
import { advisoryIdSet, analyzerInputHash, purlType } from './input.js';
import { isRecord, str, strArray } from './json-stream.js';

/** Languages osv-scanner v2 can run call analysis for (see https://google.github.io/osv-scanner/). */
export type OsvCallAnalysisLanguage = 'go' | 'rust';

const LANGUAGE_ECOSYSTEM: Record<OsvCallAnalysisLanguage, { ecosystem: Ecosystem; osv: string; purlType: string }> = {
  go: { ecosystem: 'go', osv: 'Go', purlType: 'golang' },
  rust: { ecosystem: 'cargo', osv: 'crates.io', purlType: 'cargo' },
};

export interface OsvCallAnalysisOptions {
  runner: CommandRunner;
  /** Binary name or absolute path. Default "osv-scanner". */
  bin?: string;
  /** Languages to enable call analysis for. Default: ["go", "rust"]. Rust is experimental and needs cargo. */
  languages?: OsvCallAnalysisLanguage[];
  timeoutMs?: number;
  env?: Record<string, string>;
}

/** One group of osv-scanner JSON output, with its call-analysis result (if any). */
export interface OsvGroup {
  ids: string[];
  aliases: string[];
  /** vuln id -> { called, unimported? }; absent when no function info was available. */
  analysis: Map<string, { called: boolean; unimported?: boolean }>;
}

export interface OsvPackageResult {
  name: string;
  version: string;
  ecosystem: string;
  groups: OsvGroup[];
}

/** Parses `osv-scanner scan source --format json` stdout into a flat package list. */
export function parseOsvScannerOutput(stdout: string): OsvPackageResult[] {
  const doc: unknown = JSON.parse(stdout);
  if (!isRecord(doc) || !Array.isArray(doc.results)) throw new SyntaxError('osv-scanner output has no results[]');
  const out: OsvPackageResult[] = [];
  for (const result of doc.results) {
    if (!isRecord(result) || !Array.isArray(result.packages)) continue;
    for (const p of result.packages) {
      if (!isRecord(p) || !isRecord(p.package)) continue;
      const name = str(p.package.name);
      if (!name) continue;
      const groups: OsvGroup[] = [];
      for (const g of Array.isArray(p.groups) ? p.groups : []) {
        if (!isRecord(g)) continue;
        const analysis = new Map<string, { called: boolean; unimported?: boolean }>();
        if (isRecord(g.experimentalAnalysis)) {
          for (const [id, a] of Object.entries(g.experimentalAnalysis)) {
            if (!isRecord(a) || typeof a.called !== 'boolean') continue;
            analysis.set(id, typeof a.unimported === 'boolean' ? { called: a.called, unimported: a.unimported } : { called: a.called });
          }
        }
        groups.push({ ids: strArray(g.ids), aliases: strArray(g.aliases), analysis });
      }
      out.push({ name, version: str(p.package.version) ?? '', ecosystem: str(p.package.ecosystem) ?? '', groups });
    }
  }
  return out;
}

function languageOf(asset: Asset): OsvCallAnalysisLanguage | undefined {
  const t = purlType(asset);
  for (const [lang, e] of Object.entries(LANGUAGE_ECOSYSTEM) as [OsvCallAnalysisLanguage, (typeof LANGUAGE_ECOSYSTEM)['go']][]) {
    if (asset.ecosystem === e.ecosystem || t === e.purlType) return lang;
  }
  return undefined;
}

function sameVersion(a: string, b: string): boolean {
  return a.replace(/^v/, '') === b.replace(/^v/, '');
}

/**
 * osv-scanner (v2) source scan with call analysis.
 *
 * Runs `osv-scanner scan source --recursive --format json --call-analysis=<lang>... .` in the
 * checkout. For the asset's package and the group matching the advisory:
 * `called: true` => affected; `called: false` => not_affected (`unimported: true` =>
 * vulnerable_code_not_present, else vulnerable_code_not_in_execute_path). Missing package, missing
 * group, no `experimentalAnalysis` (no function info), or a tool error => null.
 */
export class OsvCallAnalysisAnalyzer implements ReachabilityAnalyzer {
  readonly key = 'osv-callanalysis' as const;
  private readonly bin: string;
  private readonly languages: OsvCallAnalysisLanguage[];

  constructor(private readonly opts: OsvCallAnalysisOptions) {
    this.bin = opts.bin ?? 'osv-scanner';
    this.languages = [...new Set(opts.languages ?? (['go', 'rust'] as OsvCallAnalysisLanguage[]))].sort();
  }

  supports(req: ReachabilityRequest): boolean {
    const lang = languageOf(req.finding.asset);
    return !!req.checkoutPath && lang !== undefined && this.languages.includes(lang);
  }

  /** The exact argv, exposed so callers/tests can script it. */
  args(): string[] {
    return ['scan', 'source', '--recursive', '--format', 'json', ...this.languages.map((l) => `--call-analysis=${l}`), '.'];
  }

  async analyze(req: ReachabilityRequest): Promise<Verdict | null> {
    const log = req.ctx.logger.child({ analyzer: this.key, finding_id: req.finding.id });
    if (!this.supports(req) || !req.checkoutPath) return null;

    const cmd: Parameters<CommandRunner['run']>[0] = { bin: this.bin, args: this.args(), cwd: req.checkoutPath };
    if (this.opts.timeoutMs !== undefined) cmd.timeoutMs = this.opts.timeoutMs;
    if (this.opts.env) cmd.env = this.opts.env;
    const res = await this.opts.runner.run(cmd);
    // 0 = no vulns, 1 = vulns found, 128 = no packages, 127/other = error.
    if (res.exitCode !== 0 && res.exitCode !== 1) {
      log.warn('osv-scanner did not produce results; inconclusive', { exit_code: res.exitCode });
      return null;
    }
    let packages: OsvPackageResult[];
    try {
      packages = parseOsvScannerOutput(res.stdout);
    } catch (err) {
      log.warn('osv-scanner output unparseable; inconclusive', { error: (err as Error).name });
      return null;
    }
    const verdict = decideOsvCallAnalysis(packages, req, sha256Hex(res.stdout), this.languages);
    log.info('osv-scanner analyzed', { verdict: verdict?.verdict ?? 'inconclusive', packages: packages.length });
    return verdict;
  }
}

/** Pure decision step over parsed osv-scanner output. */
export function decideOsvCallAnalysis(
  packages: OsvPackageResult[],
  req: ReachabilityRequest,
  outputHash: string,
  languages: OsvCallAnalysisLanguage[] = ['go', 'rust'],
): Verdict | null {
  const asset = req.finding.asset;
  const lang = languageOf(asset);
  if (!lang) return null;
  const osvEcosystem = LANGUAGE_ECOSYSTEM[lang].osv.toLowerCase();
  const wanted = advisoryIdSet(req);

  // The same package can appear under several sources (lockfiles); collect every analysis result.
  const results: { id: string; called: boolean; unimported: boolean }[] = [];
  for (const p of packages) {
    if (p.name !== asset.name || p.ecosystem.toLowerCase() !== osvEcosystem || !sameVersion(p.version, asset.version)) continue;
    for (const g of p.groups) {
      if (![...g.ids, ...g.aliases].some((id) => wanted.has(id.toUpperCase()))) continue;
      for (const id of g.ids) {
        const a = g.analysis.get(id);
        if (a) results.push({ id, called: a.called, unimported: a.unimported === true });
      }
    }
  }
  if (results.length === 0) return null;

  const ids = [...new Set(results.map((r) => r.id))].sort();
  const base = {
    confidence: 1,
    source: 'deterministic' as const,
    analyzer: 'osv-callanalysis',
    inputHash: analyzerInputHash('osv-callanalysis', req, { languages: [...languages].sort(), toolOutputSha256: outputHash }),
  };
  // Conservative merge across sources: any "called" wins.
  if (results.some((r) => r.called)) {
    const calledIds = [...new Set(results.filter((r) => r.called).map((r) => r.id))].sort();
    return {
      ...base,
      verdict: 'affected',
      evidence: [{ kind: 'call_path', detail: `osv-scanner call analysis (${lang}): ${calledIds.join(', ')} - vulnerable function is reachable from ${asset.name}@${asset.version} callers (no call path reported)` }],
    };
  }
  const allUnimported = results.every((r) => r.unimported);
  return {
    ...base,
    verdict: 'not_affected',
    justification: allUnimported ? 'vulnerable_code_not_present' : 'vulnerable_code_not_in_execute_path',
    evidence: [{ kind: 'symbol_absent', detail: `osv-scanner call analysis (${lang}): ${ids.join(', ')} - vulnerable ${allUnimported ? 'package is never imported' : 'function is not called'}` }],
  };
}
