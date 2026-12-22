import { sha256Hex } from '@cvecatcher/contracts';
import type { CommandRunner, Evidence, ReachabilityAnalyzer, ReachabilityRequest, Verdict } from '@cvecatcher/contracts';
import { advisoryIdSet, analyzerInputHash, isGoAsset } from './input.js';
import { isRecord, parseJsonStream, str, strArray } from './json-stream.js';

/** One frame of a govulncheck trace (golang.org/x/vuln/internal/govulncheck.Frame). */
export interface GovulncheckFrame {
  module: string;
  version?: string;
  package?: string;
  function?: string;
  receiver?: string;
  position?: { filename?: string; line?: number; column?: number };
}

export interface GovulncheckFinding {
  osv: string;
  fixedVersion?: string;
  /** trace[0] is the vulnerable symbol; the last frame is the entry point. */
  trace: GovulncheckFrame[];
}

export interface GovulncheckReport {
  scanLevel?: string;
  scanMode?: string;
  /** OSV id -> all ids it is known by (id + aliases), upper-cased. */
  osvIds: Map<string, Set<string>>;
  findings: GovulncheckFinding[];
}

/** Parses `govulncheck -json` output (a stream of Message objects in any order). */
export function parseGovulncheckOutput(stdout: string): GovulncheckReport {
  const report: GovulncheckReport = { osvIds: new Map(), findings: [] };
  for (const msg of parseJsonStream(stdout)) {
    if (!isRecord(msg)) continue;
    if (isRecord(msg.config)) {
      report.scanLevel = str(msg.config.scan_level);
      report.scanMode = str(msg.config.scan_mode);
    }
    if (isRecord(msg.osv)) {
      const id = str(msg.osv.id);
      if (id) report.osvIds.set(id, new Set([id, ...strArray(msg.osv.aliases)].map((s) => s.toUpperCase())));
    }
    if (isRecord(msg.finding)) {
      const osv = str(msg.finding.osv);
      const trace = Array.isArray(msg.finding.trace) ? msg.finding.trace.filter(isRecord).map(toFrame).filter((f): f is GovulncheckFrame => f !== null) : [];
      if (osv && trace.length > 0) report.findings.push({ osv, fixedVersion: str(msg.finding.fixed_version), trace });
    }
  }
  return report;
}

function toFrame(r: Record<string, unknown>): GovulncheckFrame | null {
  const module = str(r.module);
  if (!module) return null;
  const frame: GovulncheckFrame = { module };
  const version = str(r.version);
  const pkg = str(r.package);
  const fn = str(r.function);
  const receiver = str(r.receiver);
  if (version) frame.version = version;
  if (pkg) frame.package = pkg;
  if (fn) frame.function = fn;
  if (receiver) frame.receiver = receiver;
  if (isRecord(r.position)) {
    const line = typeof r.position.line === 'number' ? r.position.line : 0;
    // Positions are only valid when line > 0 (govulncheck protocol).
    if (line > 0) {
      frame.position = { line };
      const filename = str(r.position.filename);
      if (filename) frame.position.filename = filename;
      if (typeof r.position.column === 'number') frame.position.column = r.position.column;
    }
  }
  return frame;
}

/** "pkg.Func" / "pkg.(*Recv).Method" in govulncheck's own text style. */
export function frameSymbol(f: GovulncheckFrame): string {
  const pkg = f.package ?? f.module;
  if (!f.function) return pkg;
  if (f.receiver) return `${pkg}.${f.receiver.startsWith('*') ? `(${f.receiver})` : f.receiver}.${f.function}`;
  return `${pkg}.${f.function}`;
}

export interface GovulncheckAnalyzerOptions {
  runner: CommandRunner;
  /** Binary name or absolute path. Default "govulncheck". */
  bin?: string;
  timeoutMs?: number;
  /** Extra environment (e.g. GOFLAGS, GOTOOLCHAIN). Never put secrets here; they would be part of the command line audit. */
  env?: Record<string, string>;
}

const STDLIB_NAMES = new Set(['stdlib', 'go', 'golang', 'std', 'toolchain']);

function normalizeModule(name: string): string {
  return STDLIB_NAMES.has(name.toLowerCase()) ? 'stdlib' : name;
}

/**
 * Go reachability via `govulncheck -json ./...` (symbol scan level).
 *
 * - A finding whose trace[0] names a function => the vulnerable symbol is called => `affected`,
 *   evidence = the call path (entry point -> ... -> vulnerable symbol).
 * - Findings only at package level => imported but never called => `not_affected`,
 *   justification `vulnerable_code_not_in_execute_path`.
 * - Findings only at module level => module required but the vulnerable package is never
 *   imported, so it is not compiled in => `not_affected`, justification `vulnerable_code_not_present`.
 * - Anything else (tool error, advisory unknown to the Go vuln DB, non-symbol scan, no finding
 *   for this module) => null (inconclusive).
 */
export class GovulncheckAnalyzer implements ReachabilityAnalyzer {
  readonly key = 'govulncheck' as const;
  private readonly bin: string;

  constructor(private readonly opts: GovulncheckAnalyzerOptions) {
    this.bin = opts.bin ?? 'govulncheck';
  }

  supports(req: ReachabilityRequest): boolean {
    return isGoAsset(req.finding.asset) && !!req.checkoutPath;
  }

  async analyze(req: ReachabilityRequest): Promise<Verdict | null> {
    const log = req.ctx.logger.child({ analyzer: this.key, finding_id: req.finding.id });
    if (!this.supports(req) || !req.checkoutPath) return null;

    const cmd: Parameters<CommandRunner['run']>[0] = { bin: this.bin, args: ['-json', './...'], cwd: req.checkoutPath };
    if (this.opts.timeoutMs !== undefined) cmd.timeoutMs = this.opts.timeoutMs;
    if (this.opts.env) cmd.env = this.opts.env;
    const res = await this.opts.runner.run(cmd);
    // With -json govulncheck exits 0 whether or not vulnerabilities are found; anything else is a
    // tool/build failure. stderr is not logged: it can quote source lines from compile errors.
    if (res.exitCode !== 0) {
      log.warn('govulncheck failed; inconclusive', { exit_code: res.exitCode });
      return null;
    }

    let report: GovulncheckReport;
    try {
      report = parseGovulncheckOutput(res.stdout);
    } catch (err) {
      log.warn('govulncheck output unparseable; inconclusive', { error: (err as Error).name });
      return null;
    }
    const verdict = decideGovulncheck(report, req, sha256Hex(res.stdout));
    log.info('govulncheck analyzed', { verdict: verdict?.verdict ?? 'inconclusive', findings: report.findings.length });
    return verdict;
  }
}

/** Pure decision step, exported for tests and for replaying recorded output. */
export function decideGovulncheck(report: GovulncheckReport, req: ReachabilityRequest, outputHash: string): Verdict | null {
  const wanted = advisoryIdSet(req);
  const osvIds = [...report.osvIds.entries()]
    .filter(([, ids]) => [...ids].some((id) => wanted.has(id)))
    .map(([id]) => id);
  // A finding may reference an OSV id directly (e.g. advisory canonical id is the GO- id).
  for (const f of report.findings) if (wanted.has(f.osv.toUpperCase()) && !osvIds.includes(f.osv)) osvIds.push(f.osv);
  if (osvIds.length === 0) return null;

  const assetModule = normalizeModule(req.finding.asset.name);
  const relevant = report.findings.filter((f) => osvIds.includes(f.osv) && normalizeModule(f.trace[0]!.module) === assetModule);
  if (relevant.length === 0) return null;

  const base = {
    confidence: 1,
    source: 'deterministic' as const,
    analyzer: 'govulncheck',
    inputHash: analyzerInputHash('govulncheck', req, { osvIds: [...osvIds].sort(), toolOutputSha256: outputHash }),
  };

  const called = relevant.filter((f) => f.trace[0]!.function);
  if (called.length > 0) {
    return { ...base, verdict: 'affected', evidence: dedupeSort(called.map((f) => callPathEvidence(f, req.checkoutPath))) };
  }

  // Imported-not-called is only provable from a symbol-level scan (the default).
  const scanLevel = report.scanLevel ?? 'symbol';
  if (scanLevel !== 'symbol' || (report.scanMode !== undefined && report.scanMode !== 'source')) return null;

  const imported = relevant.filter((f) => f.trace[0]!.package);
  if (imported.length > 0) {
    const pkgs = [...new Set(imported.map((f) => f.trace[0]!.package!))].sort();
    return {
      ...base,
      verdict: 'not_affected',
      justification: 'vulnerable_code_not_in_execute_path',
      evidence: [{ kind: 'symbol_absent', detail: `govulncheck: ${[...osvIds].sort().join(', ')} - package ${pkgs.join(', ')} is imported but no vulnerable symbol is called` }],
    };
  }
  return {
    ...base,
    verdict: 'not_affected',
    justification: 'vulnerable_code_not_present',
    evidence: [{ kind: 'symbol_absent', detail: `govulncheck: ${[...osvIds].sort().join(', ')} - module ${assetModule} is required but the vulnerable package is never imported` }],
  };
}

function callPathEvidence(f: GovulncheckFinding, checkoutPath: string | undefined): Evidence {
  // Render entry point first, vulnerable symbol last.
  const path = [...f.trace].reverse().map(frameSymbol).join(' -> ');
  const entry = f.trace[f.trace.length - 1]!;
  const ev: Evidence = { kind: 'call_path', detail: `${f.osv}: ${path}` };
  const file = entry.position?.filename ? relativize(entry.position.filename, checkoutPath) : undefined;
  if (file) ev.file = file;
  if (file && entry.position?.line) ev.line = entry.position.line;
  return ev;
}

/** Positions are module-relative; strip a checkout prefix if a tool version reports absolute paths. */
function relativize(filename: string, checkoutPath: string | undefined): string | undefined {
  const f = filename.replace(/\\/g, '/');
  if (checkoutPath) {
    const root = checkoutPath.replace(/\\/g, '/').replace(/\/+$/, '') + '/';
    if (f.startsWith(root)) return f.slice(root.length);
  }
  // Never surface absolute paths outside the checkout (module cache, home dirs).
  return f.startsWith('/') || /^[A-Za-z]:\//.test(f) ? undefined : f;
}

export function dedupeSort(evidence: Evidence[]): Evidence[] {
  const seen = new Map<string, Evidence>();
  for (const e of evidence) seen.set(`${e.kind}\u0000${e.file ?? ''}\u0000${e.line ?? 0}\u0000${e.detail}`, e);
  return [...seen.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, e]) => e);
}
