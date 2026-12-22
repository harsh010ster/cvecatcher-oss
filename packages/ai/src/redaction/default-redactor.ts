import type { CommandRunner, Logger, RedactedBundle, RedactionResult, Redactor, SnippetBundle } from '@cvecatcher/contracts';
import { Gitleaks } from './gitleaks.js';
import { applyRules, builtinRules, DEFAULT_ENTROPY, placeholder, type EntropyOptions, type RedactionKind, type RedactionRule } from './rules.js';

/**
 * - `auto`: use gitleaks if `gitleaks version` succeeds, else built-in rules only.
 * - `required`: refuse (ok:false) when gitleaks is unavailable.
 * - `off`: built-in rules only.
 */
export type GitleaksMode = 'auto' | 'required' | 'off';

export interface DefaultRedactorOptions {
  /** Needed for gitleaks. Without it, gitleaks mode is forced to `off` (or every call fails in `required`). */
  commandRunner?: CommandRunner;
  gitleaks?: GitleaksMode;
  gitleaksBin?: string;
  /** `false` disables the high-entropy rule (not recommended). */
  entropy?: EntropyOptions | false;
  /** Above this many redactions in one file/notes block the content is probably not code: refuse. */
  maxRedactionsPerBlock?: number;
  /** Extra rules appended after the built-ins (deployment-specific token formats). */
  extraRules?: RedactionRule[];
  logger?: Logger;
}

const KIND_ORDER: RedactionKind[] = ['secret', 'token', 'email', 'pii', 'other'];

const refuse = (reason: string): RedactionResult => ({ ok: false, reason });

/**
 * The pre-AI filter: gitleaks (when available) + built-in rules (contracts BasicLogScrubber patterns,
 * private keys, JWTs, bearer/URL credentials, secret assignments, emails, phone numbers, IPv4) + a
 * high-entropy rule. Fails closed: when anything is uncertain it returns ok:false instead of a
 * partially redacted bundle, and the caller routes the finding to NEEDS_HUMAN.
 */
export class DefaultRedactor implements Redactor {
  private readonly rules: RedactionRule[];
  private readonly gitleaks: Gitleaks | null;
  private readonly mode: GitleaksMode;
  private readonly maxRedactionsPerBlock: number;
  private readonly logger: Logger | undefined;

  constructor(opts: DefaultRedactorOptions = {}) {
    this.rules = [...builtinRules(opts.entropy === undefined ? DEFAULT_ENTROPY : opts.entropy), ...(opts.extraRules ?? [])];
    this.mode = opts.gitleaks ?? (opts.commandRunner ? 'auto' : 'off');
    this.gitleaks = opts.commandRunner && this.mode !== 'off' ? new Gitleaks(opts.commandRunner, { bin: opts.gitleaksBin }) : null;
    this.maxRedactionsPerBlock = opts.maxRedactionsPerBlock ?? 50;
    this.logger = opts.logger;
  }

  async redact(bundle: SnippetBundle, limits: { maxFiles: number; maxBytes: number }): Promise<RedactionResult> {
    const limitProblem = checkLimits(bundle, limits);
    if (limitProblem) return this.fail(limitProblem);

    const useGitleaks = await this.gitleaksEnabled();
    if (useGitleaks === null) return this.fail('gitleaks required but unavailable');

    const counts = new Map<RedactionKind, number>();
    const files: SnippetBundle['files'] = [];
    for (const f of bundle.files) {
      const content = await this.redactBlock(f.content, useGitleaks, counts);
      if (!content.ok) return this.fail(content.reason);
      const path = await this.redactBlock(f.path, false, counts);
      if (!path.ok) return this.fail(path.reason);
      files.push({ path: path.text, content: content.text, startLine: f.startLine });
    }
    const notes: string[] = [];
    for (const n of bundle.notes) {
      const r = await this.redactBlock(n, useGitleaks, counts);
      if (!r.ok) return this.fail(r.reason);
      notes.push(r.text);
    }

    const redactions = KIND_ORDER.filter((k) => (counts.get(k) ?? 0) > 0).map((kind) => ({ kind, count: counts.get(kind)! }));
    const out: RedactedBundle = { files, notes, redactions, __redacted: true };
    this.logger?.debug('redactor: ok', { files: files.length, redactions });
    return { ok: true, bundle: out };
  }

  /** true/false = use gitleaks or not; null = required but unavailable. */
  private async gitleaksEnabled(): Promise<boolean | null> {
    if (this.mode === 'off') return false;
    const available = this.gitleaks ? await this.gitleaks.available() : false;
    if (available) return true;
    return this.mode === 'required' ? null : false;
  }

  private async redactBlock(
    text: string,
    useGitleaks: boolean,
    counts: Map<RedactionKind, number>,
  ): Promise<{ ok: true; text: string } | { ok: false; reason: string }> {
    const local = new Map<RedactionKind, number>();
    let out = text;

    if (useGitleaks && this.gitleaks && text.trim() !== '') {
      const scan = await this.gitleaks.scan(text);
      if (!scan.ok) return { ok: false, reason: scan.reason };
      for (const secret of scan.secrets) {
        if (!out.includes(secret)) {
          // Already removed as part of a longer secret: fine. Not in the original at all: we cannot locate it, refuse.
          if (text.includes(secret)) continue;
          return { ok: false, reason: 'gitleaks finding could not be located in content' };
        }
        const parts = out.split(secret);
        local.set('secret', (local.get('secret') ?? 0) + parts.length - 1);
        out = parts.join(placeholder('gitleaks'));
      }
    }

    out = applyRules(out, this.rules, local).text;

    // Fail closed: a second pass must find nothing new (rules are idempotent on their own placeholders).
    const residual = applyRules(out, this.rules, new Map());
    if (residual.counts.size > 0) return { ok: false, reason: 'residual sensitive content after redaction' };

    const total = [...local.values()].reduce((a, b) => a + b, 0);
    if (total > this.maxRedactionsPerBlock) return { ok: false, reason: `too many redactions in one block (${total})` };

    for (const [k, v] of local) counts.set(k, (counts.get(k) ?? 0) + v);
    return { ok: true, text: out };
  }

  private fail(reason: string): RedactionResult {
    this.logger?.warn('redactor: refused bundle', { reason });
    return refuse(reason);
  }
}

function checkLimits(bundle: SnippetBundle, limits: { maxFiles: number; maxBytes: number }): string | null {
  if (!Number.isFinite(limits.maxFiles) || !Number.isFinite(limits.maxBytes) || limits.maxFiles < 0 || limits.maxBytes < 0) {
    return 'invalid limits';
  }
  if (!Array.isArray(bundle.files) || !Array.isArray(bundle.notes)) return 'malformed bundle';
  if (bundle.files.length > limits.maxFiles) return `too many files (${bundle.files.length} > ${limits.maxFiles})`;
  let bytes = 0;
  for (const f of bundle.files) {
    if (typeof f.content !== 'string' || typeof f.path !== 'string') return 'malformed file entry';
    if (f.content.includes('\u0000')) return 'binary content';
    bytes += Buffer.byteLength(f.content, 'utf8') + Buffer.byteLength(f.path, 'utf8');
  }
  for (const n of bundle.notes) {
    if (typeof n !== 'string') return 'malformed note';
    bytes += Buffer.byteLength(n, 'utf8');
  }
  if (bytes > limits.maxBytes) return `bundle too large (${bytes} > ${limits.maxBytes} bytes)`;
  return null;
}
