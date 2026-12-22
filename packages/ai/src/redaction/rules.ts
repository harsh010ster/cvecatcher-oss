import { BasicLogScrubber } from '@cvecatcher/contracts/fakes';
import type { RedactedBundle } from '@cvecatcher/contracts';

export type RedactionKind = RedactedBundle['redactions'][number]['kind'];

export interface RedactionRule {
  /** Stable id, used in the placeholder: `[REDACTED:<id>]`. */
  id: string;
  kind: RedactionKind;
  /** Must be global (`g`). If `group` is set only that capture group is replaced. */
  pattern: RegExp;
  group?: number;
  /** Returns false to keep a match (e.g. a low-entropy candidate). */
  accept?: (match: string) => boolean;
}

export const placeholder = (id: string): string => `[REDACTED:${id}]`;

/** Maps the contracts BasicLogScrubber replacement label (e.g. `[REDACTED:aws-key]`) to a rule id and kind. */
function fromScrubberPatterns(): RedactionRule[] {
  return BasicLogScrubber.PATTERNS.map(([re, replacement]) => {
    const id = /\[REDACTED:([^\]]+)\]/.exec(replacement)?.[1] ?? 'secret';
    const kind: RedactionKind = id === 'email' ? 'email' : id.endsWith('-token') ? 'token' : 'secret';
    return { id, kind, pattern: new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`) };
  });
}

/** Shannon entropy in bits per character. */
export function shannonEntropy(s: string): number {
  if (!s) return 0;
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export interface EntropyOptions {
  /** Minimum length of a base64/base62-like candidate. */
  minLength: number;
  /** Bits/char threshold for base64-like candidates (max ~6). */
  base64Threshold: number;
  /** Bits/char threshold for hex candidates (max 4). */
  hexThreshold: number;
}

export const DEFAULT_ENTROPY: EntropyOptions = { minLength: 20, base64Threshold: 4.0, hexThreshold: 3.0 };

const looksLikeIdentifier = (s: string) => /^[A-Za-z_]+$/.test(s) || /^[a-z]+(?:[A-Z][a-z]+)+$/.test(s) || /^(?:[a-z]+[_-])+[a-z]+$/i.test(s);

export function entropyRule(opts: EntropyOptions = DEFAULT_ENTROPY): RedactionRule {
  return {
    id: 'high-entropy',
    kind: 'secret',
    pattern: new RegExp(`(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{${opts.minLength},}(?![A-Za-z0-9+/=_-])`, 'g'),
    accept: (m) => {
      if (looksLikeIdentifier(m)) return false;
      if (/^[0-9a-f]+$/i.test(m)) return m.length >= 32 && shannonEntropy(m) >= opts.hexThreshold;
      const hasDigit = /\d/.test(m);
      const hasLetter = /[A-Za-z]/.test(m);
      return hasDigit && hasLetter && shannonEntropy(m) >= opts.base64Threshold;
    },
  };
}

/**
 * Built-in rules in application order. Multi-line / structural secrets first so later, narrower rules
 * don't split them. Order matters for determinism and is part of the redactor's contract.
 */
export function builtinRules(entropy: EntropyOptions | false = DEFAULT_ENTROPY): RedactionRule[] {
  const rules: RedactionRule[] = [
    {
      id: 'private-key',
      kind: 'secret',
      pattern: /-----BEGIN[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----|$)/g,
    },
    { id: 'jwt', kind: 'token', pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
    ...fromScrubberPatterns(),
    { id: 'bearer', kind: 'token', pattern: /\b(?:[Bb]earer|[Bb]asic)\s+([A-Za-z0-9._~+/=-]{12,})/g, group: 1 },
    { id: 'url-credentials', kind: 'secret', pattern: /\b[a-z][a-z0-9+.-]*:\/\/([^\s:/@'"]+:[^\s@/'"]+)@/gi, group: 1 },
    {
      id: 'assignment',
      kind: 'secret',
      pattern: /\b[\w.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|credential)s?\b["']?\s*(?:=|:|=>)\s*["'`]([^"'`\s]{4,})["'`]/gi,
      group: 1,
    },
    { id: 'email', kind: 'email', pattern: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g },
    { id: 'phone', kind: 'pii', pattern: /(?<![\w.+])(?:\+\d{1,3}[ -]?)?\(?\d{2,4}\)?([ -])\d{3,4}\1\d{3,4}(?![\w.])/g },
    { id: 'phone', kind: 'pii', pattern: /(?<![\w.])\+\d{7,15}(?![\w.])/g },
    { id: 'phone', kind: 'pii', pattern: /(?<![\w.])\(\d{3}\) ?\d{3}[ .-]\d{4}(?![\w.])/g },
    {
      id: 'ipv4',
      kind: 'pii',
      pattern: /(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\w-]|\.\d)/g,
    },
  ];
  if (entropy) rules.push(entropyRule(entropy));
  return rules;
}

export interface ApplyResult {
  text: string;
  counts: Map<RedactionKind, number>;
}

/** Applies rules in order. Pure and deterministic. */
export function applyRules(text: string, rules: RedactionRule[], counts: Map<RedactionKind, number> = new Map()): ApplyResult {
  let out = text;
  for (const rule of rules) {
    rule.pattern.lastIndex = 0;
    out = out.replace(rule.pattern, (...args: unknown[]) => {
      const match = args[0] as string;
      const target = rule.group !== undefined ? (args[rule.group] as string | undefined) : match;
      if (target === undefined || target.startsWith('[REDACTED:')) return match;
      if (rule.accept && !rule.accept(target)) return match;
      counts.set(rule.kind, (counts.get(rule.kind) ?? 0) + 1);
      if (rule.group === undefined) return placeholder(rule.id);
      return match.replace(target, placeholder(rule.id));
    });
  }
  return { text: out, counts };
}
