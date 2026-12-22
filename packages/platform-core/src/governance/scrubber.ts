import type { LogScrubber } from '@cvecatcher/contracts';
import { BasicLogScrubber } from '@cvecatcher/contracts/fakes';

export interface ProductionLogScrubberOptions {
  /** Strings longer than this are truncated after scrubbing. Default 4096. */
  maxStringLength?: number;
  /** Nesting deeper than this is replaced with a marker. Default 12. */
  maxDepth?: number;
  /** At most this many keys/items per object/array are kept. Default 200. */
  maxEntries?: number;
  /** Minimum length of a token checked for high entropy. Default 24. */
  entropyMinLength?: number;
  /** Shannon entropy (bits/char) at or above which a long token is redacted. Default 3.5. */
  entropyThreshold?: number;
}

const REDACTED = '[REDACTED]';

/**
 * Field names whose values are always dropped, compared after lowercasing and removing
 * everything except [a-z0-9] (so `api_key`, `API-Key` and `apiKey` all match `apikey`).
 * Superset of BasicLogScrubber.BLOCKED_KEYS.
 */
const BLOCKED_KEYS = new Set([
  'password', 'passwd', 'pwd', 'passphrase', 'secret', 'token', 'authorization', 'auth', 'apikey', 'cookie',
  'setcookie', 'code', 'snippet', 'content', 'email', 'accesstoken', 'refreshtoken', 'idtoken', 'sessiontoken',
  'clientsecret', 'privatekey', 'credential', 'credentials', 'sessionid', 'signature', 'xapikey',
  'xauthtoken', 'proxyauthorization', 'sourcecode', 'body', 'diff', 'patch', 'prompt', 'phone',
  'phonenumber', 'emailaddress', 'webhookurl', 'dsn', 'connectionstring', 'externalid', 'secretaccesskey',
]);
/** Suffixes that make a key sensitive, e.g. `githubToken`, `slackBotToken`, `userEmail`, `dbPassword`. */
const BLOCKED_SUFFIXES = ['token', 'secret', 'password', 'apikey', 'privatekey', 'email', 'credential', 'credentials', 'sourcecode', 'snippet', 'content', 'cookie'];

function isBlockedKey(key: string): boolean {
  if (BasicLogScrubber.BLOCKED_KEYS.test(key)) return true;
  const k = key.toLowerCase().replace(/[^a-z0-9]/g, '');
  if (!k) return false;
  return BLOCKED_KEYS.has(k) || BLOCKED_SUFFIXES.some((s) => k.endsWith(s));
}

/**
 * Value patterns, applied in order. Every BasicLogScrubber pattern is included (after the more
 * specific ones, so e.g. URL credentials are not half-matched as an email first).
 */
const PATTERNS: [RegExp, string][] = [
  // PEM private keys (RSA, EC, OPENSSH, ENCRYPTED, PKCS#8...), including a truncated block with no END line.
  [/-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)/g, '[REDACTED:private-key]'],
  // JWT / JWS / JWE compact serialization.
  [/eyJ[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}(?:\.[A-Za-z0-9_-]*){1,3}/g, '[REDACTED:jwt]'],
  // URLs with embedded credentials: scheme://user:pass@host or scheme://token@host
  [/\b([a-z][a-z0-9+.-]{1,30}:\/\/)[^\s/?#@'"<>]+@/gi, '$1[REDACTED:credentials]@'],
  // Secrets in query strings.
  [/([?&#;](?:access_token|refresh_token|id_token|token|api[_-]?key|apikey|key|sig|signature|password|passwd|secret|client_secret|code|auth|x-amz-signature|x-amz-credential|x-amz-security-token)=)[^&\s#'"]+/gi, '$1[REDACTED]'],
  // Authorization header values, in any textual form ("Authorization: Basic xyz", authorization="...").
  [/\b((?:proxy-)?authorization["']?\s*[:=]\s*["']?)(?:[A-Za-z][A-Za-z0-9-]*\s+)?[^\s"',;]+/gi, '$1[REDACTED:authorization]'],
  // Bearer credentials anywhere; other schemes only when the value looks like a credential (has a digit/symbol),
  // so prose such as "Basic authentication required" survives.
  [/\b(Bearer)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [REDACTED:bearer]'],
  [/\b(Token|Basic|Digest|Negotiate)\s+(?=[A-Za-z0-9._~+/=-]*[0-9._~+/=-])[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [REDACTED:bearer]'],
  // key=value / key: value for obvious secret names in free text.
  [/\b((?:password|passwd|pwd|passphrase|secret|client_secret|api[_-]?key|private[_-]?key|access[_-]?key[_-]?secret|secret[_-]?access[_-]?key)["']?\s*[:=]\s*["']?)[^\s"',;&]+/gi, '$1[REDACTED]'],
  // Vendor token formats.
  [/(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}/g, '[REDACTED:aws-key]'],
  [/github_pat_[A-Za-z0-9_]{22,}/g, '[REDACTED:github-token]'],
  [/hooks\.slack\.com\/(?:services|workflows|triggers)\/[A-Za-z0-9/_-]+/g, 'hooks.slack.com/[REDACTED:slack-webhook]'],
  [/AIza[0-9A-Za-z_-]{35}/g, '[REDACTED:google-key]'],
  [/(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{10,}/g, '[REDACTED:stripe-key]'],
  [/npm_[A-Za-z0-9]{36}/g, '[REDACTED:npm-token]'],
  [/glpat-[A-Za-z0-9_-]{20,}/g, '[REDACTED:gitlab-token]'],
  [/sk-[A-Za-z0-9_-]{20,}/g, '[REDACTED:api-key]'],
  ...BasicLogScrubber.PATTERNS,
];

/** A short lowercase prefix followed by hex/UUID: hashes, commit SHAs, finding ids, ref ids. Not secrets. */
const HEX_ID = /^(?:[a-z]{1,10}[_:-])?[0-9a-f]+(?:-[0-9a-f]+)*$/i;
/** A "wordy" path segment: lowercase/camelCase words, numbers, hex ids. Random base64 has capitals mid-segment. */
const PATH_SEGMENT = /^(?:[A-Za-z]?[a-z0-9._-]*|[0-9a-f-]+)$/;
const TOKEN = /[A-Za-z0-9+/=_-]+/g;

function shannon(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/**
 * Production log scrubber. At least as strict as BasicLogScrubber, plus JWTs, PEM private
 * keys, URL credentials, Authorization/Bearer values, vendor tokens and long high-entropy strings.
 * Handles cycles, deep nesting, Errors, Maps/Sets, binary data and hostile objects. Never throws.
 */
export class ProductionLogScrubber implements LogScrubber {
  private readonly maxStringLength: number;
  private readonly maxDepth: number;
  private readonly maxEntries: number;
  private readonly entropyMinLength: number;
  private readonly entropyThreshold: number;

  constructor(opts: ProductionLogScrubberOptions = {}) {
    this.maxStringLength = opts.maxStringLength ?? 4096;
    this.maxDepth = opts.maxDepth ?? 12;
    this.maxEntries = opts.maxEntries ?? 200;
    this.entropyMinLength = opts.entropyMinLength ?? 24;
    this.entropyThreshold = opts.entropyThreshold ?? 3.5;
  }

  scrub(fields: Record<string, unknown>): Record<string, unknown> {
    try {
      const out = this.walk(fields, 0, new WeakSet());
      if (out && typeof out === 'object' && !Array.isArray(out)) return out as Record<string, unknown>;
      return { value: out };
    } catch {
      return { scrub_error: '[REDACTED:unscrubbable]' };
    }
  }

  /** Scrubs a single string (also used for keys). Never throws. */
  scrubString(input: string): string {
    try {
      // Bound the work first (some patterns are quadratic on pathological input), keeping a margin so
      // that a secret cut by this pre-truncation falls inside the part removed by the final truncation.
      const max = this.maxStringLength;
      let s = input.length > max + 512 ? input.slice(0, max + 512) : input;
      for (const [re, replacement] of PATTERNS) {
        re.lastIndex = 0;
        s = s.replace(re, replacement);
      }
      s = s.replace(TOKEN, (tok) => (this.isHighEntropy(tok) ? '[REDACTED:high-entropy]' : tok));
      if (input.length > max || s.length > max) s = `${s.slice(0, max)}...[TRUNCATED]`;
      return s;
    } catch {
      return '[REDACTED:unscrubbable]';
    }
  }

  private isHighEntropy(tok: string): boolean {
    if (tok.length < this.entropyMinLength) return false;
    // Paths ("repos/acme/widget/pulls/12") made of ordinary segments are not secrets.
    if (tok.includes('/')) {
      const segs = tok.split('/');
      if (segs.every((seg) => PATH_SEGMENT.test(seg))) return false;
      if (segs.some((seg) => this.isHighEntropy(seg))) return true;
    }
    if (HEX_ID.test(tok)) return false;
    if (!/[0-9]/.test(tok) || !/[A-Za-z]/.test(tok)) return false;
    return shannon(tok) >= this.entropyThreshold;
  }

  private walk(v: unknown, depth: number, seen: WeakSet<object>): unknown {
    switch (typeof v) {
      case 'string': return this.scrubString(v);
      case 'number': case 'boolean': case 'undefined': return v;
      case 'bigint': return v.toString();
      case 'symbol': return '[Symbol]';
      case 'function': return '[Function]';
    }
    if (v === null) return null;
    const obj = v as object;
    if (seen.has(obj)) return '[Circular]';
    if (depth >= this.maxDepth) return '[MaxDepth]';
    seen.add(obj);
    try {
      if (obj instanceof Date) return Number.isNaN(obj.getTime()) ? 'Invalid Date' : obj.toISOString();
      if (obj instanceof Uint8Array || obj instanceof ArrayBuffer || ArrayBuffer.isView(obj)) {
        return `[Binary ${(obj as ArrayBuffer).byteLength} bytes]`;
      }
      if (obj instanceof Error) {
        // Stack traces can carry paths and source snippets: keep name + scrubbed message only.
        const out: Record<string, unknown> = { name: this.scrubString(String(obj.name)), message: this.scrubString(String(obj.message)) };
        const code = (obj as { code?: unknown }).code;
        if (typeof code === 'string' || typeof code === 'number') out.errorCode = this.walk(code, depth + 1, seen);
        if ('cause' in obj && obj.cause !== undefined) out.cause = this.walk(obj.cause, depth + 1, seen);
        return out;
      }
      if (Array.isArray(obj)) return this.walkList(obj, depth, seen);
      if (obj instanceof Set) return this.walkList([...obj], depth, seen);
      if (obj instanceof Map) return this.walkEntries([...obj.entries()].map(([k, x]) => [String(k), x]), depth, seen);
      return this.walkEntries(Object.entries(obj), depth, seen);
    } catch {
      return '[REDACTED:unscrubbable]';
    } finally {
      seen.delete(obj);
    }
  }

  private walkList(list: unknown[], depth: number, seen: WeakSet<object>): unknown[] {
    const out = list.slice(0, this.maxEntries).map((x) => this.walk(x, depth + 1, seen));
    if (list.length > this.maxEntries) out.push(`[${list.length - this.maxEntries} more items]`);
    return out;
  }

  private walkEntries(entries: [string, unknown][], depth: number, seen: WeakSet<object>): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [k, x] of entries.slice(0, this.maxEntries)) {
      const key = this.scrubString(k);
      // Keys stay intact (they are schema, not data) unless they themselves contain a secret.
      out[key] = isBlockedKey(k) ? REDACTED : this.walk(x, depth + 1, seen);
    }
    if (entries.length > this.maxEntries) out['[truncated]'] = `${entries.length - this.maxEntries} more keys`;
    return out;
  }
}
