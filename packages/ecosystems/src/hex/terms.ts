/**
 * A tolerant reader for the subset of Elixir term syntax found in mix.lock and in the `deps` list of mix.exs.
 * It NEVER evaluates code: anything that is not a literal (function calls, `Mix.env() in [...]`, module attributes,
 * sigils) becomes an opaque `expr` node holding its source text. Input is untrusted repository content.
 */

export type Term =
  | { t: 'str'; v: string }
  | { t: 'atom'; v: string }
  | { t: 'num'; v: string }
  | { t: 'list'; items: Term[] }
  | { t: 'tuple'; items: Term[] }
  | { t: 'map'; entries: [Term, Term][] }
  /** Keyword pair inside a list or map (`only: :test`, `"key": value`). */
  | { t: 'kw'; key: string; value: Term }
  | { t: 'expr'; src: string };

export class TermSyntaxError extends Error {
  constructor(message: string, readonly offset: number) {
    super(message);
    this.name = 'TermSyntaxError';
  }
}

type Tok =
  | { k: 'str'; v: string; at: number }
  | { k: 'atom'; v: string; at: number }
  /** `name:` / `"name":` keyword key. */
  | { k: 'key'; v: string; at: number }
  | { k: 'num'; v: string; at: number }
  | { k: 'punct'; v: '{' | '}' | '[' | ']' | '%{' | ',' | '=>' | '(' | ')'; at: number }
  | { k: 'other'; v: string; at: number };

const IDENT = /[A-Za-z_][A-Za-z0-9_]*[?!]?/y;
const ATOM_BARE = /[A-Za-z_][A-Za-z0-9_@]*[?!]?/y;
const NUM = /-?\d[\d_]*(?:\.\d[\d_]*)?(?:[eE][-+]?\d+)?/y;

/**
 * Reads the string whose opening quote is at `i`. `dead` marks positions from which a scan already ran off the end of
 * the input: a later scan reaching one of them fails the same way, so it stops there. Without this a file of 10^5
 * unterminated quotes rescanned the rest of the input per quote (quadratic, WP-67).
 */
function readString(src: string, i: number, dead?: Uint8Array): { v: string; end: number } {
  // i points at the opening quote
  let out = '';
  let j = i + 1;
  const visited: number[] = [];
  while (j < src.length) {
    if (dead) {
      if (dead[j]) break;
      visited.push(j);
    }
    const c = src[j]!;
    if (c === '"') return { v: out, end: j + 1 };
    if (c === '\\') {
      const n = src[j + 1];
      if (n === undefined) break;
      out += n === 'n' ? '\n' : n === 't' ? '\t' : n;
      j += 2;
      continue;
    }
    if (c === '#' && src[j + 1] === '{') {
      // interpolation: keep the raw text, it is never evaluated
      const close = src.indexOf('}', j);
      if (close < 0) break;
      out += src.slice(j, close + 1);
      j = close + 1;
      continue;
    }
    out += c;
    j++;
  }
  if (dead) for (const v of visited) dead[v] = 1;
  throw new TermSyntaxError('unterminated string', i);
}

/** Lists, tuples and maps nested deeper than this are not a lockfile or a deps list (and would overflow the stack). */
export const MAX_TERM_DEPTH = 500;

/** `memo: false` rescans every unterminated string from scratch (the pre-WP-67 behaviour; kept for differential tests). */
export function tokenize(src: string, opts: { memo?: boolean } = {}): Tok[] {
  const toks: Tok[] = [];
  const dead = opts.memo === false ? undefined : new Uint8Array(src.length + 1);
  let i = 0;
  while (i < src.length) {
    const c = src[i]!;
    if (c === ' ' || c === '\t' || c === '\r' || c === '\n') { i++; continue; }
    if (c === '#') { // comment to end of line
      const nl = src.indexOf('\n', i);
      i = nl < 0 ? src.length : nl + 1;
      continue;
    }
    if (c === '"') {
      let s: { v: string; end: number };
      try {
        s = readString(src, i, dead);
      } catch {
        // Unterminated (heredoc or char literal in code we do not care about): skip the quote.
        toks.push({ k: 'other', v: c, at: i });
        i++;
        continue;
      }
      if (src[s.end] === ':' && src[s.end + 1] !== ':' && /\s/.test(src[s.end + 1] ?? ' ')) {
        toks.push({ k: 'key', v: s.v, at: i });
        i = s.end + 1;
      } else {
        toks.push({ k: 'str', v: s.v, at: i });
        i = s.end;
      }
      continue;
    }
    if (c === '%' && src[i + 1] === '{') { toks.push({ k: 'punct', v: '%{', at: i }); i += 2; continue; }
    if (c === '=' && src[i + 1] === '>') { toks.push({ k: 'punct', v: '=>', at: i }); i += 2; continue; }
    if (c === '{' || c === '}' || c === '[' || c === ']' || c === ',' || c === '(' || c === ')') {
      toks.push({ k: 'punct', v: c, at: i });
      i++;
      continue;
    }
    if (c === ':' && src[i + 1] === '"') {
      const s = readString(src, i + 1);
      toks.push({ k: 'atom', v: s.v, at: i });
      i = s.end;
      continue;
    }
    if (c === ':' && src[i + 1] !== ':') {
      ATOM_BARE.lastIndex = i + 1;
      const m = ATOM_BARE.exec(src);
      if (m) { toks.push({ k: 'atom', v: m[0], at: i }); i = ATOM_BARE.lastIndex; continue; }
    }
    NUM.lastIndex = i;
    const num = /[-\d]/.test(c) ? NUM.exec(src) : null;
    if (num && num.index === i && (c !== '-' || /\d/.test(src[i + 1] ?? ''))) {
      toks.push({ k: 'num', v: num[0], at: i });
      i = NUM.lastIndex;
      continue;
    }
    IDENT.lastIndex = i;
    const id = IDENT.exec(src);
    if (id && id.index === i) {
      const end = IDENT.lastIndex;
      if (src[end] === ':' && src[end + 1] !== ':' && /\s/.test(src[end + 1] ?? ' ')) {
        toks.push({ k: 'key', v: id[0], at: i });
        i = end + 1;
      } else if (id[0] === 'true' || id[0] === 'false' || id[0] === 'nil') {
        toks.push({ k: 'atom', v: id[0], at: i });
        i = end;
      } else {
        toks.push({ k: 'other', v: id[0], at: i });
        i = end;
      }
      continue;
    }
    toks.push({ k: 'other', v: c, at: i });
    i++;
  }
  return toks;
}

export class TermParser {
  private pos = 0;
  private depth = 0;
  constructor(private readonly src: string, private readonly toks: Tok[]) {}

  static of(src: string): TermParser {
    return new TermParser(src, tokenize(src));
  }

  get done(): boolean {
    return this.pos >= this.toks.length;
  }

  /** Moves to the first token at or after source offset `offset`. */
  seek(offset: number): void {
    // Binary search: tokens are in source order (a linear scan per seek was quadratic over many seeks, WP-67).
    let lo = 0, hi = this.toks.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this.toks[mid]!.at < offset) lo = mid + 1;
      else hi = mid;
    }
    this.pos = lo;
    this.depth = 0;
  }

  /** Source offset of the current token (the input length at the end). */
  get offset(): number {
    return this.toks[this.pos]?.at ?? this.src.length;
  }

  peek(): Tok | undefined {
    return this.toks[this.pos];
  }

  private isPunct(v: string): boolean {
    const t = this.toks[this.pos];
    return t !== undefined && t.k === 'punct' && t.v === v;
  }

  private expect(v: string): void {
    if (!this.isPunct(v)) throw new TermSyntaxError(`expected "${v}"`, this.toks[this.pos]?.at ?? this.src.length);
    this.pos++;
  }

  /** One element of a list/tuple/map, or a keyword pair. Stops before `,` or a closing bracket. */
  element(): Term {
    const t = this.toks[this.pos];
    if (t?.k === 'key') {
      this.pos++;
      return { t: 'kw', key: t.v, value: this.value() };
    }
    const v = this.value();
    if (this.isPunct('=>')) {
      this.pos++;
      const value = this.value();
      return { t: 'map', entries: [[v, value]] };
    }
    return v;
  }

  /**
   * A value. With `standalone`, a literal is returned even when more code follows it (used to read the list that
   * starts a function body); otherwise a literal followed by an operator is an opaque expression.
   */
  value(standalone = false): Term {
    const start = this.pos;
    const t = this.toks[this.pos];
    if (!t) throw new TermSyntaxError('unexpected end of input', this.src.length);
    let base: Term | null = null;
    if (t.k === 'str') { this.pos++; base = { t: 'str', v: t.v }; }
    else if (t.k === 'atom') { this.pos++; base = { t: 'atom', v: t.v }; }
    else if (t.k === 'num') { this.pos++; base = { t: 'num', v: t.v }; }
    else if (t.k === 'punct' && t.v === '[') { base = { t: 'list', items: this.seq('[', ']') }; }
    else if (t.k === 'punct' && t.v === '{') { base = { t: 'tuple', items: this.seq('{', '}') }; }
    else if (t.k === 'punct' && t.v === '%{') {
      const items = this.seq('%{', '}');
      const entries: [Term, Term][] = [];
      for (const it of items) {
        if (it.t === 'kw') entries.push([{ t: 'str', v: it.key }, it.value]);
        else if (it.t === 'map') entries.push(...it.entries);
      }
      base = { t: 'map', entries };
    }
    // A literal followed by anything other than a separator is part of a larger expression (`Mix.env() in [...]`).
    if (base && (standalone || this.atSeparator())) return base;
    this.pos = start;
    return this.opaque();
  }

  private atSeparator(): boolean {
    const t = this.toks[this.pos];
    return t === undefined || (t.k === 'punct' && (t.v === ',' || t.v === ']' || t.v === '}' || t.v === ')' || t.v === '=>'));
  }

  /** Consumes an arbitrary expression up to the next separator at depth 0, keeping its source text. */
  private opaque(): Term {
    const startTok = this.toks[this.pos]!;
    let depth = 0;
    let endAt = startTok.at;
    while (this.pos < this.toks.length) {
      const t = this.toks[this.pos]!;
      if (t.k === 'punct') {
        if (t.v === '{' || t.v === '[' || t.v === '%{' || t.v === '(') depth++;
        else if (t.v === '}' || t.v === ']' || t.v === ')') {
          if (depth === 0) break;
          depth--;
        } else if ((t.v === ',' || t.v === '=>') && depth === 0) break;
      }
      this.pos++;
      endAt = this.toks[this.pos]?.at ?? this.src.length;
    }
    return { t: 'expr', src: this.src.slice(startTok.at, endAt).trim() };
  }

  private seq(open: string, close: string): Term[] {
    this.expect(open);
    if (++this.depth > MAX_TERM_DEPTH) throw new TermSyntaxError(`nested deeper than ${MAX_TERM_DEPTH} levels`, this.toks[this.pos - 1]!.at);
    const items: Term[] = [];
    while (!this.isPunct(close)) {
      if (this.done) throw new TermSyntaxError(`unterminated "${open}"`, this.src.length);
      items.push(this.element());
      if (this.isPunct(',')) this.pos++;
      else if (!this.isPunct(close)) throw new TermSyntaxError(`expected "," or "${close}"`, this.toks[this.pos]?.at ?? this.src.length);
    }
    this.pos++;
    this.depth--;
    return items;
  }
}

/** Parses a whole document that is a single term (mix.lock). */
export function parseTerm(src: string): Term {
  const p = TermParser.of(src);
  const v = p.value(true);
  if (!p.done) throw new TermSyntaxError('trailing input after term', p.peek()!.at);
  return v;
}

// ---------------------------------------------------------------- accessors
export const str = (t: Term | undefined): string | undefined => (t?.t === 'str' ? t.v : undefined);
export const atom = (t: Term | undefined): string | undefined => (t?.t === 'atom' ? t.v : undefined);

/** Keyword pairs of a keyword list (non-keyword items are ignored). */
export function keywords(t: Term | undefined): Map<string, Term> {
  const out = new Map<string, Term>();
  if (t?.t !== 'list') return out;
  for (const it of t.items) if (it.t === 'kw' && !out.has(it.key)) out.set(it.key, it.value);
  return out;
}
