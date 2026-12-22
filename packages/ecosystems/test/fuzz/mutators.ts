/**
 * Mutation operators for manifest/lockfile text. Every operator is a pure function of (rng, input), so a case is
 * reproducible from its seed. The set follows the WP-67 brief: truncation, byte flips, invalid UTF-8, BOM, CRLF,
 * duplicated/missing keys (lines), deep nesting, 10^5 entries, huge strings, path traversal values and NUL bytes,
 * plus token splicing to reach the parsers' less travelled branches.
 */
import type { Rng } from './prng.js';

export interface Mutator {
  name: string;
  /** Produces inputs far larger than the seed (10^5 entries, 1 MB strings, 10^5 nesting levels). */
  heavy?: boolean;
  apply(rng: Rng, s: string): string;
}

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: false });

/** Values a hostile repository can put wherever a reader expects a path, URL or version. */
export const TRAVERSAL_VALUES: readonly string[] = [
  '../../etc/passwd', '../../../../../../etc/passwd', '/etc/passwd', '..\\..\\windows\\win.ini', 'C:\\Windows\\win.ini',
  'file:../../etc', 'link:../../..', 'workspace:../../..', 'portal:/etc', '../', '..', '/', '~/.ssh/id_rsa',
  'packages/../../../etc', './../../etc/shadow', '%2e%2e/%2e%2e/etc/passwd', '\\\\server\\share', '/proc/self/environ',
];

/** Tokens spliced into the text to hit structural edge cases in every format we read. */
const TOKENS: readonly string[] = [
  '{', '}', '[', ']', '(', ')', '"', "'", ',', ':', '=', '=>', '#', '\\', '\n', '\r', '\t', ' ', '-', '--', '%{', '#{',
  '[[', ']]', '{{', '"""', "'''", '<', '>', '</', '<!--', '<![CDATA[', '&amp;', '&#0;', '\u0000', '\uFEFF', '\uD800', '\uDFFF',
  '__proto__', 'constructor', 'prototype', 'toString', 'hasOwnProperty', 'null', 'true', 'false', 'nil', 'undefined', 'NaN',
  '-1', '0', '1e400', '9007199254740993', '-0', '0x1F', '1.2.3', 'v1.0.0', '*', '^', '~>', '>=', '||', '@', '!', '?', '&', '*anchor', '&anchor',
  '<<: *anchor', '!!binary', '---', '...', '|', '>-', 'specs:', '  specs:', 'GEM', 'PATH', 'GIT', 'DEPENDENCIES', '[[package]]', '[package]',
  'packages:', 'dependencies:', '"packages": [', '"dependencies": {', 'version = ', 'name = ', ':hex', ':git', 'require',
];

const lineSplit = (s: string) => s.split('\n');

/**
 * Lines the many-entries mutator writes: 10^5 for local runs (FUZZ_ITERATIONS set), 10^4 in CI, where a 10^5 copy of a
 * long lockfile line is a 25 MB case; FUZZ_ENTRIES overrides. The owned readers' 10^5-entry worst cases are in
 * generators.ts.
 */
const ENTRIES = Number(process.env.FUZZ_ENTRIES) || (process.env.FUZZ_ITERATIONS !== undefined ? 100_000 : 10_000);

/** A random position, biased towards line starts so line-oriented formats see structurally interesting edits. */
function position(rng: Rng, s: string): number {
  if (s.length === 0) return 0;
  if (rng.bool(0.5)) return rng.int(s.length + 1);
  const nl: number[] = [0];
  for (let i = s.indexOf('\n'); i >= 0 && nl.length < 4096; i = s.indexOf('\n', i + 1)) nl.push(i + 1);
  return rng.pick(nl);
}

function insertAt(s: string, at: number, x: string): string {
  return s.slice(0, at) + x + s.slice(at);
}

/** Spans of quoted strings / bare values that look like they could hold a path or version. */
function valueSpans(s: string, max = 2048): [number, number][] {
  const out: [number, number][] = [];
  const re = /"([^"\n\\]{0,200})"|'([^'\n\\]{0,200})'|(?<=[:=]\s?)([^\s,{}[\]"'#][^\s,{}[\]"'#]{0,200})/g;
  for (let m = re.exec(s); m && out.length < max; m = re.exec(s)) {
    const quoted = m[1] !== undefined || m[2] !== undefined;
    out.push(quoted ? [m.index + 1, m.index + m[0].length - 1] : [m.index, m.index + m[0].length]);
  }
  return out;
}

export const MUTATORS: readonly Mutator[] = [
  { name: 'truncate', apply: (rng, s) => s.slice(0, rng.int(s.length + 1)) },
  {
    name: 'byte-flip',
    apply: (rng, s) => {
      const b = enc.encode(s);
      if (b.length === 0) return s;
      for (let n = 1 + rng.int(8); n > 0; n--) {
        const i = rng.int(b.length);
        b[i] = b[i]! ^ (1 << rng.int(8));
      }
      return dec.decode(b);
    },
  },
  {
    name: 'invalid-utf8',
    // What a JS string becomes when invalid bytes are decoded (U+FFFD) or a surrogate pair is cut in half.
    apply: (rng, s) => insertAt(s, position(rng, s), rng.pick(['\uFFFD', '\uD800', '\uDC00', '\uD83D', dec.decode(new Uint8Array([0xc3])), dec.decode(new Uint8Array([0xff, 0xfe, 0xed, 0xa0, 0x80]))])),
  },
  { name: 'bom', apply: (rng, s) => (rng.bool(0.8) ? `\uFEFF${s}` : insertAt(s, position(rng, s), '\uFEFF')) },
  { name: 'crlf', apply: (rng, s) => (rng.bool(0.7) ? s.replace(/\r?\n/g, '\r\n') : s.replace(/\r?\n/g, '\r')) },
  {
    name: 'duplicate-lines',
    apply: (rng, s) => {
      const ls = lineSplit(s);
      const at = rng.int(ls.length);
      const len = 1 + rng.int(Math.min(12, ls.length - at));
      const block = ls.slice(at, at + len);
      const times = 1 + rng.int(3);
      ls.splice(at + len, 0, ...Array.from({ length: times }, () => block).flat());
      return ls.join('\n');
    },
  },
  {
    name: 'delete-lines',
    apply: (rng, s) => {
      const ls = lineSplit(s);
      const at = rng.int(ls.length);
      ls.splice(at, 1 + rng.int(Math.min(8, ls.length - at)));
      return ls.join('\n');
    },
  },
  {
    name: 'swap-lines',
    apply: (rng, s) => {
      const ls = lineSplit(s);
      if (ls.length < 2) return s;
      const a = rng.int(ls.length), b = rng.int(ls.length);
      [ls[a], ls[b]] = [ls[b]!, ls[a]!];
      return ls.join('\n');
    },
  },
  {
    name: 'deep-nesting',
    heavy: true,
    apply: (rng, s) => {
      const depth = rng.pick([1_000, 20_000, 100_000]);
      const kind = rng.int(5);
      const at = position(rng, s);
      if (kind === 4) {
        // Indentation nesting for YAML / TOML / Gemfile.lock style formats.
        const lines = Array.from({ length: Math.min(depth, 5_000) }, (_, i) => `${' '.repeat(i * 2)}k${i}:`).join('\n');
        return insertAt(s, at, `\n${lines}\n`);
      }
      const [o, c] = ([['[', ']'], ['{', '}'], ['(', ')'], ['%{', '}']] as const)[kind]!;
      return insertAt(s, at, o.repeat(depth) + (rng.bool() ? c.repeat(depth) : ''));
    },
  },
  {
    name: 'many-entries',
    heavy: true,
    apply: (rng, s) => {
      const ls = lineSplit(s);
      const at = rng.int(ls.length);
      const block = ls.slice(at, at + 1 + rng.int(Math.min(10, ls.length - at)));
      const times = Math.max(1, Math.floor(ENTRIES / Math.max(1, block.length)));
      ls.splice(at, 0, ...Array.from({ length: times }, (_, i) => block.map((l) => l.replace(/\d+/, (d) => String(Number(d) + i)))).flat());
      return ls.join('\n');
    },
  },
  {
    name: 'huge-string',
    heavy: true,
    apply: (rng, s) => {
      const big = rng.pick(['A', 'a.', ' ', '\\', '\\"', '-', '0', '(', '#', '/', 'é'] as const).repeat(rng.pick([100_000, 1_000_000]));
      const spans = valueSpans(s);
      if (spans.length && rng.bool(0.7)) {
        const [a, b] = rng.pick(spans);
        return s.slice(0, a) + big + s.slice(b);
      }
      return insertAt(s, position(rng, s), big);
    },
  },
  {
    name: 'path-traversal',
    apply: (rng, s) => {
      const spans = valueSpans(s);
      if (!spans.length) return insertAt(s, position(rng, s), rng.pick(TRAVERSAL_VALUES));
      let out = s;
      // Replace from the end so earlier spans stay valid.
      const chosen = [...new Set(Array.from({ length: 1 + rng.int(4) }, () => rng.int(spans.length)))].sort((a, b) => b - a);
      for (const i of chosen) {
        const [a, b] = spans[i]!;
        out = out.slice(0, a) + rng.pick(TRAVERSAL_VALUES) + out.slice(b);
      }
      return out;
    },
  },
  {
    name: 'nul',
    apply: (rng, s) => {
      let out = s;
      for (let n = 1 + rng.int(4); n > 0; n--) out = insertAt(out, position(rng, out), '\u0000'.repeat(1 + rng.int(3)));
      return out;
    },
  },
  {
    name: 'token-splice',
    apply: (rng, s) => {
      let out = s;
      for (let n = 1 + rng.int(4); n > 0; n--) {
        const at = position(rng, out);
        out = rng.bool(0.5) ? insertAt(out, at, rng.pick(TOKENS)) : out.slice(0, at) + rng.pick(TOKENS) + out.slice(at + 1 + rng.int(6));
      }
      return out;
    },
  },
  {
    name: 'chunk-copy',
    apply: (rng, s) => {
      if (!s) return s;
      const a = rng.int(s.length);
      const chunk = s.slice(a, a + 1 + rng.int(256));
      return insertAt(s, rng.int(s.length + 1), chunk);
    },
  },
];

export const LIGHT_MUTATORS = MUTATORS.filter((m) => !m.heavy);
export const HEAVY_MUTATORS = MUTATORS.filter((m) => m.heavy);

/** 1-3 stacked mutations; heavy ones with probability `heavyRate`. Returns the input and the operator names. */
export function mutate(rng: Rng, seed: string, heavyRate: number): { input: string; ops: string[] } {
  let input = seed;
  const ops: string[] = [];
  const n = 1 + rng.int(3);
  for (let i = 0; i < n; i++) {
    const m = i === 0 && rng.bool(heavyRate) ? rng.pick(HEAVY_MUTATORS) : rng.pick(LIGHT_MUTATORS);
    input = m.apply(rng, input);
    ops.push(m.name);
  }
  return { input, ops };
}
