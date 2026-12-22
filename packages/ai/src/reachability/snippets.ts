import type { Advisory, Asset, Ecosystem, SnippetBundle } from '@cvecatcher/contracts';
import type { CheckoutReader } from './checkout.js';

export const SNIPPET_LIMITS = { maxFiles: 5, maxBytes: 20_000 } as const;

const SOURCE_EXT = new Set([
  'js', 'jsx', 'mjs', 'cjs', 'ts', 'tsx', 'mts', 'cts', 'vue', 'svelte', 'py', 'pyi', 'java', 'kt', 'kts', 'scala',
  'groovy', 'go', 'rs', 'cs', 'fs', 'vb', 'rb', 'php',
]);
const CONTEXT_LINES = 8;
const TEST_PATH = /(^|\/)(test|tests|__tests__|spec|specs|testdata|fixtures?)(\/|$)|[._-](test|spec)\.[a-z]+$|_test\.go$|^test_[^/]*\.py$|\/test_[^/]*\.py$/i;

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const utf8Len = (s: string) => new TextEncoder().encode(s).length;

/** A per-line regex that recognises an import of the package in the given ecosystem. */
export function importPattern(ecosystem: Ecosystem | undefined, packageName: string): RegExp {
  const n = escapeRe(packageName);
  switch (ecosystem) {
    case 'npm':
      return new RegExp(`(?:require\\s*\\(|import\\s*\\(|\\bfrom\\s+|\\bimport\\s+)\\s*['"\`]${n}(?:/[^'"\`]*)?['"\`]`);
    case 'pypi': {
      const mod = escapeRe(packageName.toLowerCase().replace(/-/g, '_'));
      return new RegExp(`^\\s*(?:import\\s+(?:[\\w.]+\\s*,\\s*)*${mod}\\b|from\\s+${mod}(?:\\.[\\w.]+)?\\s+import\\b)`);
    }
    case 'maven': {
      const group = escapeRe(packageName.split(':')[0] ?? packageName);
      return new RegExp(`^\\s*import\\s+(?:static\\s+)?${group}\\.`);
    }
    case 'go':
      return new RegExp(`"${n}(?:/[^"]*)?"`);
    case 'cargo': {
      const crate = escapeRe(packageName.replace(/-/g, '_'));
      return new RegExp(`\\buse\\s+${crate}\\b|\\bextern\\s+crate\\s+${crate}\\b|\\b${crate}::`);
    }
    case 'rubygems':
      return new RegExp(`\\brequire\\s*\\(?\\s*['"]${n}(?:/[^'"]*)?['"]`);
    case 'nuget':
      return new RegExp(`^\\s*using\\s+(?:static\\s+)?${n}\\s*[.;]`);
    default:
      return new RegExp(`\\b${n}\\b`);
  }
}

/** Search terms for advisory symbols: the full symbol and its last segment ("JndiLookup.lookup" -> both + "lookup"). */
export function symbolTerms(symbols: readonly string[]): string[] {
  const terms = new Set<string>();
  for (const s of symbols) {
    const t = s.trim();
    if (!t) continue;
    terms.add(t);
    const segs = t.split(/[.#:/]+/).filter(Boolean);
    if (segs.length > 1) for (const seg of segs) if (seg.length >= 3) terms.add(seg);
  }
  return [...terms].sort();
}

/** The affected ranges of `advisory` that concern this asset (all of them if none match explicitly). */
export function vulnerableSymbolsFor(advisory: Advisory, asset: Asset): string[] {
  const mine = advisory.affected.filter((a) =>
    (a.purl && asset.purl && asset.purl.startsWith(a.purl)) || (a.packageName === asset.name && (!a.ecosystem || a.ecosystem === asset.ecosystem)));
  const ranges = mine.length ? mine : advisory.affected;
  return [...new Set(ranges.flatMap((r) => r.vulnerableSymbols ?? []))].sort();
}

interface Candidate {
  path: string;
  lines: string[];
  hits: number[];
  imports: boolean;
  symbols: boolean;
  test: boolean;
}

/**
 * Builds the minimal SnippetBundle for AI reachability: source files in the checkout that import the package or
 * mention a vulnerable symbol, ranked (import + symbol first, non-test before test, then path), at most
 * `maxFiles` files and `maxBytes` UTF-8 bytes in total. Each file contributes the span around its hits.
 * Deterministic for a given checkout.
 */
export async function buildSnippetBundle(input: {
  reader: CheckoutReader;
  checkoutPath: string;
  advisory: Advisory;
  asset: Asset;
  limits?: { maxFiles: number; maxBytes: number };
}): Promise<SnippetBundle> {
  const limits = input.limits ?? SNIPPET_LIMITS;
  const { advisory, asset } = input;
  const symbols = vulnerableSymbolsFor(advisory, asset);
  const terms = symbolTerms(symbols);
  const symRe = terms.length ? new RegExp(`(?<![\\w$])(?:${terms.map(escapeRe).join('|')})(?![\\w$])`) : null;
  const impRe = importPattern(asset.ecosystem, asset.name);

  const candidates: Candidate[] = [];
  for (const path of await input.reader.listFiles(input.checkoutPath)) {
    const ext = path.slice(path.lastIndexOf('.') + 1).toLowerCase();
    if (!SOURCE_EXT.has(ext)) continue;
    const text = await input.reader.readText(input.checkoutPath, path);
    if (text === null) continue;
    const lines = text.split(/\r?\n/);
    const hits: number[] = [];
    let imports = false, sym = false;
    lines.forEach((line, i) => {
      const imp = impRe.test(line), s = symRe?.test(line) ?? false;
      if (imp || s) hits.push(i);
      imports ||= imp; sym ||= s;
    });
    if (hits.length) candidates.push({ path, lines, hits, imports, symbols: sym, test: TEST_PATH.test(path) });
  }

  const rank = (c: Candidate) => (c.imports ? 2 : 0) + (c.symbols ? 1 : 0);
  candidates.sort((a, b) => rank(b) - rank(a) || Number(a.test) - Number(b.test) || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const chosen = candidates.slice(0, limits.maxFiles);

  const files: SnippetBundle['files'] = [];
  let used = 0;
  chosen.forEach((c, idx) => {
    const share = Math.floor((limits.maxBytes - used) / (chosen.length - idx));
    const start = Math.max(0, c.hits[0]! - CONTEXT_LINES);
    const end = Math.min(c.lines.length, c.hits[c.hits.length - 1]! + CONTEXT_LINES + 1);
    const out: string[] = [];
    let bytes = 0;
    for (let i = start; i < end; i++) {
      const add = utf8Len(c.lines[i]!) + (out.length ? 1 : 0);
      if (bytes + add > share) break;
      out.push(c.lines[i]!);
      bytes += add;
    }
    if (!out.length) return;
    files.push({ path: c.path, startLine: start + 1, content: out.join('\n') });
    used += bytes;
  });

  const notes = [
    `advisory: ${advisory.id}${advisory.aliases.length ? ` (${[...advisory.aliases].sort().join(', ')})` : ''}`,
    `summary: ${advisory.summary.slice(0, 500)}`,
    `package: ${asset.ecosystem ?? 'unknown'} ${asset.name}@${asset.version} (${asset.location.direct ? 'direct' : 'transitive'} dependency)`,
    `vulnerable symbols: ${symbols.length ? symbols.join(', ') : 'none named by the advisory'}`,
    `files: ${files.length} of ${candidates.length} matching source files (import or symbol reference)`,
  ];
  return { files, notes };
}
