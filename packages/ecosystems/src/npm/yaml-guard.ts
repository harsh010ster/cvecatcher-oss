/**
 * WP-67 finding (pnpm-lock.yaml = "[".repeat(1e5)): the yaml parser recurses per nesting level, and at V8's stack
 * limit it can abort the whole process ("RegExpCompiler Allocation failed"), which no try/catch can stop: one
 * hostile lockfile would kill the scan worker. Real lockfiles nest a few levels; anything deeper than MAX_YAML_DEPTH
 * is rejected before parsing, by a linear scan, with an ordinary (named, deterministic) parse error.
 */
export const MAX_YAML_DEPTH = 200;

/** Deepest flow-collection nesting ([ / {, outside quotes) and block indentation (in 2-space steps) of a YAML text. */
export function yamlNestingDepth(text: string): number {
  let max = 0;
  let flow = 0;
  let quote: '"' | "'" | null = null;
  let lineStart = true;
  let indent = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '\n') { lineStart = true; indent = 0; if (!quote || quote === "'") quote = quote === "'" ? quote : null; continue; }
    if (lineStart) {
      if (c === ' ') { indent++; continue; }
      lineStart = false;
      max = Math.max(max, Math.floor(indent / 2));
    }
    if (quote) {
      if (c === '\\' && quote === '"') { i++; continue; }
      if (c === quote) quote = null;
      continue;
    }
    if (c === '#') { const nl = text.indexOf('\n', i); i = nl < 0 ? text.length : nl - 1; continue; }
    if (c === '"' || c === "'") { quote = c; continue; }
    if (c === '[' || c === '{') { flow++; if (flow > max) max = flow; }
    else if ((c === ']' || c === '}') && flow > 0) flow--;
  }
  return max;
}

/** Throws `makeError(reason)` when the text nests deeper than MAX_YAML_DEPTH. */
export function assertYamlDepth(text: string, makeError: (reason: string) => Error): void {
  const depth = yamlNestingDepth(text);
  if (depth > MAX_YAML_DEPTH) throw makeError(`YAML nested deeper than ${MAX_YAML_DEPTH} levels (${depth >= 100_000 ? '100000+' : depth}); not parsed`);
}
