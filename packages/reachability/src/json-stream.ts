/**
 * Splits a stream of concatenated JSON values (govulncheck -json emits indented objects
 * back to back, not one per line) into parsed values. Throws on malformed input.
 */
export function parseJsonStream(text: string): unknown[] {
  const out: unknown[] = [];
  let depth = 0;
  let start = -1;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      if (depth === 0) throw new SyntaxError(`parseJsonStream: top-level string at offset ${i}`);
    } else if (ch === '{' || ch === '[') {
      if (depth === 0) start = i;
      depth++;
    } else if (ch === '}' || ch === ']') {
      depth--;
      if (depth < 0) throw new SyntaxError(`parseJsonStream: unbalanced "${ch}" at offset ${i}`);
      if (depth === 0) {
        out.push(JSON.parse(text.slice(start, i + 1)));
        start = -1;
      }
    } else if (depth === 0 && ch !== undefined && !/\s/.test(ch)) {
      throw new SyntaxError(`parseJsonStream: unexpected "${ch}" at offset ${i}`);
    }
  }
  if (depth !== 0 || inString) throw new SyntaxError('parseJsonStream: truncated input');
  return out;
}

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function str(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

export function strArray(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}
