/**
 * Minimal TOML 1.0 reader, enough for pyproject.toml and poetry/uv/pdm lockfiles: tables, arrays of tables,
 * dotted and quoted keys, basic/literal/multi-line strings, numbers, booleans, date-times (kept as strings),
 * arrays and inline tables. No dependency, so the package stays lockfile-neutral.
 */
export type TomlValue = string | number | boolean | TomlValue[] | TomlTable;
export interface TomlTable { [key: string]: TomlValue }

export class TomlError extends Error {
  constructor(message: string, readonly line: number) {
    super(`TOML: ${message} (line ${line})`);
    this.name = 'TomlError';
  }
}

const isTable = (v: TomlValue | undefined): v is TomlTable => typeof v === 'object' && v !== null && !Array.isArray(v);

export function parseToml(src: string): TomlTable {
  const s = src.replace(/\r\n/g, '\n');
  let i = 0;
  const root: TomlTable = {};
  let current: TomlTable = root;
  const line = () => s.slice(0, i).split('\n').length;
  const fail = (m: string): never => { throw new TomlError(m, line()); };

  const skipWs = () => { while (i < s.length && (s[i] === ' ' || s[i] === '\t')) i++; };
  const skipComment = () => { if (s[i] === '#') while (i < s.length && s[i] !== '\n') i++; };
  /** Whitespace, newlines and comments (inside arrays). */
  const skipAll = () => { for (;;) { skipWs(); skipComment(); if (s[i] === '\n') { i++; continue; } break; } };
  const endOfLine = () => { skipWs(); skipComment(); if (i < s.length && s[i] !== '\n') fail(`unexpected "${s[i]}"`); i++; };

  const parseBasicString = (): string => {
    const multi = s.startsWith('"""', i);
    i += multi ? 3 : 1;
    if (multi && s[i] === '\n') i++;
    let out = '';
    for (;;) {
      if (i >= s.length) fail('unterminated string');
      const c = s[i]!;
      if (multi && s.startsWith('"""', i)) {
        i += 3;
        // Up to two extra quotes may close the string ("""" or """"").
        for (let extra = 0; extra < 2 && s[i] === '"'; extra++) { out += '"'; i++; }
        return out;
      }
      if (!multi && c === '"') { i++; return out; }
      if (!multi && c === '\n') fail('newline in string');
      if (c === '\\') {
        const n = s[i + 1];
        if (multi && (n === '\n' || n === ' ' || n === '\t')) {
          // Line-ending backslash: trim whitespace and newlines.
          let j = i + 1;
          while (s[j] === ' ' || s[j] === '\t') j++;
          if (s[j] === '\n') { i = j; while (s[i] === ' ' || s[i] === '\t' || s[i] === '\n') i++; continue; }
        }
        const map: Record<string, string> = { b: '\b', t: '\t', n: '\n', f: '\f', r: '\r', '"': '"', '\\': '\\' };
        if (n && n in map) { out += map[n]; i += 2; continue; }
        if (n === 'u' || n === 'U') {
          const len = n === 'u' ? 4 : 8;
          const hex = s.slice(i + 2, i + 2 + len);
          if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length !== len) fail('bad unicode escape');
          out += String.fromCodePoint(parseInt(hex, 16));
          i += 2 + len;
          continue;
        }
        fail('bad escape');
      }
      out += c;
      i++;
    }
  };

  const parseLiteralString = (): string => {
    const multi = s.startsWith("'''", i);
    i += multi ? 3 : 1;
    if (multi && s[i] === '\n') i++;
    const end = s.indexOf(multi ? "'''" : "'", i);
    if (end < 0) fail('unterminated string');
    let out = s.slice(i, end);
    if (!multi && out.includes('\n')) fail('newline in string');
    i = end + (multi ? 3 : 1);
    if (multi) for (let extra = 0; extra < 2 && s[i] === "'"; extra++) { out += "'"; i++; }
    return out;
  };

  const parseKey = (): string[] => {
    const parts: string[] = [];
    for (;;) {
      skipWs();
      if (s[i] === '"') parts.push(parseBasicString());
      else if (s[i] === "'") parts.push(parseLiteralString());
      else {
        const m = /^[A-Za-z0-9_-]+/.exec(s.slice(i, i + 256));
        if (!m) fail('expected key');
        parts.push(m![0]);
        i += m![0].length;
      }
      skipWs();
      if (s[i] === '.') { i++; continue; }
      return parts;
    }
  };

  const parseValue = (): TomlValue => {
    const c = s[i];
    if (c === '"') return parseBasicString();
    if (c === "'") return parseLiteralString();
    if (c === '[') {
      i++;
      const arr: TomlValue[] = [];
      for (;;) {
        skipAll();
        if (s[i] === ']') { i++; return arr; }
        arr.push(parseValue());
        skipAll();
        if (s[i] === ',') { i++; continue; }
        if (s[i] === ']') { i++; return arr; }
        fail('expected , or ] in array');
      }
    }
    if (c === '{') {
      i++;
      const t: TomlTable = {};
      skipWs();
      if (s[i] === '}') { i++; return t; }
      for (;;) {
        const k = parseKey();
        if (s[i] !== '=') fail('expected =');
        i++;
        skipWs();
        setPath(t, k, parseValue());
        skipWs();
        if (s[i] === ',') { i++; continue; }
        if (s[i] === '}') { i++; return t; }
        fail('expected , or } in inline table');
      }
    }
    const m = /^[^\s,\]}#]+(?: \d{2}:\d{2}[^\s,\]}#]*)?/.exec(s.slice(i, i + 128));
    if (!m) return fail('expected value');
    const raw = m![0];
    i += raw.length;
    if (raw === 'true') return true;
    if (raw === 'false') return false;
    if (/^[+-]?(\d[\d_]*)$/.test(raw)) return Number(raw.replace(/_/g, ''));
    if (/^[+-]?(\d[\d_]*)(\.\d[\d_]*)?([eE][+-]?\d+)?$/.test(raw)) return Number(raw.replace(/_/g, ''));
    if (/^0x[0-9a-fA-F_]+$/.test(raw)) return parseInt(raw.slice(2).replace(/_/g, ''), 16);
    if (/^[+-]?(inf|nan)$/.test(raw)) return raw.includes('nan') ? NaN : raw.startsWith('-') ? -Infinity : Infinity;
    if (/^\d{4}-\d{2}-\d{2}|^\d{2}:\d{2}/.test(raw)) return raw; // dates/times are kept verbatim
    return fail(`invalid value "${raw}"`);
  };

  function setPath(table: TomlTable, path: string[], value: TomlValue) {
    let t = table;
    for (const k of path.slice(0, -1)) {
      const next = t[k];
      if (next === undefined) t = (t[k] = {}) as TomlTable;
      else if (isTable(next)) t = next;
      else fail(`key "${k}" is not a table`);
    }
    const last = path[path.length - 1]!;
    if (last in t) fail(`duplicate key "${last}"`);
    t[last] = value;
  }

  /** Navigate a header path; arrays of tables resolve to their last element. */
  function tableAt(path: string[], arrayOfTables: boolean): TomlTable {
    let t = root;
    path.forEach((k, idx) => {
      const isLast = idx === path.length - 1;
      let next = t[k];
      if (isLast && arrayOfTables) {
        if (next === undefined) next = t[k] = [];
        if (!Array.isArray(next)) fail(`"${k}" is not an array of tables`);
        const fresh: TomlTable = {};
        (next as TomlValue[]).push(fresh);
        t = fresh;
        return;
      }
      if (next === undefined) next = t[k] = {};
      if (Array.isArray(next)) {
        const lastEl = next[next.length - 1];
        if (!isTable(lastEl)) fail(`"${k}" is not a table`);
        t = lastEl as TomlTable;
      } else if (isTable(next)) t = next;
      else fail(`"${k}" is not a table`);
    });
    return t;
  }

  while (i < s.length) {
    skipAll();
    if (i >= s.length) break;
    if (s[i] === '[') {
      const aot = s[i + 1] === '[';
      i += aot ? 2 : 1;
      const path = parseKey();
      if (aot ? !s.startsWith(']]', i) : s[i] !== ']') fail('expected ] after table header');
      i += aot ? 2 : 1;
      current = tableAt(path, aot);
      endOfLine();
      continue;
    }
    const key = parseKey();
    if (s[i] !== '=') fail('expected =');
    i++;
    skipWs();
    setPath(current, key, parseValue());
    endOfLine();
  }
  return root;
}
