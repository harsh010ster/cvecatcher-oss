import { describe, expect, it } from 'vitest';
import { parseToml, TomlError } from '../../src/pypi/index.js';

describe('parseToml', () => {
  it('parses scalars, strings and comments', () => {
    const doc = parseToml([
      'a = "x\\ty \\u00e9" # comment',
      "b = 'C:\\path'",
      'c = 1_000',
      'd = -1.5e3',
      'e = true',
      'f = 1979-05-27T07:32:00Z',
      'g = """',
      'line1',
      'line2 \\',
      '   continued"""',
      "h = '''raw ''' ",
      '"quoted key" = 1',
      'dotted.key = "v"',
    ].join('\n'));
    expect(doc).toEqual({
      a: 'x\ty é', b: 'C:\\path', c: 1000, d: -1500, e: true, f: '1979-05-27T07:32:00Z',
      g: 'line1\nline2 continued', h: 'raw ', 'quoted key': 1, dotted: { key: 'v' },
    });
  });

  it('parses arrays (multi-line, trailing commas, comments) and inline tables', () => {
    const doc = parseToml('arr = [\n  1, # one\n  2,\n]\nt = { x = "1", y.z = [ { a = 1 } ] }\nempty = {}\n');
    expect(doc).toEqual({ arr: [1, 2], t: { x: '1', y: { z: [{ a: 1 }] } }, empty: {} });
  });

  it('parses tables, sub-tables of arrays of tables', () => {
    const doc = parseToml('[[package]]\nname = "a"\n[package.dependencies]\nb = "1"\n[[package]]\nname = "b"\n[tool."x.y"]\nk = 1\n');
    expect(doc).toEqual({ package: [{ name: 'a', dependencies: { b: '1' } }, { name: 'b' }], tool: { 'x.y': { k: 1 } } });
  });

  it('handles CRLF line endings', () => {
    expect(parseToml('a = 1\r\n[b]\r\nc = "d"\r\n')).toEqual({ a: 1, b: { c: 'd' } });
  });

  it('rejects malformed documents', () => {
    for (const bad of ['a = ', 'a = "x', 'a = 1\na = 2', '[t\nk = 1', 'a = [1 2]', 'a = 1 b = 2', 'a = bogus']) {
      expect(() => parseToml(bad), bad).toThrow(TomlError);
    }
  });
});
