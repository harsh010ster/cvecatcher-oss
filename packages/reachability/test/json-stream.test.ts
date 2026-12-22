import { describe, expect, it } from 'vitest';
import { parseJsonStream } from '../src/index.js';

describe('parseJsonStream', () => {
  it('splits concatenated and newline-delimited values, honouring braces inside strings', () => {
    expect(parseJsonStream('{"a":"}{\\"x"}\n{"b":[1,{"c":2}]}[3]')).toEqual([{ a: '}{"x' }, { b: [1, { c: 2 }] }, [3]]);
    expect(parseJsonStream('  \n')).toEqual([]);
  });
  it('rejects malformed streams', () => {
    expect(() => parseJsonStream('{"a":1')).toThrow(SyntaxError);
    expect(() => parseJsonStream('}')).toThrow(SyntaxError);
    expect(() => parseJsonStream('oops')).toThrow(SyntaxError);
  });
});
