/**
 * The Bundler readers' backtracking regexes were replaced by linear scans. On short inputs (where the regexes
 * are fast) the scans must agree with them exactly: a differential test over random lines from a Bundler-ish alphabet.
 */
import { describe, expect, it } from 'vitest';
import { Rng } from '../fuzz/prng.js';
import { blockDo, nameVersion, parseGemfile, parseGemfileLock } from '../../src/rubygems/manifest.js';

const OLD_NAME_VERSION = /^(?: {2}| {4}| {6})(?! )(.*?)(?: \(([^-)]*)(?:-([^)]*))?\))?(!)?$/;
const OLD_BLOCK_DO = /\bdo\s*(\|.*\|)?$/;
const OLD_GROUP = /^group\s*\(?\s*(.*?)\)?\s+do\s*(\|.*\|)?$/;

function randomLine(rng: Rng, alphabet: readonly string[], max: number): string {
  let s = '';
  for (let n = rng.int(max); n > 0; n--) s += rng.pick(alphabet);
  return s;
}

describe('nameVersion = Bundler NAME_VERSION', () => {
  const alphabet = [' ', ' ', '(', ')', '-', '!', 'a', 'b', '1', '.', 'x86', ' (', ')!', '-p'];
  it('agrees with the regex on 20000 random spec lines', () => {
    const rng = new Rng(67);
    for (let i = 0; i < 20_000; i++) {
      const line = (' '.repeat(rng.pick([0, 1, 2, 3, 4, 5, 6, 7, 8])) + randomLine(rng, alphabet, 14)).trimEnd();
      const m = OLD_NAME_VERSION.exec(line);
      const n = nameVersion(line);
      const old = m ? { name: m[1], version: m[2], platform: m[3], bang: m[4] === '!' } : null;
      const now = n ? { name: n.name, version: n.version, platform: n.platform, bang: n.bang } : null;
      expect(now, JSON.stringify(line)).toEqual(old);
      if (n && m) expect(n.indent).toBe(line.length - line.trimStart().length);
    }
  });

  it('reads a 10^5-character unbalanced spec line in linear time', () => {
    const t0 = performance.now();
    expect(() => parseGemfileLock(`GEM\n  remote: x\n  specs:\n    a (${' ('.repeat(100_000)}\n`)).toThrow(/spec without a version/);
    expect(performance.now() - t0).toBeLessThan(5_000); // was 30-72 s before the fix; 5 s absorbs parallel CI load
  });
});

describe('blockDo / group blocks = the Gemfile regexes', () => {
  const alphabet = [' ', 'do', 'd', 'o', '|', 'x', ':a', ',', '(', ')', 'group', 'end', '\t', 'done'];
  it('agrees with the regexes on 20000 random lines', () => {
    const rng = new Rng(68);
    for (let i = 0; i < 20_000; i++) {
      const line = ((rng.bool(0.4) ? 'group' : '') + randomLine(rng, alphabet, 10)).trim();
      expect(blockDo(line) >= 0, JSON.stringify(line)).toBe(OLD_BLOCK_DO.test(line));
      // Group names as the old parser read them, through parseGemfile: a gem inside the block shows its groups.
      const g = OLD_GROUP.exec(line);
      if (!/^end\b/.test(line)) {
        const deps = parseGemfile(`${line}\ngem "z"\nend\n`);
        const groupsSeen = deps.find((d) => d.name === 'z')?.groups;
        if (g) {
          const names = [...g[1]!.split(/,\s*(?=[a-z_]+:\s)/)[0]!.matchAll(/:([A-Za-z_][A-Za-z0-9_]*)|'([^']*)'|"([^"]*)"/g)].map((m) => m[1] ?? m[2] ?? m[3]!);
          expect(groupsSeen, JSON.stringify(line)).toEqual(names.length ? [...new Set(names)].sort() : ['default']);
        }
      }
    }
  });

  it('rejects Gemfiles nested deeper than any real one with a named error', () => {
    expect(() => parseGemfile('group :a do\n'.repeat(100))).toThrow(expect.objectContaining({ name: 'GemfileParseError' }));
  });
});
