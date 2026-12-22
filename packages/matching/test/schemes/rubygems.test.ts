import { describe, expect, it } from 'vitest';
import type { AffectedRange } from '@cvecatcher/contracts';
import { versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import { InvalidConstraintError, InvalidVersionError } from '../../src/errors.js';
import { GenericVersionScheme } from '../../src/schemes/generic.js';
import { RubyGemsVersionScheme, parseGemRequirement, parseGemVersion } from '../../src/schemes/rubygems.js';

const s = new RubyGemsVersionScheme();
const sign = (n: number) => (n < 0 ? -1 : n > 0 ? 1 : 0);

versionSchemeConformance('rubygems', () => new RubyGemsVersionScheme(), {
  lower: '7.0.2.3', higher: '7.0.2.4', patchOf: '7.0.3', minorOf: '7.1.0', majorOf: '8.0.0',
});
versionSchemeConformance('rubygems (prerelease letters)', () => new RubyGemsVersionScheme(), {
  lower: '1.0.0.rc1', higher: '1.0.0', patchOf: '1.0.1', minorOf: '1.1.0.beta1', majorOf: '2.0.0.pre',
});

// Expected values were produced by the real Gem::Version / Gem::Requirement (ruby 3.3.6, RubyGems 3.5.22).
const COMPARE: [string, string, -1 | 0 | 1][] = [
  ["1.2.3.a", "1.2.3", -1],
  ["1.0.0.rc1", "1.0.0", -1],
  ["3.0.0.pre.2", "3.0.0", -1],
  ["8.1.4.1", "8.1.4", 1],
  ["1.0", "1.0.0", 0],
  ["1.0.0-rc1", "1.0.0.pre.rc1", 0],
  ["1.0.0.a", "1.a", 0],
  ["1.0.a10", "1.0.a9", 1],
  ["1.0.b1", "1.0.a2", 1],
  ["1.0.0.beta", "1.0.0.alpha", 1],
  ["1.0.0.RC1", "1.0.0.rc1", -1],
  ["2.0.0.pre", "2.0.0.rc1", -1],
  ["0.9", "0.10", -1],
  ["1.0.0.1", "1.0.0", 1],
  ["1.0.0.0", "1.0.0", 0],
  ["1.13.10", "1.13.9", 1],
  ["1.13.4-java", "1.13.4", -1],
  ["6.1.4.1", "6.1.4.2", -1],
  ["5.2.4.3", "5.2.5", -1],
  ["2.0.0.a.1", "2.0.0.a", 1],
  ["1.0.a.0", "1.0.a", 0],
  ["1.0.0.pre1", "1.0.0.pre.1", 0],
  ["0", "0.0.0", 0],
  ["1", "1.0.0.0.0", 0],
  ["01.2", "1.2", 0],
  ["1.2.3.4.5.6", "1.2.3.4.5", 1],
  ["1.0.0.b", "1.0.0.b.0", 0],
  ["10.0.0", "9.99.99", 1],
  ["3.2.0.rc1", "3.2.0.beta2", 1],
  ["1.0.0.dev", "1.0.0.a", 1],
];

const SATISFIES: [string, string, boolean][] = [
  ["1.2.5", "~> 1.2.3", true],
  ["1.3.0", "~> 1.2.3", false],
  ["1.9", "~> 1.2", true],
  ["2.0", "~> 1.2", false],
  ["2.0.0.rc1", "~> 1.2", false],
  ["1.3.0.rc1", "~> 1.2.3", false],
  ["6.1.4.1", "~> 6.1.4", true],
  ["1.3.1", "~> 1.3, >= 1.3.1", true],
  ["1.3.0", "~> 1.3, >= 1.3.1", false],
  ["2.0", ">= 1.0, < 2", false],
  ["1.5.0", "!= 1.5.0", false],
  ["1.2.3", "1.2.3", true],
  ["1.2.3", "= 1.2.3.0", true],
  ["5", "~> 5", true],
  ["6", "~> 5", false],
  ["0.0.1", ">= 0", true],
  ["1.0.0.a", "< 1", true],
  ["1.0.0.pre", "~> 1.0.0.pre", true],
  ["1.0.1", "~> 1.0.0.pre", true],
  ["1.1", "~> 1.0.0.pre", false],
];

const VALID: [string, boolean][] = [
  ["1.0", true],
  ["1.0.a", true],
  ["1.0-1", true],
  ["a1", false],
  ["1..0", false],
  ["1.0.", false],
  ["-1", false],
  ["1.0+1", false],
  ["1_0", false],
  ["v1.0", false],
  [" 1.0 ", true],
];

describe('RubyGemsVersionScheme: Gem::Version ordering', () => {
  it.each(COMPARE)('%s <=> %s = %i', (a, b, want) => {
    expect(sign(s.compare(a, b))).toBe(want);
    expect(sign(s.compare(b, a))).toBe(want === 0 ? 0 : -want);
  });

  it.each(VALID)('correct?(%j) = %s', (v, want) => expect(s.isValid(v)).toBe(want));

  it('throws InvalidVersionError on malformed versions (e.g. a Gemfile.lock platform suffix with "_")', () => {
    expect(() => s.compare('1.13.4-x86_64-linux', '1.13.4')).toThrow(InvalidVersionError);
    expect(s.isValid('')).toBe(true); // blank = "0", as in Gem::Version.new("")
    expect(s.compare('', '0')).toBe(0);
  });

  it('flags any letter as a pre-release', () => {
    expect(s.isPrerelease('1.0.0.rc1')).toBe(true);
    expect(s.isPrerelease('1.0.0-1')).toBe(true); // "-" becomes ".pre."
    expect(s.isPrerelease('8.1.4.1')).toBe(false);
  });

  it('handles numbers beyond 2^53', () => {
    expect(sign(s.compare('1.9007199254740993', '1.9007199254740992'))).toBe(1);
  });

  it('is a total order: sorting is deterministic and independent of input order', () => {
    const vs = [...new Set(COMPARE.flatMap(([a, b]) => [a, b]))];
    const sorted = [...vs].sort((a, b) => s.compare(a, b) || (a < b ? -1 : a > b ? 1 : 0));
    const reversed = [...vs].reverse().sort((a, b) => s.compare(a, b) || (a < b ? -1 : a > b ? 1 : 0));
    expect(reversed).toEqual(sorted);
    for (const a of vs) for (const b of vs) for (const c of vs) {
      if (s.compare(a, b) <= 0 && s.compare(b, c) <= 0) expect(s.compare(a, c)).toBeLessThanOrEqual(0);
    }
  });

  it('fixes what the generic scheme gets wrong ("1.2.3.a" is a pre-release, not a post-release)', () => {
    expect(new GenericVersionScheme('rubygems').compare('1.2.3.a', '1.2.3')).toBeGreaterThan(0);
    expect(s.compare('1.2.3.a', '1.2.3')).toBeLessThan(0);
  });

  it('exposes canonical segments', () => {
    expect(parseGemVersion('1.0.0.a.0')?.canonical).toEqual([1n, 'a']);
    expect(parseGemVersion('1.0.0-rc1')?.version).toBe('1.0.0.pre.rc1');
  });
});

describe('RubyGemsVersionScheme: Gem::Requirement', () => {
  it.each(SATISFIES)('%s satisfies %j = %s', (v, req, want) => expect(s.satisfies(v, req)).toBe(want));

  it('reads Gemfile.lock spellings', () => {
    expect(s.satisfies('6.1.4.7', '(~> 6.1.4)')).toBe(true);
    expect(s.satisfies('1.0', '')).toBe(true);
    expect(s.satisfies('1.0', '>= 0')).toBe(true);
    expect(s.satisfies('1.0', "'~> 1.0'")).toBe(true);
    expect(parseGemRequirement('~> 1.3, >= 1.3.1')?.map((r) => r.op)).toEqual(['~>', '>=']);
  });

  it('throws InvalidConstraintError on garbage and returns false for invalid versions', () => {
    expect(() => s.satisfies('1.0', '^1.0')).toThrow(InvalidConstraintError);
    expect(s.satisfies('not a version', '>= 0')).toBe(false);
  });
});

describe('RubyGemsVersionScheme: OSV ranges and bumps', () => {
  // Shape of a real OSV RubyGems record (GHSA for actionpack, several release lines).
  const rails: AffectedRange = {
    ecosystem: 'rubygems', packageName: 'actionpack',
    ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '5.2.4.3' }, { introduced: '6.0.0' }, { fixed: '6.0.3.1' }] }],
  };

  it('evaluates multi-line ranges with 4-segment versions', () => {
    expect(s.isAffected('5.2.4.2', rails)).toBe(true);
    expect(s.isAffected('5.2.4.3', rails)).toBe(false);
    expect(s.isAffected('5.2.5', rails)).toBe(false);
    expect(s.isAffected('6.0.0.rc1', rails)).toBe(false); // pre-release of 6.0.0 sorts before it
    expect(s.isAffected('6.0.0', rails)).toBe(true);
    expect(s.isAffected('6.0.3', rails)).toBe(true);
    expect(s.isAffected('6.0.3.1', rails)).toBe(false);
  });

  it('treats a fixed pre-release correctly ("fixed: 1.0.0.rc2")', () => {
    const r: AffectedRange = { ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.0.0.rc2' }] }] };
    expect(s.isAffected('1.0.0.rc1', r)).toBe(true);
    expect(s.isAffected('1.0.0.beta9', r)).toBe(true);
    expect(s.isAffected('1.0.0.rc2', r)).toBe(false);
    expect(s.isAffected('1.0.0', r)).toBe(false);
  });

  it('matches an explicit versions list by Gem::Version equality', () => {
    expect(s.isAffected('1.0.0', { ranges: [], versions: ['1.0'] })).toBe(true);
  });

  it('classifies bumps over the release segments', () => {
    expect(s.bumpType('6.1.4.1', '6.1.4.7')).toBe('patch');
    expect(s.bumpType('6.1.4', '6.1.5')).toBe('patch');
    expect(s.bumpType('6.1.4', '7.0.0.rc1')).toBe('major');
    expect(s.bumpType('1.12.5', '1.13.0.rc1')).toBe('minor');
  });
});
