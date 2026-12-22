/**
 * WP-68 differential check: our scheme order vs the reference implementation's, on fixed lists of tricky versions.
 *
 * The fixtures in ./reference/*.json were recorded ONCE by the scripts in ./reference/record (see the README there)
 * and are only read here, so the test is hermetic. Two shapes:
 *  - `order`: the reference's sorted list, grouped into equivalence classes. Every pair across and within groups
 *    must compare the same way in our scheme, and every listed version must be valid for us;
 *  - `pairs`: [a, op, b] relations transcribed from the upstream project's own test data.
 * `rejected` lists inputs the reference refuses to parse; where our validity rules are meant to match the reference
 * we must refuse them too.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { Ecosystem, VersionScheme } from '@cvecatcher/contracts';
import { createSchemeRegistry, normalizeComposerVersion, rpmvercmp } from '../../src/index.js';
import { sign } from './rng.js';

interface Fixture {
  ecosystems: Ecosystem[];
  reference: string;
  recordedWith: string;
  order?: string[][];
  rejected?: string[];
  pairs?: [string, '<' | '<=' | '=' | '>=' | '>' | '!=', string][];
  /** Composer only: VersionParser::normalize input -> expected normalized string. */
  normalize?: [string, string][];
  /** Composer only: inputs VersionParser::normalize must reject. */
  invalid?: string[];
}

const dir = join(dirname(fileURLToPath(import.meta.url)), 'reference');
const fixtures = readdirSync(dir).filter((f) => f.endsWith('.json')).sort()
  .map((f) => [f, JSON.parse(readFileSync(join(dir, f), 'utf8')) as Fixture] as const);
const registry = createSchemeRegistry();

/**
 * Inputs a reference accepts that our scheme deliberately rejects (or the other way round), with the reason. Anything
 * not listed here is a disagreement and fails the test.
 */
const ACCEPTED_BY_REFERENCE_ONLY: Partial<Record<Ecosystem, Record<string, string>>> = {};

/**
 * Inputs the reference rejects that we deliberately accept. npm: node-semver refuses components above 2^53-1 (it uses
 * JS numbers), we parse them as bigint and order them exactly (pinned by test/npm.test.ts). No registry version can
 * be that large, so accepting them changes no match.
 */
const REJECTED_BY_REFERENCE_ONLY: Record<string, string[]> = {
  'semver.json': ['9007199254740992.0.0', '9007199254740993.0.0'],
};

/** Ecosystems whose `isValid` is meant to coincide with the reference parser, so its rejections must be ours too. */
const SAME_VALIDITY: ReadonlySet<Ecosystem> = new Set(['pypi', 'go', 'rubygems', 'hackage', 'cran', 'deb', 'npm']);

/**
 * Pair-fixture inputs our scheme does not accept, by ecosystem. Upstream test data deliberately includes inputs outside
 * the ecosystem's real version syntax (rpm compares bare components such as "+_" or "xyz.4"; apk-tools' list has
 * "23_foo"); those relations are checked on the component comparator where one is exported (rpmvercmp) and skipped
 * for the scheme otherwise. Pinned so a change in validity is visible.
 */
const PAIRS_INVALID_FOR_SCHEME: Partial<Record<Ecosystem, string[]>> = {
  apk: ['23_foo'], // "_foo" is not an apk suffix; apk-tools itself only string-sorts it (see version.data)
  rpm: ['+', '+_', '_', '_+'], // separators only: not an EVR, but rpmvercmp() input (checked below)
};

/**
 * Disagreements where the REFERENCE is wrong by its own specification, so we keep our answer. Keyed by fixture file;
 * values are the exact disagreement lines the test would report.
 */
const REFERENCE_ARTIFACTS: Record<string, Record<string, string>> = {
  'semver.json': {
    // node-semver turns numeric pre-release identifiers into JS numbers before comparing, so ids beyond 2^53 collide.
    // SemVer 2.0.0 §11.4.1 compares them numerically: ...999 > ...998.
    '1.2.3-999999999999999999999 > 1.2.3-999999999999999999998, reference: =': 'node-semver float precision',
  },
};

function holds(c: number, op: string): boolean {
  switch (op) {
    case '<': return c < 0;
    case '<=': return c <= 0;
    case '=': return c === 0;
    case '>=': return c >= 0;
    case '>': return c > 0;
    default: return c !== 0;
  }
}

function orderDisagreements(s: VersionScheme, order: string[][]): string[] {
  const flat = order.flatMap((g, gi) => g.map((v) => [v, gi] as const));
  const out: string[] = [];
  for (let i = 0; i < flat.length; i++) {
    for (let j = i + 1; j < flat.length; j++) {
      const [a, ga] = flat[i]!, [b, gb] = flat[j]!;
      const want = sign(ga - gb);
      let got: number;
      try { got = sign(s.compare(a, b)); } catch { continue; } // invalid inputs are reported separately
      if (got !== want) out.push(`${a} ${got < 0 ? '<' : got > 0 ? '>' : '='} ${b}, reference: ${want < 0 ? '<' : want > 0 ? '>' : '='}`);
    }
  }
  return out;
}

describe.each(fixtures)('reference order %s', (_file, fx) => {
  describe.each(fx.ecosystems.map((e) => [e] as const))(`${fx.reference}: %s`, (eco) => {
    const s = registry.get(eco);

    if (fx.order) {
      it('accepts every version the reference accepts', () => {
        const allowed = ACCEPTED_BY_REFERENCE_ONLY[eco] ?? {};
        const missing = fx.order!.flat().filter((v) => !s.isValid(v) && !(v in allowed));
        expect(missing).toEqual([]);
      });
      it('orders every pair like the reference', () => {
        const known = REFERENCE_ARTIFACTS[_file] ?? {};
        expect(orderDisagreements(s, fx.order!).filter((d) => !(d in known))).toEqual([]);
      });
    }
    if (fx.rejected && SAME_VALIDITY.has(eco)) {
      it('rejects what the reference rejects', () => {
        // Go: x/mod/semver requires the "v" prefix, OSV and our scheme do not, so only prefixed inputs are comparable.
        const comparable = eco === 'go' ? fx.rejected!.filter((v) => v.startsWith('v')) : fx.rejected!;
        expect(comparable.filter((v) => s.isValid(v))).toEqual(REJECTED_BY_REFERENCE_ONLY[_file] ?? []);
      });
    }
    if (fx.normalize) {
      it('normalizes like VersionParser::normalize', () => {
        const bad = fx.normalize!.filter(([i, want]) => normalizeComposerVersion(i) !== want)
          .map(([i, want]) => `${JSON.stringify(i)} -> ${JSON.stringify(normalizeComposerVersion(i))}, reference: ${JSON.stringify(want)}`);
        expect(bad).toEqual([]);
      });
      it('rejects what VersionParser::normalize rejects', () => {
        expect(fx.invalid!.filter((i) => normalizeComposerVersion(i) !== null)).toEqual([]);
      });
    }
    if (fx.pairs) {
      it('satisfies every upstream relation', () => {
        const bad: string[] = [];
        const invalid = new Set<string>();
        for (const [a, op, b] of fx.pairs!) {
          if (!s.isValid(a)) { invalid.add(a); continue; }
          if (!s.isValid(b)) { invalid.add(b); continue; }
          const c = s.compare(a, b);
          if (!holds(c, op)) bad.push(`${a} ${op} ${b} (ours: ${sign(c)})`);
        }
        expect(bad).toEqual([]);
        expect([...invalid].sort()).toEqual([...(PAIRS_INVALID_FOR_SCHEME[eco] ?? [])].sort());
      });
    }
  });
});

describe('rpmvercmp component comparator vs rpm tests/rpmvercmp.at', () => {
  it('satisfies every relation, including the non-EVR inputs', () => {
    const fx = fixtures.find(([f]) => f === 'rpm.json')![1];
    expect(fx.pairs!.length).toBeGreaterThan(80);
    const bad = fx.pairs!.filter(([a, op, b]) => !holds(rpmvercmp(a, b), op)).map(([a, op, b]) => `${a} ${op} ${b}`);
    expect(bad).toEqual([]);
  });
});
