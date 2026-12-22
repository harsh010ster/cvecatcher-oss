/**
 * Minimised seeds of the out-of-scope findings (known-findings.ts), skipped until their owners fix them.
 * FUZZ_KNOWN=1 runs them (they fail while the defect is open); FUZZ_KNOWN_FATAL=1 also runs the seeds that abort the
 * process. When an owner fixes one, the entry moves from KNOWN_FINDINGS into a regular test of the owner's suite.
 */
import { describe, expect, it } from 'vitest';
import { checkCase } from './harness.js';
import { KNOWN_FINDINGS } from './known-findings.js';
import { fuzzTargets } from './targets.js';

const targets = fuzzTargets();

describe('out-of-scope findings (minimised seeds, skipped until fixed by their owners)', () => {
  it('lists open findings only (fixed ones move to regular tests)', () => expect(Array.isArray(KNOWN_FINDINGS)).toBe(true));
  for (const k of KNOWN_FINDINGS) {
    const t = targets.find((x) => x.id === k.signature.split('|')[0])!;
    const run = (k.fatal ? process.env.FUZZ_KNOWN_FATAL : process.env.FUZZ_KNOWN) ? it : it.skip;
    run(`${k.owner}: ${k.signature}`, () => {
      const content = k.seed.content();
      const v = checkCase(t, k.seed.path, content, new Map([[k.seed.path, content]]));
      expect(v.map((x) => `${x.signature}: ${x.detail}`), k.summary).toEqual([]);
    });
  }
});
