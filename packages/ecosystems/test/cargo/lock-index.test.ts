/** Cargo.lock dependency entries resolve through an index (was a scan of every package per entry). */
import { describe, expect, it } from 'vitest';
import { cargoLockCoverageGaps, parseCargoLock } from '../../src/cargo/manifest.js';

const SRC = 'source = "registry+https://github.com/rust-lang/crates.io-index"';

describe('parseCargoLock at scale', () => {
  it('resolves "name", "name version" and "name version (source)" entries as before', () => {
    const lock = `[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["a", "b 2.0.0", "c 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)"]\n\n`
      + `[[package]]\nname = "a"\nversion = "1.0.0"\n${SRC}\n\n[[package]]\nname = "b"\nversion = "1.0.0"\n${SRC}\n\n[[package]]\nname = "b"\nversion = "2.0.0"\n${SRC}\n\n`
      + `[[package]]\nname = "c"\nversion = "1.0.0"\n${SRC}\n\n[[package]]\nname = "c"\nversion = "1.0.0"\nsource = "git+https://x/c#abc"\n`;
    expect(parseCargoLock('Cargo.lock', lock).map((d) => `${d.name}@${d.resolved}:${d.direct}`)).toEqual(['a@1.0.0:true', 'b@1.0.0:false', 'b@2.0.0:true', 'c@1.0.0:true']);
  });

  it('reads 5 * 10^4 crates that all depend on one crate in linear time', () => {
    const n = 50_000;
    const pkgs = Array.from({ length: n }, (_, i) => `[[package]]\nname = "c${i}"\nversion = "1.0.0"\n${SRC}\ndependencies = ["core"]\n`);
    const lock = `[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [${Array.from({ length: n }, (_, i) => `"c${i}"`).join(', ')}]\n\n[[package]]\nname = "core"\nversion = "1.0.0"\n${SRC}\n\n${pkgs.join('\n')}`;
    const t0 = performance.now();
    expect(parseCargoLock('Cargo.lock', lock)).toHaveLength(n + 1);
    // Scaled like the fuzz budgets (FUZZ_BUDGET_SCALE, 10 in CI): the quadratic version grew 12.7x per 4x entries.
    expect(performance.now() - t0).toBeLessThan(5_000 * (Number(process.env['FUZZ_BUDGET_SCALE'] ?? '1') || 1));
  });

  it('lists at most 20 crate names in a coverage gap', () => {
    const lock = Array.from({ length: 30 }, (_, i) => `[[package]]\nname = "g${String(i).padStart(2, '0')}"\nversion = "1.0.0"\nsource = "git+https://x/g#abc"\n`).join('\n');
    expect(cargoLockCoverageGaps('Cargo.lock', lock)).toEqual([`Cargo.lock: 30 crates from git have no crates.io release and were not checked (${Array.from({ length: 20 }, (_, i) => `g${String(i).padStart(2, '0')}`).join(', ')}, and 10 more)`]);
  });
});
