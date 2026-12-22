import { describe, expect, it } from 'vitest';
import { tsSourceWebpackHook } from '../src/temporal.js';

// WP-100 finding: in the production image the workspace packages live under node_modules, and Temporal's `.ts` rule
// excluded them, so the worker crash-looped with "Module parse failed".
describe('tsSourceWebpackHook', () => {
  it('compiles @cvecatcher sources under node_modules and still skips other node_modules', () => {
    const cfg = tsSourceWebpackHook({ module: { rules: [{ test: /\.ts$/, exclude: /node_modules/ }, { test: /\.css$/ }] } } as never) as {
      module: { rules: { exclude?: (p: string) => boolean; test: RegExp }[] };
    };
    const exclude = cfg.module.rules[0]!.exclude!;
    expect(exclude('/app/node_modules/.pnpm/@cvecatcher+detect@file+products+detect/node_modules/@cvecatcher/detect/src/workflows/index.ts')).toBe(false);
    expect(exclude('/app/node_modules/@cvecatcher/contracts/src/temporal.ts')).toBe(false);
    expect(exclude('/app/node_modules/some-lib/index.ts')).toBe(true);
    expect(exclude('/repo/products/detect/src/workflows/index.ts')).toBe(false);
    expect(cfg.module.rules[1]).toEqual({ test: /\.css$/ });
  });
});
