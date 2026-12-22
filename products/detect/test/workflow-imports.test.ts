import { readdirSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { detectWorkflowsPath } from '../src/index.js';

const dir = new URL('../src/workflows/', import.meta.url);
const files = readdirSync(dir).filter((f) => f.endsWith('.ts'));
const ALLOWED = /^(@temporalio\/workflow|@cvecatcher\/contracts|@cvecatcher\/contracts\/temporal|\.\/[a-z-]+\.js)$/;

describe('workflow code stays deterministic', () => {
  it.each(files)('%s imports only @temporalio/workflow, @cvecatcher/contracts and siblings; no Date.now / Math.random', (f) => {
    const src = readFileSync(new URL(f, dir), 'utf8');
    const specifiers = [...src.matchAll(/from\s+'([^']+)'/g)].map((m) => m[1]!);
    expect(specifiers.filter((s) => !ALLOWED.test(s))).toEqual([]);
    expect(src).not.toMatch(/Date\.now\(|Math\.random\(|setTimeout\(|process\./);
  });

  it('exports the absolute workflows path for bundling', () => {
    expect(detectWorkflowsPath).toMatch(/\/products\/detect\/src\/workflows\/index\.ts$/);
  });
});
