import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { CdxBom } from '../src/cyclonedx.js';

export function fixtureText(name: string): string {
  return readFileSync(fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url)), 'utf8');
}
export function fixture(name: string): CdxBom {
  return JSON.parse(fixtureText(name)) as CdxBom;
}

export const CHECKOUT = '/work/checkouts/acme-payments';
export const COMMIT = '9f8e7d6c5b4a39281706f5e4d3c2b1a098765432';
export const DIGEST = 'sha256:4b2a7cbd5e0f1a3c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c';
