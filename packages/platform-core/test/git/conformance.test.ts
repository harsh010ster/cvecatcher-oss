import { GIT_PROVIDERS } from '@cvecatcher/contracts';
import { describe, expect, it } from 'vitest';
import { gitHostConformance } from './conformance.js';
import { WORLDS } from './fixtures.js';

for (const provider of GIT_PROVIDERS) gitHostConformance(provider, WORLDS[provider]);

describe('conformance coverage', () => {
  it('runs against every provider in GIT_PROVIDERS', () => {
    expect(Object.keys(WORLDS).sort()).toEqual([...GIT_PROVIDERS].sort());
  });
});
