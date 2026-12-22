/** What a fresh installation has switched on: everything, except what writes to repositories, calls an AI provider or reads source code. */
import { describe, expect, it } from 'vitest';
import { FEATURE_FLAGS } from '@cvecatcher/contracts';
import { BUILT_IN_FLAG_DEFAULTS, flagDefaultsFromEnv } from '../../src/flags/defaults.js';

describe('default posture', () => {
  it('only automatic fixes, AI and source reading are off', () => {
    expect(FEATURE_FLAGS.filter((f) => !BUILT_IN_FLAG_DEFAULTS[f]).sort()).toEqual(['ai', 'auto-fix', 'source-analysis']);
  });

  it('every flag switches with VC_FLAG_* alone', () => {
    expect(flagDefaultsFromEnv({ VC_FLAG_AI: 'on' }).ai).toBe(true);
    expect(flagDefaultsFromEnv({ VC_FLAG_COMPLY: 'off' }).comply).toBe(false);
  });
});
