/** WP-140 live bug: each reason GitHub did not confirm a connection gets its own plain sentence; no "admin rights". */
import { describe, expect, it } from 'vitest';
import { ApiError } from '../src/api/types.js';
import { explainError, HOST_REJECTED } from '../src/client/errors.js';

describe('host_rejected reasons', () => {
  it.each(Object.keys(HOST_REJECTED))('%s has its own message and leads back to adding repositories', (reason) => {
    const x = explainError(new ApiError(400, 'raw api text', 'host_rejected', { reason }));
    expect(x).toBe(HOST_REJECTED[reason]);
    expect(x.action?.href).toBe('/repos/add');
    expect(`${x.message} ${x.next}`).not.toMatch(/admin rights/i);
  });

  it('an unknown or missing reason falls back to a neutral sentence', () => {
    for (const details of [{}, { reason: 'something_new' }]) {
      const x = explainError(new ApiError(400, 'raw', 'host_rejected', details));
      expect(x.message).toBe('The Git host did not confirm the connection.');
      expect(x.next).not.toMatch(/admin rights/i);
    }
  });

  it('the person who owns the installation is not told to check admin rights (not confirmed = wrong GitHub account)', () => {
    expect(explainError(new ApiError(400, 'x', 'host_rejected', { reason: 'not_confirmed' })).message).toContain('cannot see this installation');
  });
});
