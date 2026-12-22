/**
 * A deploy recreates the worker container (SIGTERM, then SIGKILL after stop_grace_period). Running activities
 * get WORKER_SHUTDOWN_GRACE_MS to finish first, which must end before Docker kills the process.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { WORKER_SHUTDOWN_GRACE_MS } from '../src/temporal.js';

const compose = readFileSync(new URL('../../../deploy/prod/docker-compose.yml', import.meta.url), 'utf8');

describe('worker shutdown grace', () => {
  it('drains running activities for a bounded time, ending before Docker kills the worker', () => {
    // The worker service merges the x-app anchor, which sets stop_grace_period.
    const app = /x-app: &app\n((?:  .*\n)+)/.exec(compose)?.[1] ?? '';
    const grace = /stop_grace_period: (\d+)s/.exec(app)?.[1];
    expect(grace).toBeDefined();
    expect(/\n  worker:\n    <<: \*app\n/.test(compose)).toBe(true);
    expect(WORKER_SHUTDOWN_GRACE_MS).toBeGreaterThan(0);
    // At least 5 s left for the worker to shut down and the database to close after the drain.
    expect(WORKER_SHUTDOWN_GRACE_MS + 5_000).toBeLessThanOrEqual(Number(grace) * 1000);
  });
});
