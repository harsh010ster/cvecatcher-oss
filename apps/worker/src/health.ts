import { createServer, type Server } from 'node:http';

export interface ReadinessCheck {
  name: string;
  /** Resolves true when healthy. Must not throw secrets; errors are reported by name only. */
  check(): Promise<boolean>;
}

export interface HealthServerOptions {
  /** Liveness: the process is up and its workers have not failed. */
  live(): boolean;
  /** Readiness: all checks pass (database reachable, every worker running). */
  checks: readonly ReadinessCheck[];
  timeoutMs?: number;
}

/**
 * GET /healthz (liveness) and GET /readyz (readiness) for the kubelet. Bodies are tiny JSON with check names and
 * booleans only (never error messages: they can carry connection strings).
 */
export function createHealthServer(opts: HealthServerOptions): Server {
  const timeoutMs = opts.timeoutMs ?? 2_000;
  const run = async (c: ReadinessCheck): Promise<boolean> => {
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        c.check(),
        new Promise<boolean>((resolve) => {
          timer = setTimeout(() => resolve(false), timeoutMs);
        }),
      ]);
    } catch {
      return false;
    } finally {
      if (timer) clearTimeout(timer);
    }
  };
  return createServer((req, res) => {
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify(body));
    };
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(405, { error: 'method not allowed' });
    const path = (req.url ?? '/').split('?')[0];
    if (path === '/healthz') {
      const ok = opts.live();
      return send(ok ? 200 : 503, { ok });
    }
    if (path === '/readyz') {
      void Promise.all(opts.checks.map(async (c) => [c.name, await run(c)] as const)).then((results) => {
        const checks = Object.fromEntries(results);
        const ok = results.every(([, v]) => v);
        send(ok ? 200 : 503, { ok, checks });
      });
      return;
    }
    send(404, { error: 'not found' });
  });
}
