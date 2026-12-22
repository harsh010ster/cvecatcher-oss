import type { HttpClient, TenantContext, TenantId } from '@cvecatcher/contracts';
import type { CappedProcessRunner, CappedRunRequest, CappedRunResult } from '../src/index.js';

export interface LogLine { level: string; msg: string; fields?: Record<string, unknown> }

export function testCtx(lines: LogLine[] = []): TenantContext {
  const logger = {
    debug: (msg: string, fields?: Record<string, unknown>) => lines.push({ level: 'debug', msg, fields }),
    info: (msg: string, fields?: Record<string, unknown>) => lines.push({ level: 'info', msg, fields }),
    warn: (msg: string, fields?: Record<string, unknown>) => lines.push({ level: 'warn', msg, fields }),
    error: (msg: string, fields?: Record<string, unknown>) => lines.push({ level: 'error', msg, fields }),
    child: () => logger,
  };
  return { tenantId: 't1' as TenantId, region: 'eu', logger } as unknown as TenantContext;
}

/** Scripted docker CLI: answers by the first argument(s); records every call. */
export class FakeDocker implements CappedProcessRunner {
  readonly calls: CappedRunRequest[] = [];
  constructor(private readonly answer: (req: CappedRunRequest) => Partial<CappedRunResult>) {}
  async run(req: CappedRunRequest): Promise<CappedRunResult> {
    this.calls.push(req);
    const a = this.answer(req);
    if ((a.timedOut || a.stdoutTruncated) && req.onAbort) await req.onAbort();
    return { exitCode: 0, stdout: '', stdoutTruncated: false, timedOut: false, stderrBytes: 0, ...a };
  }
}

/** Healthy daemon, image and locked-down network; `run` answers with `onRun`. */
export function healthyDocker(onRun: (req: CappedRunRequest) => Partial<CappedRunResult>, runtimes = '{"runc":{}}') {
  return new FakeDocker((req) => {
    const [a, b] = req.args;
    if (a === 'info') return { stdout: runtimes };
    if (a === 'image') return { stdout: 'sha256:abc' };
    if (a === 'network') return { stdout: 'true true false\n' };
    if (a === 'kill' || a === 'rm') return {};
    if (a === 'run') return onRun(req);
    throw new Error(`unexpected docker ${a} ${b}`);
  });
}

export function fakeHttp(routes: Record<string, { status: number; body: unknown }>): HttpClient & { urls: string[] } {
  const urls: string[] = [];
  return {
    urls,
    async request(req) {
      urls.push(req.url);
      const r = routes[req.url];
      if (!r) return { status: 404, headers: {}, body: new Uint8Array() };
      return { status: r.status, headers: {}, body: new TextEncoder().encode(JSON.stringify(r.body)) };
    },
  };
}

/** A result line as the entrypoint prints it. */
export function resultLine(nonce: string, doc: Record<string, unknown>): string {
  return `CVC-RESULT ${nonce} ${JSON.stringify({ format: 'cvc-resolver/1', ...doc })}`;
}

export const lib = (ref: string, name: string, version: string, props: [string, string][] = [], group?: string) => ({
  'bom-ref': ref, type: 'library', name, version, ...(group ? { group } : {}), properties: props.map(([n, v]) => ({ name: n, value: v })),
});
