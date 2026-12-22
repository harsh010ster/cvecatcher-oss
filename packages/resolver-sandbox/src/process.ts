/**
 * A process runner that never buffers more than a byte cap of stdout and never keeps stderr.
 *
 * The platform NodeCommandRunner buffers up to 256 MiB of output as a string; a malicious build printing 1 GB would
 * cost the worker that memory before failing. This runner stops reading at the cap, calls `onAbort` (which kills the
 * container) and reports `stdoutTruncated`. The child's environment is an explicit allow-list: nothing from the worker
 * (tokens, database URLs) is inherited by the docker CLI either.
 */
import { spawn } from 'node:child_process';

export interface CappedRunRequest {
  bin: string;
  args: string[];
  stdin?: string;
  timeoutMs: number;
  maxStdoutBytes: number;
  /** Env for the child; nothing else is inherited. */
  env: Record<string, string>;
  /** Called once on timeout or when stdout exceeds the cap (e.g. `docker kill <name>`). */
  onAbort?: () => Promise<void>;
}

export interface CappedRunResult {
  /** null when killed by a signal. */
  exitCode: number | null;
  stdout: string;
  stdoutTruncated: boolean;
  timedOut: boolean;
  /** Bytes of stderr seen (the content is discarded). */
  stderrBytes: number;
}

export interface CappedProcessRunner {
  run(req: CappedRunRequest): Promise<CappedRunResult>;
}

/** Env keys the docker CLI may need to reach its daemon; values come from the worker's own env. */
export const DOCKER_CLIENT_ENV_KEYS = ['PATH', 'HOME', 'DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_CONFIG', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH', 'XDG_RUNTIME_DIR'] as const;

export function dockerClientEnv(source: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const env: Record<string, string> = {};
  for (const k of DOCKER_CLIENT_ENV_KEYS) {
    const v = source[k];
    if (v !== undefined) env[k] = v;
  }
  return env;
}

export class NodeCappedProcessRunner implements CappedProcessRunner {
  run(req: CappedRunRequest): Promise<CappedRunResult> {
    return new Promise((resolve) => {
      const chunks: Buffer[] = [];
      let size = 0;
      let truncated = false;
      let timedOut = false;
      let stderrBytes = 0;
      let aborted = false;
      let settled = false;
      const child = spawn(req.bin, req.args, { env: req.env, stdio: ['pipe', 'pipe', 'pipe'] });
      const abort = () => {
        if (aborted) return;
        aborted = true;
        void (req.onAbort?.() ?? Promise.resolve()).catch(() => undefined).finally(() => child.kill('SIGKILL'));
      };
      const timer = setTimeout(() => {
        timedOut = true;
        abort();
      }, req.timeoutMs);
      child.stdout.on('data', (b: Buffer) => {
        if (truncated) return;
        if (size + b.length > req.maxStdoutBytes) {
          truncated = true;
          chunks.push(b.subarray(0, req.maxStdoutBytes - size));
          size = req.maxStdoutBytes;
          abort();
          return;
        }
        size += b.length;
        chunks.push(b);
      });
      child.stderr.on('data', (b: Buffer) => {
        stderrBytes += b.length;
      });
      const finish = (exitCode: number | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve({ exitCode, stdout: Buffer.concat(chunks).toString('utf8'), stdoutTruncated: truncated, timedOut, stderrBytes });
      };
      child.on('error', () => finish(127));
      child.on('close', (code) => finish(code));
      child.stdin.on('error', () => undefined); // the child may exit before reading all of stdin
      child.stdin.end(req.stdin ?? '');
    });
  }
}
