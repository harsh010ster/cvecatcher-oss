import type { HttpClient, Logger } from '@cvecatcher/contracts';

/** Raised for unexpected registry responses (5xx, 429, malformed JSON). Temporal retries it. */
export class RegistryError extends Error {
  constructor(readonly registry: string, readonly status: number, message: string) {
    super(message);
    this.name = 'RegistryError';
  }
}

export const noopLogger: Logger = {
  debug() {}, info() {}, warn() {}, error() {},
  child() { return noopLogger; },
};

/**
 * GET a JSON document. Returns null on 404/410 (unknown package). Throws RegistryError otherwise.
 * Never logs headers (they may carry registry tokens).
 */
export async function getJson<T>(
  http: HttpClient,
  url: string,
  opts: { headers?: Record<string, string>; timeoutMs?: number; registry: string },
): Promise<T | null> {
  const res = await http.request({ method: 'GET', url, headers: { accept: 'application/json', ...opts.headers }, timeoutMs: opts.timeoutMs ?? 30_000 });
  if (res.status === 404 || res.status === 410) return null;
  if (res.status < 200 || res.status >= 300) throw new RegistryError(opts.registry, res.status, `${opts.registry}: HTTP ${res.status}`);
  try {
    return JSON.parse(new TextDecoder().decode(res.body)) as T;
  } catch {
    throw new RegistryError(opts.registry, res.status, `${opts.registry}: invalid JSON`);
  }
}

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}
