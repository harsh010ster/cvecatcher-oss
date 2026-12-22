/**
 * A short, secret-free class for a feed or dump failure ("HTTP 503", "timeout", "ECONNRESET", "invalid
 * response"), for coverage gaps and warnings. Never the URL's query, a header or a response body.
 */
export function describeError(err: unknown): string {
  if (!(err instanceof Error)) return 'unknown error';
  const status = (err as { status?: unknown }).status;
  if (typeof status === 'number') return `HTTP ${status}`;
  if (err.name === 'TimeoutError') return 'timeout';
  if (err.name === 'AbortError') return 'aborted';
  const code = (err as { code?: unknown }).code ?? ((err as { cause?: { code?: unknown } }).cause?.code);
  if (typeof code === 'string' && /^[A-Z_]+$/.test(code)) return code;
  if (err.name === 'TypeError') return 'network error';
  if (err.name === 'SyntaxError') return 'invalid response';
  const http = /\bHTTP (\d{3})\b/.exec(err.message);
  if (http) return `HTTP ${http[1]}`;
  return err.name && err.name !== 'Error' ? err.name : 'error';
}

/** A non-success HTTP status from an OSV dump download (message kept as before WP-85). */
export class OsvDumpHttpError extends Error {
  constructor(readonly url: string, readonly status: number) {
    super(`osv-bulk: GET ${url} -> HTTP ${status}`);
    this.name = 'OsvDumpHttpError';
  }
}
