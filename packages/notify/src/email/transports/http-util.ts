import type { HttpClient } from '@cvecatcher/contracts';
import { EmailProviderError, EmailRejectedError } from '../errors.js';

export type HttpResponse = Awaited<ReturnType<HttpClient['request']>>;

export function headerValue(headers: Record<string, string>, name: string): string | undefined {
  for (const [k, v] of Object.entries(headers)) if (k.toLowerCase() === name) return v;
  return undefined;
}

export function parseJson(resp: HttpResponse): Record<string, unknown> | null {
  try {
    const v: unknown = JSON.parse(new TextDecoder().decode(resp.body));
    return v !== null && typeof v === 'object' ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** Network failure (timeout, DNS, reset): retryable, and never carries the request (which holds the address). */
export async function send(provider: string, http: HttpClient, req: Parameters<HttpClient['request']>[0]): Promise<HttpResponse> {
  try {
    return await http.request(req);
  } catch (err) {
    throw new EmailProviderError(provider, null, err instanceof Error && err.name === 'TimeoutError' ? 'timeout' : 'network_error');
  }
}

/** Shared HTTP status mapping: 429 / 5xx / 408 retry, other 4xx are permanent. */
export function statusError(provider: string, resp: HttpResponse, code: string): EmailProviderError | EmailRejectedError {
  if (resp.status === 429 || resp.status === 408 || resp.status >= 500) {
    const ra = Number(headerValue(resp.headers, 'retry-after'));
    return new EmailProviderError(provider, resp.status, code, Number.isFinite(ra) && ra > 0 ? ra : undefined);
  }
  return new EmailRejectedError(provider, resp.status, code);
}
