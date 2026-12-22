/**
 * Where the web server sends `/v1/...` requests: the real api (proxyUpstream, via the platform HttpClient) or an
 * in-process mock for local development (api/mock.ts).
 */
import type { HttpClient } from '@cvecatcher/contracts';

export interface UpstreamRequest {
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  /** Path and query, always starting with `/v1/`. */
  path: string;
  headers: Record<string, string>;
  body?: Uint8Array;
}

export interface UpstreamResponse {
  status: number;
  headers: Record<string, string>;
  body: Uint8Array;
}

export type ApiUpstream = (req: UpstreamRequest) => Promise<UpstreamResponse>;

/** Request headers passed on to the api. Auth (cookie, bearer, CSRF token) travels as-is; nothing else from the browser does. */
export const FORWARDED_REQUEST_HEADERS = ['accept', 'authorization', 'content-type', 'cookie', 'if-none-match', 'x-csrf-token'] as const;
/**
 * Response headers passed back to the browser. `location` and `set-cookie` carry the hosted sign-in: the api answers
 * provider start/callback and the magic link with a 302 plus the login or session cookie.
 */
export const FORWARDED_RESPONSE_HEADERS = ['cache-control', 'content-type', 'etag', 'location', 'set-cookie', 'www-authenticate'] as const;

export function proxyUpstream(apiUrl: string, http: HttpClient, timeoutMs = 15_000): ApiUpstream {
  const base = apiUrl.replace(/\/+$/, '');
  return async (req) => {
    const res = await http.request({
      method: req.method,
      url: base + req.path,
      headers: req.headers,
      ...(req.body && req.body.length ? { body: req.body } : {}),
      timeoutMs,
    });
    const headers: Record<string, string> = {};
    for (const k of FORWARDED_RESPONSE_HEADERS) {
      const v = res.headers[k];
      if (v !== undefined) headers[k] = v;
    }
    return { status: res.status, headers, body: res.body };
  };
}
