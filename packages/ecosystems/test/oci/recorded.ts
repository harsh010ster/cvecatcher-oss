/**
 * Test-only HttpClient: like RecordedHttpClient, but the key also includes the Authorization header,
 * because the Registry v2 flow sends the same URL twice (anonymous -> 401 challenge, then with a bearer token).
 * Key format: "METHOD URL" or "METHOD URL | Bearer <token>".
 */
import type { HttpClient } from '@cvecatcher/contracts';

export type Recording = { status?: number; body: string | object; headers?: Record<string, string> };

export class AuthAwareRecordedHttpClient implements HttpClient {
  readonly requests: string[] = [];
  constructor(private readonly recordings: Record<string, Recording>) {}
  async request(req: Parameters<HttpClient['request']>[0]) {
    const auth = Object.entries(req.headers ?? {}).find(([k]) => k.toLowerCase() === 'authorization')?.[1];
    const key = auth ? `${req.method} ${req.url} | ${auth}` : `${req.method} ${req.url}`;
    this.requests.push(key);
    const r = this.recordings[key];
    if (!r) throw new Error(`AuthAwareRecordedHttpClient: no recording for ${key}`);
    const body = typeof r.body === 'string' ? r.body : JSON.stringify(r.body);
    return { status: r.status ?? 200, headers: r.headers ?? {}, body: new TextEncoder().encode(body) };
  }
}
