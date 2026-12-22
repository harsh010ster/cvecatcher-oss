/**
 * Minimal routed HTTP mock on node:http. Listens on 127.0.0.1 with a random port, records every call
 * (with credentials redacted) and serves canned responses. Subclasses add API-specific routes.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { sha256Hex } from '@cvecatcher/contracts';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface MockRequest {
  method: HttpMethod;
  path: string;
  query: Record<string, string>;
  /** Lower-cased header names. Includes the raw Authorization header (never recorded, see RecordedCall). */
  headers: Record<string, string>;
  params: Record<string, string>;
  rawBody: string;
  /** Parsed JSON body, or the decoded form body for application/x-www-form-urlencoded, else undefined. */
  body: unknown;
  /** Bearer/token credential from the Authorization header, if any. */
  token: string | null;
}

export interface MockResponse {
  status?: number;
  headers?: Record<string, string>;
  /** Objects are JSON-encoded. */
  body?: unknown;
}

export type MockHandler = (req: MockRequest) => MockResponse | Promise<MockResponse>;

export interface RecordedCall {
  method: HttpMethod;
  path: string;
  query: Record<string, string>;
  /** Headers with authorization/cookie values replaced by "[REDACTED]". */
  headers: Record<string, string>;
  /** First 12 hex chars of sha256(token): lets tests assert which credential was used without storing it. */
  tokenFingerprint: string | null;
  body: unknown;
  status: number;
  /** Route pattern that served the call, or null for 404s. */
  route: string | null;
}

interface Route {
  method: HttpMethod;
  pattern: string;
  re: RegExp;
  names: string[];
  handler: MockHandler;
}

const SENSITIVE_HEADERS = new Set(['authorization', 'cookie', 'proxy-authorization', 'x-slack-signature']);

export function tokenFingerprint(token: string): string {
  return sha256Hex(token).slice(0, 12);
}

/** "/repos/:owner/:repo/contents/*path" -> RegExp with named captures. */
function compile(pattern: string): { re: RegExp; names: string[] } {
  const names: string[] = [];
  const src = pattern
    .split('/')
    .map((seg) => {
      if (seg.startsWith(':')) { names.push(seg.slice(1)); return '([^/]+)'; }
      if (seg.startsWith('*')) { names.push(seg.slice(1) || 'rest'); return '(.*)'; }
      return seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    })
    .join('/');
  return { re: new RegExp(`^${src}/?$`), names };
}

function parseBody(raw: string, contentType: string): unknown {
  if (!raw) return undefined;
  if (contentType.includes('application/json')) {
    try { return JSON.parse(raw) as unknown; } catch { return raw; }
  }
  if (contentType.includes('application/x-www-form-urlencoded')) return Object.fromEntries(new URLSearchParams(raw));
  try { return JSON.parse(raw) as unknown; } catch { return raw; }
}

export class MockHttpServer {
  readonly calls: RecordedCall[] = [];
  private readonly routes: Route[] = [];
  private server: Server | null = null;
  private baseUrl = '';
  private readonly overrides: { method: HttpMethod; pattern: string; response: MockResponse; remaining: number }[] = [];

  constructor(readonly name = 'mock') {}

  /** Base URL without a trailing slash, e.g. "http://127.0.0.1:54321". Throws before start(). */
  get url(): string {
    if (!this.server) throw new Error(`${this.name}: not started`);
    return this.baseUrl;
  }

  get port(): number {
    return Number(new URL(this.url).port);
  }

  /** Registers a route. Routes added later take precedence, so tests can override defaults. */
  route(method: HttpMethod, pattern: string, handler: MockHandler): this {
    const { re, names } = compile(pattern);
    this.routes.unshift({ method, pattern, re, names, handler });
    return this;
  }

  /** Serves `response` for the next `times` calls matching method + route pattern, then falls back to the route. */
  failNext(method: HttpMethod, pattern: string, response: MockResponse, times = 1): this {
    this.overrides.push({ method, pattern, response, remaining: times });
    return this;
  }

  /** Calls whose path matches `pattern` (same syntax as route()) and, optionally, method. */
  callsTo(pattern: string, method?: HttpMethod): RecordedCall[] {
    const { re } = compile(pattern);
    return this.calls.filter((c) => re.test(c.path) && (!method || c.method === method));
  }

  reset(): void {
    this.calls.length = 0;
    this.overrides.length = 0;
  }

  async start(): Promise<this> {
    if (this.server) return this;
    const server = createServer((req, res) => { void this.handle(req, res); });
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address() as AddressInfo;
    this.server = server;
    this.baseUrl = `http://127.0.0.1:${addr.port}`;
    return this;
  }

  async close(): Promise<void> {
    const s = this.server;
    if (!s) return;
    this.server = null;
    s.closeAllConnections();
    await new Promise<void>((resolve, reject) => s.close((err) => (err ? reject(err) : resolve())));
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const rawBody = Buffer.concat(chunks).toString('utf8');
    const url = new URL(req.url ?? '/', 'http://mock.local');
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) if (v !== undefined) headers[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
    const auth = headers['authorization'] ?? '';
    const token = /^(?:Bearer|token)\s+(.+)$/i.exec(auth)?.[1]?.trim() ?? null;
    const method = (req.method ?? 'GET').toUpperCase() as HttpMethod;
    const body = parseBody(rawBody, headers['content-type'] ?? '');
    const request: MockRequest = { method, path: url.pathname, query: Object.fromEntries(url.searchParams), headers, params: {}, rawBody, body, token };

    let response: MockResponse;
    let routePattern: string | null = null;
    const route = this.routes.find((r) => r.method === method && r.re.test(url.pathname));
    if (route) {
      routePattern = route.pattern;
      const m = route.re.exec(url.pathname)!;
      request.params = Object.fromEntries(route.names.map((n, i) => [n, decodeURIComponent(m[i + 1] ?? '')]));
      const override = this.overrides.find((o) => o.method === method && o.pattern === route.pattern && o.remaining > 0);
      try {
        if (override) { override.remaining--; response = override.response; }
        else response = await route.handler(request);
      } catch (err) {
        response = { status: 500, body: { message: err instanceof Error ? err.message : String(err) } };
      }
    } else {
      response = this.notFound(request);
    }

    const status = response.status ?? 200;
    this.calls.push({
      method, path: url.pathname, query: request.query,
      headers: Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, SENSITIVE_HEADERS.has(k) ? '[REDACTED]' : v])),
      tokenFingerprint: token ? tokenFingerprint(token) : null,
      body, status, route: routePattern,
    });
    const isString = typeof response.body === 'string';
    const payload = response.body === undefined ? '' : isString ? (response.body as string) : JSON.stringify(response.body);
    res.writeHead(status, { 'content-type': isString ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8', ...response.headers });
    res.end(status === 204 ? undefined : payload);
  }

  /** Response for unrouted requests. */
  protected notFound(_req: MockRequest): MockResponse {
    return { status: 404, body: { message: 'Not Found' } };
  }
}
