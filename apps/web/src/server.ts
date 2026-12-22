/**
 * node:http server for the dashboard:
 *   GET /healthz      liveness (always 200 while the process serves)
 *   GET /readyz       200 once the static bundle is built and an api upstream is configured, else 503
 *   /v1/*             forwarded to the api upstream (VC_API_URL is cluster-internal, so the browser cannot call it)
 *   GET /v1/auth/email/verify  (an old e-mailed link) 303 to the landing page /sign-in/email?token=, never forwarded:
 *                     only the landing page's POST below may use the token (WP-117, PR #104 finding B).
 *   POST /auth/email/verify  the magic-link landing page's form: forwards the token to POST /v1/auth/email/verify
 *                     ({ token }, JSON; WP-120) and passes the api's 302 + session cookie back. The emailed link opens a page that only POSTs on a
 *                     click, so corporate link scanners that GET every URL cannot burn the one-time token.
 *   everything else   static bundle; unknown extension-less paths fall back to index.html (SPA)
 * Strict security headers on every response; the CSP allows same-origin scripts, styles and fetches only, so no
 * third-party (tracking) script can load.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize, sep } from 'node:path';
import type { Logger } from '@cvecatcher/contracts';
import { FORWARDED_REQUEST_HEADERS, type ApiUpstream, type UpstreamRequest } from './upstream.js';

export interface WebServerOptions {
  /** Directory holding index.html and assets/; undefined until the bundle is built. */
  staticDir: () => string | undefined;
  /** Undefined when VC_API_URL is not configured: /v1 then answers 503 and /readyz stays 503. */
  upstream?: ApiUpstream;
  logger: Logger;
  /** Max request body forwarded to the api. Default 1 MiB. */
  maxBodyBytes?: number;
  /**
   * This server sits behind our own ingress (Caddy), which appends the client address to X-Forwarded-For:
   * pass that header on unchanged. Otherwise the socket address is the client and any X-Forwarded-For sent by the
   * browser is dropped. Either way the api (VC_TRUST_PROXY) rate-limits sign-in per client, not per web server.
   * Default: VC_TRUST_PROXY from the process environment.
   */
  trustProxy?: boolean;
}

/** The X-Forwarded-For to send to the api: its last entry is the client (see WebServerOptions.trustProxy). */
export function forwardedFor(req: IncomingMessage, trustProxy: boolean): string | undefined {
  const socket = req.socket.remoteAddress;
  if (!trustProxy) return socket;
  const xff = req.headers['x-forwarded-for'];
  const incoming = (Array.isArray(xff) ? xff.join(',') : xff ?? '').split(',').map((v) => v.trim()).filter(Boolean);
  return incoming.length ? incoming.join(', ') : socket;
}

export const SECURITY_HEADERS: Readonly<Record<string, string>> = {
  'content-security-policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), interest-cohort=()',
};

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.woff2': 'font/woff2',
};

/**
 * WP-140 (QA S6): a person who clicks "Sign in with GitHub" while the API is down gets a page in plain words, not
 * `{"error":"api unavailable"}`. Only for browser page loads (GET/HEAD that accept HTML); API calls keep the JSON.
 */
export function wantsPage(req: Pick<IncomingMessage, 'method' | 'headers'>): boolean {
  const accept = req.headers['accept'];
  return (req.method === 'GET' || req.method === 'HEAD') && typeof accept === 'string' && /\btext\/html\b/.test(accept);
}

export const API_DOWN_PAGE = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign-in is not available right now · cvecatcher</title><meta name="robots" content="noindex"></head>
<body><main>
<h1>Sign-in is not available right now</h1>
<p>Our server is not answering at the moment. This is on our side, not yours.</p>
<p>Please try again in a minute.</p>
<p><a href="/">Back to cvecatcher</a></p>
</main></body></html>
`;

/** Where the magic-link landing page posts its token. */
export const MAGIC_LINK_VERIFY_PATH = '/auth/email/verify';
/** The api route that spends a magic-link token (called by this server only). */
export const MAGIC_LINK_API_VERIFY_PATH = '/v1/auth/email/verify';
/** The web app's scanner-safe landing page the e-mail links to (apps/web/src/client/views/auth.ts). */
export const MAGIC_LINK_LANDING_PATH = '/sign-in/email';
const MAGIC_TOKEN = /^[A-Za-z0-9._~-]{8,512}$/;

function originHost(origin: string): string | undefined {
  try {
    return new URL(origin).host;
  } catch {
    return undefined;
  }
}

const API_METHODS = new Set<UpstreamRequest['method']>(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);

function send(res: ServerResponse, status: number, headers: Record<string, string>, body?: string | Uint8Array, head = false): void {
  res.writeHead(status, { ...SECURITY_HEADERS, ...headers });
  res.end(head ? undefined : body);
}

const json = (res: ServerResponse, status: number, body: unknown) => send(res, status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' }, JSON.stringify(body));

async function readBody(req: IncomingMessage, max: number): Promise<Uint8Array | 'too-large'> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const b = chunk as Buffer;
    size += b.length;
    if (size > max) return 'too-large';
    chunks.push(b);
  }
  return new Uint8Array(Buffer.concat(chunks));
}

export function createWebHandler(opts: WebServerOptions): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const log = opts.logger;
  const maxBody = opts.maxBodyBytes ?? 1024 * 1024;
  const trustProxy = opts.trustProxy ?? ['1', 'true', 'on', 'yes'].includes((process.env['VC_TRUST_PROXY'] ?? '').trim().toLowerCase());
  const withClient = (req: IncomingMessage, headers: Record<string, string>) => {
    const xff = forwardedFor(req, trustProxy);
    if (xff) headers['x-forwarded-for'] = xff;
    return headers;
  };

  const proxy = async (req: IncomingMessage, res: ServerResponse, path: string) => {
    const method = (req.method ?? 'GET') as UpstreamRequest['method'];
    if (!API_METHODS.has(method)) return json(res, 405, { error: 'method not allowed' });
    const page = wantsPage(req);
    const down = (status: number, err: string) =>
      page
        ? send(res, status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'retry-after': '60' }, API_DOWN_PAGE, req.method === 'HEAD')
        : json(res, status, { error: err });
    if (!opts.upstream) return down(503, 'api not configured');
    const headers: Record<string, string> = {};
    for (const k of FORWARDED_REQUEST_HEADERS) {
      const v = req.headers[k];
      if (typeof v === 'string') headers[k] = v;
    }
    withClient(req, headers);
    let body: Uint8Array | undefined;
    if (method !== 'GET' && method !== 'DELETE') {
      const b = await readBody(req, maxBody);
      if (b === 'too-large') return json(res, 413, { error: 'request body too large' });
      body = b;
    }
    const started = Date.now();
    try {
      const up = await opts.upstream({ method, path, headers, ...(body ? { body } : {}) });
      // Path only (no query string, no headers): queries may carry team names, headers carry credentials.
      log.debug('api request forwarded', { method, path: path.split('?')[0], status: up.status, ms: Date.now() - started });
      // A gateway in front of a stopped API answers 502-504 itself: a page load gets the plain page too.
      if (page && up.status >= 502 && up.status <= 504) return down(up.status, 'api unavailable');
      send(res, up.status, up.headers, up.body);
    } catch (e) {
      log.warn('api upstream failed', { method, path: path.split('?')[0], error: e instanceof Error ? e.name : 'unknown' });
      down(502, 'api unavailable');
    }
  };

  const serveStatic = async (req: IncomingMessage, res: ServerResponse, pathname: string) => {
    const head = req.method === 'HEAD';
    if (req.method !== 'GET' && !head) return send(res, 405, { allow: 'GET, HEAD', 'content-type': 'text/plain; charset=utf-8' }, 'Method not allowed');
    const dir = opts.staticDir();
    if (!dir) return send(res, 503, { 'content-type': 'text/plain; charset=utf-8', 'retry-after': '1' }, 'Starting up', head);
    let decoded: string;
    try {
      decoded = decodeURIComponent(pathname);
    } catch {
      return send(res, 400, { 'content-type': 'text/plain; charset=utf-8' }, 'Bad request', head);
    }
    const rel = normalize(decoded).replace(/^([/\\])+/, '');
    const root = normalize(dir + sep);
    let file = join(root, rel);
    if (decoded.includes('\0') || (rel !== '' && !file.startsWith(root))) return send(res, 404, { 'content-type': 'text/plain; charset=utf-8' }, 'Not found', head);
    let ext = extname(file);
    if (!ext || rel === '') {
      file = join(root, 'index.html');
      ext = '.html';
    }
    try {
      const st = await stat(file);
      if (!st.isFile()) throw new Error('not a file');
    } catch {
      return send(res, 404, { 'content-type': 'text/plain; charset=utf-8' }, 'Not found', head);
    }
    const body = await readFile(file);
    const immutable = rel.startsWith(`assets${sep}`) || rel.startsWith('assets/');
    send(res, 200, { 'content-type': MIME[ext] ?? 'application/octet-stream', 'cache-control': immutable ? 'public, max-age=31536000, immutable' : 'no-cache' }, body, head);
  };

  /** Magic-link sign-in: a same-origin form POST {token} becomes the api's POST verify, whose 302 + cookie we pass on. */
  const verifyMagicLink = async (req: IncomingMessage, res: ServerResponse) => {
    if (!opts.upstream) return json(res, 503, { error: 'api not configured' });
    // Login CSRF: only this app's own page may post a token (browsers always send Origin on a form POST).
    const origin = req.headers.origin;
    const host = req.headers.host;
    if (typeof origin !== 'string' || !host || originHost(origin) !== host) return send(res, 403, { 'content-type': 'text/plain; charset=utf-8' }, 'Forbidden');
    const b = await readBody(req, 8 * 1024);
    if (b === 'too-large') return json(res, 413, { error: 'request body too large' });
    const token = new URLSearchParams(new TextDecoder().decode(b)).get('token') ?? '';
    if (!MAGIC_TOKEN.test(token)) return send(res, 303, { location: '/sign-in?error=link_invalid', 'cache-control': 'no-store' });
    const headers: Record<string, string> = { accept: 'application/json', 'content-type': 'application/json' };
    if (typeof req.headers.cookie === 'string') headers['cookie'] = req.headers.cookie;
    withClient(req, headers);
    try {
      const up = await opts.upstream({ method: 'POST', path: MAGIC_LINK_API_VERIFY_PATH, headers, body: new TextEncoder().encode(JSON.stringify({ token })) });
      log.debug('magic link forwarded', { status: up.status });
      // 303: the browser follows with a GET (a 302 after POST is ambiguous).
      const status = up.status === 302 || up.status === 301 ? 303 : up.status;
      send(res, status, { ...up.headers, 'cache-control': 'no-store' }, up.body);
    } catch (e) {
      log.warn('api upstream failed', { method: 'POST', path: MAGIC_LINK_API_VERIFY_PATH, error: e instanceof Error ? e.name : 'unknown' });
      send(res, 303, { location: '/sign-in?error=unavailable', 'cache-control': 'no-store' });
    }
  };

  return async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://web.invalid');
    const p = url.pathname;
    try {
      if (p === '/healthz') return json(res, 200, { status: 'ok' });
      if (p === '/readyz') {
        const problems: string[] = [];
        if (!opts.staticDir()) problems.push('static bundle not built');
        if (!opts.upstream) problems.push('VC_API_URL not configured');
        return json(res, problems.length ? 503 : 200, problems.length ? { status: 'not ready', problems } : { status: 'ready' });
      }
      if (p === MAGIC_LINK_API_VERIFY_PATH && (req.method === 'GET' || req.method === 'HEAD')) {
        // Never spend the token on a GET (link scanners): show the landing page, whose button POSTs it.
        const token = url.searchParams.get('token');
        const to = token && MAGIC_TOKEN.test(token) ? `${MAGIC_LINK_LANDING_PATH}?token=${encodeURIComponent(token)}` : '/sign-in?error=link_invalid';
        return send(res, 303, { location: to, 'cache-control': 'no-store' }, undefined, req.method === 'HEAD');
      }
      if (p === '/v1' || p.startsWith('/v1/')) return await proxy(req, res, p + url.search);
      if (p === MAGIC_LINK_VERIFY_PATH) {
        if (req.method !== 'POST') return send(res, 405, { allow: 'POST', 'content-type': 'text/plain; charset=utf-8' }, 'Method not allowed');
        return await verifyMagicLink(req, res);
      }
      return await serveStatic(req, res, p);
    } catch (e) {
      log.error('web request failed', { path: p, error: e instanceof Error ? e.name : 'unknown' });
      if (!res.headersSent) json(res, 500, { error: 'internal error' });
      else res.end();
    }
  };
}

export function createWebServer(opts: WebServerOptions): Server {
  const handler = createWebHandler(opts);
  return createServer((req, res) => void handler(req, res));
}
