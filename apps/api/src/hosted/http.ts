/**
 * The hosted HTTP entry. In front of the API handler (server.ts createApiHandler):
 *   GET|POST /email/unsubscribe            one-click unsubscribe (RFC 8058), token-signed, no session
 *   POST     /email/webhooks/:provider     bounce/complaint webhooks (postmark|resend|ses), provider-signed, no session
 * Everything else goes to the API handler inside a per-request tenant slot (hosted/temporal.ts).
 * These routes live outside /v1 because the router authenticates every route it serves.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { Logger } from '@cvecatcher/contracts';
import { HttpError, readBody, sendJson } from '../http.js';
import type { ApiHandler } from '../server.js';
import { withRequestTenant } from './temporal.js';

/** The part of @cvecatcher/notify's EmailEndpoints the server uses. */
export interface EmailEndpointsLike {
  unsubscribe(req: EmailRequest): Promise<EmailReply>;
  webhook(provider: 'postmark' | 'resend' | 'ses', req: EmailRequest): Promise<EmailReply>;
}
interface EmailRequest { method: string; query: URLSearchParams; headers: Readonly<Record<string, string | undefined>>; body: string }
interface EmailReply { status: number; contentType: string; body: string }

export const EMAIL_UNSUBSCRIBE_PATH = '/email/unsubscribe';
export const EMAIL_WEBHOOK_PREFIX = '/email/webhooks/';
const EMAIL_PROVIDERS = ['postmark', 'resend', 'ses'] as const;
/** Provider webhooks batch a few events; unsubscribe forms are tiny. */
export const EMAIL_MAX_BODY_BYTES = 256 * 1024;

function headersOf(req: IncomingMessage): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(req.headers)) out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
  return out;
}

export function createHostedHandler(api: ApiHandler, email: EmailEndpointsLike | null, logger: Logger): ApiHandler {
  const log = logger.child({ component: 'email-http' });
  return (req, res) =>
    withRequestTenant(async () => {
      const url = new URL(req.url ?? '/', 'http://api.invalid');
      const path = url.pathname;
      const isUnsub = path === EMAIL_UNSUBSCRIBE_PATH;
      const provider = path.startsWith(EMAIL_WEBHOOK_PREFIX) ? path.slice(EMAIL_WEBHOOK_PREFIX.length) : null;
      if (!isUnsub && provider === null) return api(req, res);
      try {
        if (!email) throw new HttpError(404, 'not found');
        let reply: EmailReply;
        if (isUnsub) {
          if (req.method !== 'GET' && req.method !== 'POST') throw new HttpError(405, 'method not allowed');
          const body = req.method === 'POST' ? await readBody(req, EMAIL_MAX_BODY_BYTES) : '';
          reply = await email.unsubscribe({ method: req.method, query: url.searchParams, headers: headersOf(req), body });
        } else {
          if (!(EMAIL_PROVIDERS as readonly string[]).includes(provider!)) throw new HttpError(404, 'not found');
          if (req.method !== 'POST') throw new HttpError(405, 'method not allowed');
          const body = await readBody(req, EMAIL_MAX_BODY_BYTES);
          reply = await email.webhook(provider as (typeof EMAIL_PROVIDERS)[number], { method: 'POST', query: url.searchParams, headers: headersOf(req), body });
        }
        res.writeHead(reply.status, {
          'Content-Type': reply.contentType,
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
          ...(reply.contentType.startsWith('text/html') ? { 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'" } : {}),
        });
        res.end(reply.body);
      } catch (e) {
        if (e instanceof HttpError) {
          sendJson(res, e.status, { error: e.message });
          return;
        }
        log.error('email endpoint failed', { route: isUnsub ? 'unsubscribe' : 'webhook', error: e instanceof Error ? e.name : 'unknown' });
        sendJson(res, 500, { error: 'internal error' });
      }
    });
}

export function createHostedServer(handler: ApiHandler): Server {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    handler(req, res).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { error: 'internal error' });
    });
  });
  server.headersTimeout = 30_000;
  server.requestTimeout = 60_000;
  return server;
}
