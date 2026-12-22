import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { Logger } from '@cvecatcher/contracts';
import { json, type BridgeResponse, type InboundRequest } from './types.js';

export interface RequestHandler {
  handle(req: InboundRequest): Promise<BridgeResponse>;
}

export interface WebhookRoutes {
  github?: RequestHandler;
  slack?: RequestHandler;
  registry?: RequestHandler;
  /**
   * Wave 13: handlers by path for every Git host (`HOST_WEBHOOK_PATHS`, from createHostWebhookHandlers). A host
   * handler for /webhooks/github replaces `github` (it also handles installation events and provider-aware routing).
   */
  hosts?: Readonly<Record<string, RequestHandler | undefined>>;
}

export const WEBHOOK_PATHS = {
  github: '/webhooks/github',
  slack: '/webhooks/slack/interactions',
  registry: '/webhooks/registry',
} as const;

/** Max accepted body (GitHub caps payloads at 25 MB; ours are far smaller in practice). */
export const DEFAULT_MAX_BODY_BYTES = 5 * 1024 * 1024;

/**
 * Framework-free dispatcher. Transport-independent so tests call it directly with raw bodies.
 * Handler exceptions become 500 with no detail in the response; the log has the error class only.
 */
export class WebhookBridge {
  constructor(private readonly routes: WebhookRoutes, private readonly logger: Logger) {}

  async dispatch(req: InboundRequest): Promise<BridgeResponse> {
    if (req.method === 'GET' && (req.path === '/healthz' || req.path === '/readyz')) return json(200, { ok: true });
    const handler =
      this.routes.hosts?.[req.path] ??
      (req.path === WEBHOOK_PATHS.github ? this.routes.github :
      req.path === WEBHOOK_PATHS.slack ? this.routes.slack :
      req.path === WEBHOOK_PATHS.registry ? this.routes.registry : undefined);
    if (!handler) return json(404, { error: 'not found' });
    if (req.method !== 'POST') return json(405, { error: 'method not allowed' });
    try {
      return await handler.handle(req);
    } catch (e) {
      this.logger.error('webhook handler failed', { path: req.path, error: e instanceof Error ? e.name : 'unknown' });
      return json(500, { error: 'internal error' });
    }
  }

  /** node:http server around dispatch(). */
  createServer(opts: { maxBodyBytes?: number } = {}): Server {
    const max = opts.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    return createServer((req, res) => {
      void this.serve(req, res, max);
    });
  }

  private async serve(req: IncomingMessage, res: ServerResponse, max: number) {
    const send = (r: BridgeResponse, extra: Record<string, string> = {}) => {
      if (res.headersSent) return;
      res.writeHead(r.status, { 'content-type': 'application/json', ...extra });
      res.end(JSON.stringify(r.body));
    };
    const declared = Number(req.headers['content-length'] ?? '0');
    if (declared > max) {
      send(json(413, { error: 'payload too large' }), { connection: 'close' });
      req.resume();
      return;
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let tooBig = false;
    try {
      for await (const chunk of req) {
        size += (chunk as Buffer).length;
        if (size > max) { tooBig = true; break; }
        chunks.push(chunk as Buffer);
      }
    } catch {
      send(json(400, { error: 'bad request' }));
      return;
    }
    if (tooBig) {
      send(json(413, { error: 'payload too large' }), { connection: 'close' });
      req.destroy();
      return;
    }
    const headers: Record<string, string | undefined> = {};
    for (const [k, v] of Object.entries(req.headers)) headers[k.toLowerCase()] = Array.isArray(v) ? v[0] : v;
    const url = new URL(req.url ?? '/', 'http://bridge.invalid');
    send(await this.dispatch({ method: req.method ?? 'GET', path: url.pathname, headers, rawBody: Buffer.concat(chunks) }));
  }
}
