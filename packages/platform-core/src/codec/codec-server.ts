/**
 * Temporal codec server (https://docs.temporal.io/production-deployment/data-encryption):
 * the Temporal UI / tctl POST { payloads: [{ metadata: { k: base64 }, data: base64 }] } to /encode or /decode
 * with an X-Namespace header, and get the same shape back.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Payload, PayloadCodec } from '@temporalio/common';
import type { Logger } from '@cvecatcher/contracts';

export type CodecOperation = 'encode' | 'decode';

export interface CodecRequestContext {
  namespace: string;
  operation: CodecOperation;
}

/** Returns the codec for a Temporal namespace (one namespace per tenant), or null if unknown. */
export type CodecResolver = (namespace: string) => Promise<PayloadCodec | null> | PayloadCodec | null;

/** Decides whether this request may use the codec for this namespace. SSO/RBAC plugs in here later. */
export type CodecAuthorizer = (req: IncomingMessage, ctx: CodecRequestContext) => Promise<boolean> | boolean;

export interface CodecServerOptions {
  /** Origins allowed to call from a browser (the Temporal UI). Default: none (no CORS headers). */
  allowedOrigins?: string[];
  /** Max request body. Default 4 MiB (Temporal's default payload size limit is 2 MiB). */
  maxBodyBytes?: number;
  logger?: Logger;
}

export type CodecServerHandler = (req: IncomingMessage, res: ServerResponse) => Promise<void>;

interface JsonPayload {
  metadata?: Record<string, string> | null;
  data?: string | null;
}

class HttpError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

export function createCodecServerHandler(
  resolveCodec: CodecResolver,
  authorize: CodecAuthorizer,
  opts: CodecServerOptions = {},
): CodecServerHandler {
  const maxBody = opts.maxBodyBytes ?? 4 * 1024 * 1024;
  const allowed = new Set(opts.allowedOrigins ?? []);
  const logger = opts.logger?.child({ component: 'codec-server' });

  return async (req, res) => {
    const origin = typeof req.headers.origin === 'string' ? req.headers.origin : undefined;
    if (origin && allowed.has(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Namespace, Authorization');
      res.setHeader('Vary', 'Origin');
    }
    let operation: CodecOperation | undefined;
    let namespace: string | undefined;
    try {
      const path = new URL(req.url ?? '/', 'http://codec.invalid').pathname.replace(/\/+$/, '');
      if (path.endsWith('/encode')) operation = 'encode';
      else if (path.endsWith('/decode')) operation = 'decode';
      else throw new HttpError(404, 'not found');
      if (req.method === 'OPTIONS') {
        res.writeHead(204).end();
        return;
      }
      if (req.method !== 'POST') {
        res.setHeader('Allow', 'POST, OPTIONS');
        throw new HttpError(405, 'method not allowed');
      }
      const ns = req.headers['x-namespace'];
      namespace = typeof ns === 'string' ? ns.trim() : '';
      if (!namespace) throw new HttpError(400, 'X-Namespace header required');
      if (!(await authorize(req, { namespace, operation }))) throw new HttpError(403, 'forbidden');
      const codec = await resolveCodec(namespace);
      if (!codec) throw new HttpError(404, 'unknown namespace');

      const payloads = parseBody(await readBody(req, maxBody));
      let out: Payload[];
      try {
        out = operation === 'encode' ? await codec.encode(payloads) : await codec.decode(payloads);
      } catch (e) {
        // Do not echo codec errors: they could hint at key state. Log the type only.
        logger?.warn('codec operation failed', { namespace, operation, error: e instanceof Error ? e.name : 'unknown' });
        throw new HttpError(400, `${operation} failed`);
      }
      sendJson(res, 200, { payloads: out.map(toJson) });
    } catch (e) {
      if (e instanceof HttpError) {
        if (e.status === 403) logger?.warn('codec request denied', { namespace, operation });
        sendJson(res, e.status, { error: e.message });
        return;
      }
      logger?.error('codec server error', { namespace, operation, error: e instanceof Error ? e.name : 'unknown' });
      sendJson(res, 500, { error: 'internal error' });
    }
  };
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  if (res.headersSent) return;
  const text = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }).end(text);
}

async function readBody(req: IncomingMessage, max: number): Promise<string> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const b = typeof chunk === 'string' ? Buffer.from(chunk) : (chunk as Buffer);
    size += b.length;
    if (size > max) throw new HttpError(413, 'payload too large');
    chunks.push(b);
  }
  return Buffer.concat(chunks).toString('utf8');
}

function parseBody(text: string): Payload[] {
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    throw new HttpError(400, 'invalid JSON');
  }
  const payloads = (body as { payloads?: unknown } | null)?.payloads;
  if (!Array.isArray(payloads)) throw new HttpError(400, 'body must be { payloads: [...] }');
  return payloads.map((p) => fromJson(p));
}

const B64 = /^[A-Za-z0-9+/_-]*={0,2}$/;

function b64(value: unknown): Uint8Array {
  if (typeof value !== 'string' || !B64.test(value)) throw new HttpError(400, 'invalid base64');
  return new Uint8Array(Buffer.from(value, 'base64'));
}

function fromJson(p: unknown): Payload {
  if (!p || typeof p !== 'object') throw new HttpError(400, 'invalid payload');
  const jp = p as JsonPayload;
  const out: Payload = {};
  if (jp.metadata != null) {
    if (typeof jp.metadata !== 'object' || Array.isArray(jp.metadata)) throw new HttpError(400, 'invalid metadata');
    out.metadata = Object.fromEntries(Object.entries(jp.metadata).map(([k, v]) => [k, b64(v)]));
  }
  if (jp.data != null) out.data = b64(jp.data);
  return out;
}

function toJson(p: Payload): JsonPayload {
  const out: JsonPayload = {};
  if (p.metadata) {
    out.metadata = Object.fromEntries(
      Object.entries(p.metadata)
        .filter((e): e is [string, Uint8Array] => e[1] != null)
        .map(([k, v]) => [k, Buffer.from(v).toString('base64')]),
    );
  }
  if (p.data) out.data = Buffer.from(p.data).toString('base64');
  return out;
}
