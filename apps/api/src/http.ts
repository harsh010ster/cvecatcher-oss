/**
 * Minimal routing and JSON helpers on top of node:http. No framework: the surface is small and every route
 * declares its permission explicitly, so an unguarded route cannot be added by accident (see router.ts).
 */
import type { IncomingMessage, ServerResponse } from 'node:http';

export class HttpError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly details?: unknown,
  ) {
    super(message);
    this.name = 'HttpError';
  }
}

export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024;

/** Headers every response carries: JSON API, never cached, never sniffed or framed. */
const BASE_HEADERS: Record<string, string> = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
};

export function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  if (res.headersSent) return;
  const text = JSON.stringify(body);
  res.writeHead(status, { ...BASE_HEADERS, 'Content-Type': 'application/json; charset=utf-8', ...headers }).end(text);
}

export function sendText(res: ServerResponse, status: number, contentType: string, body: string, headers: Record<string, string> = {}): void {
  if (res.headersSent) return;
  res.writeHead(status, { ...BASE_HEADERS, 'Content-Type': contentType, ...headers }).end(body);
}

/** Binary body (the SBOM bundle zip). */
export function sendBytes(res: ServerResponse, status: number, contentType: string, body: Uint8Array, headers: Record<string, string> = {}): void {
  if (res.headersSent) return;
  res.writeHead(status, { ...BASE_HEADERS, 'Content-Type': contentType, 'Content-Length': String(body.byteLength), ...headers }).end(Buffer.from(body.buffer, body.byteOffset, body.byteLength));
}

export async function readBody(req: IncomingMessage, maxBytes = DEFAULT_MAX_BODY_BYTES): Promise<string> {
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > maxBytes) throw new HttpError(413, 'payload too large');
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const b = typeof chunk === 'string' ? Buffer.from(chunk) : (chunk as Buffer);
    size += b.length;
    if (size > maxBytes) throw new HttpError(413, 'payload too large');
    chunks.push(b);
  }
  return Buffer.concat(chunks).toString('utf8');
}

export async function readJson(req: IncomingMessage, maxBytes?: number): Promise<unknown> {
  const ct = String(req.headers['content-type'] ?? '');
  if (!/^application\/(.+\+)?json\b/i.test(ct)) throw new HttpError(415, 'content-type must be application/json');
  const text = await readBody(req, maxBytes);
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new HttpError(400, 'invalid JSON body');
  }
}

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

export function requireRecord(v: unknown, what = 'body'): Record<string, unknown> {
  if (!isRecord(v)) throw new HttpError(400, `${what} must be a JSON object`);
  return v;
}

/** Comma-separated and repeated query params, de-duplicated, order preserved. */
export function listParam(url: URL, name: string): string[] {
  const out: string[] = [];
  for (const v of url.searchParams.getAll(name)) for (const p of v.split(',')) if (p.trim() && !out.includes(p.trim())) out.push(p.trim());
  return out;
}

export function intParam(url: URL, name: string, dflt: number, min: number, max: number): number {
  const raw = url.searchParams.get(name);
  if (raw === null || raw === '') return dflt;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) throw new HttpError(400, `${name} must be an integer between ${min} and ${max}`);
  return n;
}

export function oneOfParam<T extends string>(values: string[], allowed: readonly T[], name: string): T[] {
  for (const v of values) if (!allowed.includes(v as T)) throw new HttpError(400, `${name} must be one of ${allowed.join(', ')}`);
  return values as T[];
}

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;
/** Validates an ISO-8601 timestamp and normalises it to UTC milliseconds. */
export function isoParam(v: unknown, name: string): string {
  if (typeof v !== 'string' || !ISO.test(v) || Number.isNaN(Date.parse(v))) throw new HttpError(400, `${name} must be an ISO-8601 timestamp`);
  return new Date(v).toISOString();
}
