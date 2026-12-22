/**
 * Cookies for the hosted web app.
 * - `__Host-vc_session`: "<access JWT>~<refresh token>", httpOnly, Secure, SameSite=Lax, Path=/, 30 days. One cookie
 *   so every response sets at most one cookie (the router's Reply headers hold one value per name).
 * - `__Secure-vc_login`: sealed OAuth state (state, PKCE verifier, nonce, return path), Path=/v1/auth, 10 minutes.
 * The __Host-/__Secure- prefixes make browsers refuse the cookie over http or from a sibling subdomain.
 */
import type { IncomingMessage } from 'node:http';

export const SESSION_COOKIE = '__Host-vc_session';
export const LOGIN_COOKIE = '__Secure-vc_login';
export const CSRF_HEADER = 'x-csrf-token';

export function readCookies(req: IncomingMessage): Map<string, string> {
  const out = new Map<string, string>();
  const raw = req.headers.cookie;
  if (typeof raw !== 'string' || raw.length > 16 * 1024) return out;
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i <= 0) continue;
    const name = part.slice(0, i).trim();
    if (!out.has(name)) out.set(name, part.slice(i + 1).trim());
  }
  return out;
}

export interface CookieOptions {
  maxAgeSec: number;
  path?: string;
}

const COOKIE_VALUE = /^[A-Za-z0-9._~-]*$/;

export function serializeCookie(name: string, value: string, o: CookieOptions): string {
  if (!COOKIE_VALUE.test(value)) throw new Error('cookie value has characters outside the safe set');
  return `${name}=${value}; Path=${o.path ?? '/'}; Max-Age=${Math.max(0, Math.floor(o.maxAgeSec))}; HttpOnly; Secure; SameSite=Lax`;
}

export function clearCookie(name: string, path = '/'): string {
  return serializeCookie(name, '', { maxAgeSec: 0, path });
}

export function sessionCookieValue(token: string, refreshToken: string): string {
  return `${token}~${refreshToken}`;
}

export function parseSessionCookie(v: string | undefined): { token: string; refreshToken: string } | null {
  if (!v) return null;
  const i = v.indexOf('~');
  if (i <= 0 || i === v.length - 1) return null;
  return { token: v.slice(0, i), refreshToken: v.slice(i + 1) };
}
