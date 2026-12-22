import { createHmac, timingSafeEqual } from 'node:crypto';

/** Constant-time comparison of two strings (false on length mismatch, without early exit on content). */
export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  if (ab.length !== bb.length) {
    timingSafeEqual(ab, ab); // keep timing roughly uniform
    return false;
  }
  return timingSafeEqual(ab, bb);
}

const hmacHex = (secret: string, data: Buffer | string) => createHmac('sha256', secret).update(data).digest('hex');

/** GitHub: X-Hub-Signature-256 = "sha256=" + HMAC-SHA256(secret, raw body). */
export function verifyGitHubSignature(secret: string, rawBody: Buffer, header: string | undefined): boolean {
  if (!secret || !header) return false;
  return safeEqual(header, `sha256=${hmacHex(secret, rawBody)}`);
}

export type SlackVerification = { ok: true } | { ok: false; reason: 'missing' | 'stale' | 'mismatch' };

/**
 * Slack v0 signing: X-Slack-Signature = "v0=" + HMAC-SHA256(secret, "v0:{timestamp}:{raw body}"),
 * and X-Slack-Request-Timestamp must be within `windowSec` (default 5 minutes) of now (replay protection).
 */
export function verifySlackSignature(
  secret: string,
  rawBody: Buffer,
  timestampHeader: string | undefined,
  signatureHeader: string | undefined,
  now: Date,
  windowSec = 300,
): SlackVerification {
  if (!secret || !timestampHeader || !signatureHeader || !/^\d{1,12}$/.test(timestampHeader)) return { ok: false, reason: 'missing' };
  if (Math.abs(Math.floor(now.getTime() / 1000) - Number(timestampHeader)) > windowSec) return { ok: false, reason: 'stale' };
  const base = Buffer.concat([Buffer.from(`v0:${timestampHeader}:`, 'utf8'), rawBody]);
  return safeEqual(signatureHeader, `v0=${hmacHex(secret, base)}`) ? { ok: true } : { ok: false, reason: 'mismatch' };
}

/** Registry webhooks (our own generic format): X-Cvecatcher-Signature-256 = "sha256=" + HMAC-SHA256(secret, raw body). */
export const verifyRegistrySignature = verifyGitHubSignature;

/** Test/client helpers for producing signatures. */
export function signGitHub(secret: string, rawBody: Buffer | string): string {
  return `sha256=${hmacHex(secret, rawBody)}`;
}
export function signSlack(secret: string, timestampSec: number, rawBody: Buffer | string): string {
  return `v0=${hmacHex(secret, `v0:${timestampSec}:${rawBody.toString()}`)}`;
}
