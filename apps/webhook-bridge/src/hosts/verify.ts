/**
 * Webhook authenticity per Git host. Every check is constant-time on the secret-derived value.
 *
 * | host         | header                         | scheme                                            |
 * |--------------|--------------------------------|---------------------------------------------------|
 * | github       | X-Hub-Signature-256            | "sha256=" + HMAC-SHA256(secret, body) (reused)    |
 * | gitlab       | X-Gitlab-Token                 | shared secret token, compared as is               |
 * | bitbucket    | X-Hub-Signature                | "sha256=" + HMAC-SHA256(secret, body)             |
 * | azure-devops | Authorization                  | Basic base64(user:secret) set on the service hook |
 * | gitea        | X-Gitea-Signature              | hex HMAC-SHA256(secret, body), no prefix          |
 */
import { createHmac } from 'node:crypto';
import type { GitProviderKey } from '@cvecatcher/contracts';
import { safeEqual, verifyGitHubSignature } from '../signatures.js';

export type HostProvider = Exclude<GitProviderKey, 'generic'>;
export const HOST_PROVIDERS: readonly HostProvider[] = ['github', 'gitlab', 'bitbucket', 'azure-devops', 'gitea'];

type Headers = Record<string, string | undefined>;

const hmacHex = (secret: string, body: Buffer | string) => createHmac('sha256', secret).update(body).digest('hex');

export function verifyGitLabToken(secret: string, headers: Headers): boolean {
  const got = headers['x-gitlab-token'];
  return !!secret && !!got && safeEqual(got, secret);
}

export function verifyBitbucketSignature(secret: string, rawBody: Buffer, headers: Headers): boolean {
  const got = headers['x-hub-signature'];
  return !!secret && !!got && safeEqual(got, `sha256=${hmacHex(secret, rawBody)}`);
}

/** Azure DevOps service hooks send HTTP basic auth; the password is the secret, the user name is not checked unless given. */
export function verifyAzureDevOpsBasicAuth(secret: string, headers: Headers, expectedUser?: string): boolean {
  const h = headers['authorization'];
  if (!secret || !h || !/^Basic\s+/i.test(h)) return false;
  let decoded: string;
  try {
    decoded = Buffer.from(h.replace(/^Basic\s+/i, '').trim(), 'base64').toString('utf8');
  } catch {
    return false;
  }
  const i = decoded.indexOf(':');
  if (i < 0) return false;
  const userOk = expectedUser === undefined || safeEqual(decoded.slice(0, i), expectedUser);
  return safeEqual(decoded.slice(i + 1), secret) && userOk;
}

export function verifyGiteaSignature(secret: string, rawBody: Buffer, headers: Headers): boolean {
  const got = headers['x-gitea-signature'];
  return !!secret && !!got && safeEqual(got.toLowerCase(), hmacHex(secret, rawBody));
}

/** Dispatches to the host's scheme. */
export function verifyHostWebhook(provider: HostProvider, secret: string, rawBody: Buffer, headers: Headers): boolean {
  switch (provider) {
    case 'github':
      return verifyGitHubSignature(secret, rawBody, headers['x-hub-signature-256']);
    case 'gitlab':
      return verifyGitLabToken(secret, headers);
    case 'bitbucket':
      return verifyBitbucketSignature(secret, rawBody, headers);
    case 'azure-devops':
      return verifyAzureDevOpsBasicAuth(secret, headers);
    case 'gitea':
      return verifyGiteaSignature(secret, rawBody, headers);
  }
}

/** Delivery id per host, for replay detection (null when the host sends none). */
export function deliveryId(provider: HostProvider, headers: Headers, payload: unknown): string | null {
  const h = (k: string) => headers[k] ?? null;
  switch (provider) {
    case 'github':
      return h('x-github-delivery');
    case 'gitlab':
      return h('x-gitlab-event-uuid') ?? h('idempotency-key');
    case 'bitbucket':
      return h('x-request-uuid') ?? h('x-hook-uuid');
    case 'gitea':
      return h('x-gitea-delivery');
    case 'azure-devops': {
      // No delivery header: the event id in the body (signed by nothing, but stable across redeliveries).
      const id = (payload as { id?: unknown } | null)?.id;
      return typeof id === 'string' && id.length <= 100 ? id : null;
    }
  }
}

/** Test/client helpers producing what each host sends. */
export const signHost = {
  github: (secret: string, body: string | Buffer) => ({ 'x-hub-signature-256': `sha256=${hmacHex(secret, body)}` }),
  gitlab: (secret: string) => ({ 'x-gitlab-token': secret }),
  bitbucket: (secret: string, body: string | Buffer) => ({ 'x-hub-signature': `sha256=${hmacHex(secret, body)}` }),
  'azure-devops': (secret: string, user = 'cvecatcher') => ({ authorization: `Basic ${Buffer.from(`${user}:${secret}`).toString('base64')}` }),
  gitea: (secret: string, body: string | Buffer) => ({ 'x-gitea-signature': hmacHex(secret, body) }),
} as const;
