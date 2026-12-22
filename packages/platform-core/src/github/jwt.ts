import { createSign } from 'node:crypto';

const b64url = (buf: Buffer | string): string => Buffer.from(buf).toString('base64url');

/**
 * GitHub App JWT (RS256). GitHub allows at most 10 minutes; we back-date `iat` by 60s for clock skew
 * and expire after 9 minutes. The private key never leaves this function and is never logged.
 */
export function createAppJwt(appId: string, privateKeyPem: string, now: Date): string {
  const nowSec = Math.floor(now.getTime() / 1000);
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = b64url(JSON.stringify({ iat: nowSec - 60, exp: nowSec + 9 * 60, iss: appId }));
  const signer = createSign('RSA-SHA256');
  signer.update(`${header}.${payload}`);
  signer.end();
  return `${header}.${payload}.${b64url(signer.sign(privateKeyPem))}`;
}
