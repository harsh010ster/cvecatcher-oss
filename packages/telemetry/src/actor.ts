/**
 * Pseudonymous actor ids: HMAC-SHA256(server pepper, user id), truncated to 128 bits. The pepper lives in the secret
 * store (never in the database), so a database reader cannot map an actor back to a user id by hashing guesses.
 * Erasure: recompute the actor for a user id and delete its rows (PgTelemetryStore.eraseActor).
 */
import { createHmac } from 'node:crypto';

export const MIN_PEPPER_BYTES = 32;

export type ActorHasher = (userId: string) => string;

export function actorHasher(pepper: string | Uint8Array): ActorHasher {
  const key = typeof pepper === 'string' ? Buffer.from(pepper, 'utf8') : Buffer.from(pepper);
  if (key.length < MIN_PEPPER_BYTES) throw new Error(`telemetry pepper must be at least ${MIN_PEPPER_BYTES} bytes`);
  return (userId: string) => {
    if (!userId) throw new Error('user id required');
    return createHmac('sha256', key).update(`actor:v1:${userId}`).digest('hex').slice(0, 32);
  };
}
