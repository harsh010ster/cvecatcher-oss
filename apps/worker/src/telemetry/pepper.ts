/**
 * The telemetry pepper in the worker. Same source as the API (apps/api hosted/compose.ts): the environment
 * (VC_TELEMETRY_PEPPER) wins, else the platform SecretStore entry `platform/telemetry.pepper`.
 *
 * The worker only reads it. The API creates the entry on its first start; if the worker also created one, two
 * processes starting together on a fresh database could each keep a different pepper and hash the same person to two
 * actors. Worker events today are system events (no actor), so a missing pepper costs nothing but a warning; the
 * resolver retries on the next call.
 */
import { actorHasher, MIN_PEPPER_BYTES, type ActorHasher } from '@cvecatcher/telemetry';
import type { Logger, SecretStore, TenantId } from '@cvecatcher/contracts';

/** SecretStore tenant for platform-wide secrets (= @cvecatcher/accounts PLATFORM_SECRET_TENANT, api PLATFORM_TENANT). */
export const TELEMETRY_PEPPER_TENANT: TenantId = 'platform';
export const TELEMETRY_PEPPER_SECRET = 'telemetry.pepper';
export const TELEMETRY_PEPPER_ENV = 'VC_TELEMETRY_PEPPER';

export interface TelemetryActorSource {
  /** The actor hasher, or null while no pepper exists yet (logged once per call, never the value). */
  actor(): Promise<ActorHasher | null>;
}

export function telemetryActorSource(o: { env: Record<string, string | undefined>; secrets: Pick<SecretStore, 'get'>; logger: Logger }): TelemetryActorSource {
  let cached: ActorHasher | null = null;
  return {
    async actor() {
      if (cached) return cached;
      const fromEnv = o.env[TELEMETRY_PEPPER_ENV]?.trim();
      let pepper: string | null = fromEnv || null;
      if (!pepper) {
        try {
          pepper = await o.secrets.get(TELEMETRY_PEPPER_TENANT, TELEMETRY_PEPPER_SECRET);
        } catch (e) {
          o.logger.warn('telemetry pepper unreadable', { secret: TELEMETRY_PEPPER_SECRET, error: e instanceof Error ? e.name : 'unknown' });
          return null;
        }
      }
      if (!pepper) {
        o.logger.warn('telemetry pepper not created yet (the API creates it on first start)', { secret: TELEMETRY_PEPPER_SECRET });
        return null;
      }
      if (Buffer.byteLength(pepper, 'utf8') < MIN_PEPPER_BYTES) {
        o.logger.warn('telemetry pepper too short; actors disabled', { secret: TELEMETRY_PEPPER_SECRET, minBytes: MIN_PEPPER_BYTES });
        return null;
      }
      cached = actorHasher(pepper);
      return cached;
    },
  };
}
