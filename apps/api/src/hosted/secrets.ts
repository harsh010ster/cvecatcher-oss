/**
 * Resolves the hosted product's secrets at start-up (config.ts HostedSecretRef). The environment wins (the
 * deploy injects it from its secret manager); else the SecretStore entry in the platform tenant; else, for keys only we
 * use, a random value is created once. Missing secrets are collected and reported together. Values are never logged.
 */
import { randomBytes } from 'node:crypto';
import type { Logger, SecretStore, TenantId } from '@cvecatcher/contracts';
import { DeploymentConfigError } from '@cvecatcher/platform-core';
import type { HostedSecretRef } from '../config.js';

/** SecretStore tenant for platform-wide secrets (same as @cvecatcher/accounts PLATFORM_SECRET_TENANT). */
export const PLATFORM_TENANT: TenantId = 'platform';

export class SecretResolver {
  private readonly missing: string[] = [];

  constructor(
    private readonly env: Record<string, string | undefined>,
    private readonly secrets: SecretStore,
    private readonly logger: Logger,
  ) {}

  /** The secret's value, or '' (and a recorded problem) when it is missing; call `assertComplete()` afterwards. */
  async get(ref: HostedSecretRef): Promise<string> {
    const fromEnv = this.env[ref.env]?.trim();
    if (fromEnv) return fromEnv;
    const stored = await this.secrets.get(PLATFORM_TENANT, ref.name);
    if (stored) return stored;
    if (ref.autoCreate) {
      const fresh = randomBytes(32).toString('base64url');
      await this.secrets.put(PLATFORM_TENANT, ref.name, fresh);
      this.logger.warn('created a platform secret (first start)', { secret: ref.name });
      return (await this.secrets.get(PLATFORM_TENANT, ref.name)) ?? fresh;
    }
    this.missing.push(`${ref.env} (or SecretStore "${PLATFORM_TENANT}/${ref.name}") is required`);
    return '';
  }

  /** A SecretStore-only secret by name (no env form). */
  async named(name: string): Promise<string | null> {
    const v = await this.secrets.get(PLATFORM_TENANT, name);
    if (!v) this.missing.push(`SecretStore "${PLATFORM_TENANT}/${name}" is required`);
    return v;
  }

  /** Throws one DeploymentConfigError naming every missing secret. */
  assertComplete(extra: string[] = []): void {
    const all = [...this.missing, ...extra];
    if (all.length) throw new DeploymentConfigError(all);
  }
}
