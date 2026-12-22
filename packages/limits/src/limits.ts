/**
 * Limits of this installation: one set for every workspace. Everything is on and unlimited by default; VC_LIMITS lowers
 * what the operator wants lowered, for example on a small server or when strangers may sign up.
 */
import { PRODUCTS, type Product, type WorkspaceLimits } from '@cvecatcher/contracts';
import { DeploymentConfigError } from '@cvecatcher/platform-core';

export const DEFAULT_LIMITS: Readonly<WorkspaceLimits> = Object.freeze({
  privateRepos: null,
  publicRepos: null,
  members: null,
  rescanIntervalMinutes: 24 * 60,
  entitlements: ['detect', 'watch', 'fix', 'comply'] as WorkspaceLimits['entitlements'],
  slack: true,
  sso: true,
  autoFix: true,
  packagesPerScan: 50_000,
  historyDays: 3 * 365,
});

/** Every problem with a set of limits (field names only). */
export function limitProblems(l: WorkspaceLimits): string[] {
  const problems: string[] = [];
  for (const k of ['privateRepos', 'publicRepos', 'members', 'packagesPerScan'] as const) {
    const n = l[k];
    if (n !== null && (!Number.isInteger(n) || n < 0)) problems.push(`VC_LIMITS.${k} must be a non-negative integer, or null for no limit`);
  }
  for (const k of ['rescanIntervalMinutes', 'historyDays'] as const) if (!Number.isInteger(l[k]) || l[k] < 1) problems.push(`VC_LIMITS.${k} must be a positive integer`);
  if (!Array.isArray(l.entitlements) || l.entitlements.some((e) => !PRODUCTS.includes(e as Product))) problems.push(`VC_LIMITS.entitlements must be a list of ${PRODUCTS.join(', ')}`);
  for (const k of ['slack', 'sso', 'autoFix'] as const) if (typeof l[k] !== 'boolean') problems.push(`VC_LIMITS.${k} must be true or false`);
  return problems;
}

/** DEFAULT_LIMITS with VC_LIMITS over it, a JSON object such as `{"privateRepos": 50, "members": 10}`. */
export function limitsFromEnv(env: Record<string, string | undefined> = process.env): WorkspaceLimits {
  const raw = env['VC_LIMITS']?.trim();
  if (!raw) return { ...DEFAULT_LIMITS };
  let given: unknown;
  try {
    given = JSON.parse(raw);
  } catch {
    given = null;
  }
  if (!given || typeof given !== 'object' || Array.isArray(given)) throw new DeploymentConfigError(['VC_LIMITS must be a JSON object, e.g. {"privateRepos": 50}']);
  const unknown = Object.keys(given).filter((k) => !(k in DEFAULT_LIMITS));
  const limits: WorkspaceLimits = { ...DEFAULT_LIMITS, ...(given as Partial<WorkspaceLimits>) };
  const problems = [...(unknown.length ? [`VC_LIMITS has unknown fields: ${unknown.join(', ')}`] : []), ...limitProblems(limits)];
  if (problems.length) throw new DeploymentConfigError(problems);
  return limits;
}
