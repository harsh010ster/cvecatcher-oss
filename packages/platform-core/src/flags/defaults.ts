/**
 * Built-in flag defaults and the configuration that overrides them. A self-hosted installation starts with everything
 * on, except what writes to repositories, sends data to an AI provider or reads source code: those are opt-in.
 */
import { FEATURE_FLAGS, type FeatureFlagKey } from '@cvecatcher/contracts';
import { DeploymentConfigError } from '../runtime/config.js';

export const BUILT_IN_FLAG_DEFAULTS: Readonly<Record<FeatureFlagKey, boolean>> = Object.freeze({
  // opt-in: opens pull requests, calls an AI provider, reads source code
  'auto-fix': false,
  ai: false,
  'source-analysis': false,
  comply: true,
  slack: true,
  sso: true,
  'email-digest': true,
  // Git hosts a workspace can connect
  'host-gitlab': true,
  'host-bitbucket': true,
  'host-azure-devops': true,
  'host-gitea': true,
  'host-generic': true,
  'repo-upload': true,
  // sign-in methods: each one shows up only when its credentials (or an e-mail provider) are configured
  'login-gitlab': true,
  'login-bitbucket': true,
  'login-microsoft': true,
  'login-email': true,
  'login-google': true,
});

export function isFeatureFlagKey(v: unknown): v is FeatureFlagKey {
  return typeof v === 'string' && (FEATURE_FLAGS as readonly string[]).includes(v);
}

/** `comply` -> `VC_FLAG_COMPLY`, `host-azure-devops` -> `VC_FLAG_HOST_AZURE_DEVOPS`. */
export function flagEnvName(flag: FeatureFlagKey): string {
  return `VC_FLAG_${flag.toUpperCase().replace(/-/g, '_')}`;
}

const ON = ['1', 'true', 'on', 'yes'];
const OFF = ['0', 'false', 'off', 'no'];

/**
 * Defaults from configuration: `VC_FLAG_<KEY>=on|off` per flag, over BUILT_IN_FLAG_DEFAULTS. A value stored in the
 * database (global or per workspace) still wins; these are only what an untouched flag means. Throws
 * DeploymentConfigError listing every malformed value (names only). Unknown `VC_FLAG_*` names are errors too, so a typo
 * never silently leaves a flag at its default.
 */
export function flagDefaultsFromEnv(env: Record<string, string | undefined>): Record<FeatureFlagKey, boolean> {
  const out = { ...BUILT_IN_FLAG_DEFAULTS } as Record<FeatureFlagKey, boolean>;
  const problems: string[] = [];
  const known = new Map(FEATURE_FLAGS.map((f) => [flagEnvName(f), f]));
  for (const [k, raw] of Object.entries(env)) {
    if (!k.startsWith('VC_FLAG_')) continue;
    const v = raw?.trim().toLowerCase();
    if (!v) continue;
    const flag = known.get(k);
    if (!flag) {
      problems.push(`${k} is not a known feature flag (known: ${FEATURE_FLAGS.map(flagEnvName).join(', ')})`);
      continue;
    }
    if (ON.includes(v)) out[flag] = true;
    else if (OFF.includes(v)) out[flag] = false;
    else problems.push(`${k} must be on or off`);
  }
  if (problems.length) throw new DeploymentConfigError(problems);
  return out;
}
