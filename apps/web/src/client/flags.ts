/**
 * WP-105 feature flags in the web app. The API is the authority (it answers 404 feature_disabled); the UI only avoids
 * offering what is switched off: only the Git hosts
 * and sign-in methods that are on.
 */
import { FEATURE_FLAG_KEYS, type FeatureFlagKey, type FeatureFlags, type GitProviderKey, type Product } from '../api/types.js';

/** Every flag on: deployments that send no flags (self-hosted, older API) behave as before flags existed. */
export const ALL_FLAGS_ON: FeatureFlags = Object.fromEntries(FEATURE_FLAG_KEYS.map((f) => [f, true])) as FeatureFlags;

/** The defaults of a fresh installation (mirror of platform-core BUILT_IN_FLAG_DEFAULTS; a test keeps them equal). */
export const DEFAULT_FLAGS: FeatureFlags = { ...ALL_FLAGS_ON, 'auto-fix': false, ai: false, 'source-analysis': false };

const HOST_FLAG: Record<GitProviderKey, FeatureFlagKey | null> = {
  github: null,
  gitlab: 'host-gitlab',
  bitbucket: 'host-bitbucket',
  'azure-devops': 'host-azure-devops',
  gitea: 'host-gitea',
  generic: 'host-generic',
};

/** Can repos on this Git host be connected? GitHub always. */
export function hostEnabled(flags: FeatureFlags, provider: GitProviderKey): boolean {
  const f = HOST_FLAG[provider];
  return f === null || flags[f] === true;
}

/** Products a flag withholds even when the workspace has them. */
const PRODUCT_FLAG: Partial<Record<Product, FeatureFlagKey>> = { fix: 'auto-fix', comply: 'comply' };

/** Entitled products minus the ones whose flag is off. */
export function productsAllowed(products: readonly Product[], flags: FeatureFlags): Product[] {
  return products.filter((p) => {
    const f = PRODUCT_FLAG[p];
    return !f || flags[f];
  });
}

/** Parses GET /v1/me `flags`: known keys only, booleans only; absent = everything on (see ALL_FLAGS_ON). */
export function parseFlags(v: unknown): FeatureFlags {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { ...ALL_FLAGS_ON };
  const o = v as Record<string, unknown>;
  // A flag the API did not send (a newer web app on an older API) is off: never offer what may not exist.
  return Object.fromEntries(FEATURE_FLAG_KEYS.map((f) => [f, o[f] === true])) as FeatureFlags;
}

export const FLAG_LABEL: Record<FeatureFlagKey, string> = {
  'auto-fix': 'Fix: automatic upgrade PRs',
  comply: 'Comply exports (VEX, SBOM attestation, CRA, audit export)',
  slack: 'Slack notifications',
  sso: 'Single sign-on',
  ai: 'AI assistance',
  'email-digest': 'Weekly email digest',
  'host-gitlab': 'GitLab repos',
  'host-bitbucket': 'Bitbucket repos',
  'host-azure-devops': 'Azure DevOps repos',
  'host-gitea': 'Gitea repos',
  'host-generic': 'Any Git server (add by URL, deploy key)',
  'repo-upload': 'Lockfile upload',
  'login-gitlab': 'Sign in with GitLab',
  'login-bitbucket': 'Sign in with Bitbucket',
  'login-microsoft': 'Sign in with Microsoft',
  'login-email': 'Sign in by email link',
  'login-google': 'Sign in with Google',
  'source-analysis': 'Read source code for reachability analysis (opt-in)',
};
