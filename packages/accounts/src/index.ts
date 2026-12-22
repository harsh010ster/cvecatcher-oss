// Accounts and sign-in. See README.md.
import { fileURLToPath } from 'node:url';

export { AccountsError, LoginError, type AccountsErrorCode, type LoginErrorCode } from './errors.js';
export { createPkce, emailHash, normaliseEmail, pkceChallenge } from './crypto.js';
export { PgAccountsStore, isWorkspaceRole, WORKSPACE_ROLES, type PgAccountsStoreOptions } from './pg-accounts-store.js';
export {
  InMemorySessionStore,
  PgSessionStore,
  type MagicLinkRecord,
  type SessionRecord,
  type SessionRevoker,
  type SessionStore,
} from './session-store.js';
export {
  JwtSessionIssuer,
  loadOrCreateSessionKey,
  parseKey,
  PLATFORM_SECRET_TENANT,
  REFRESH_TTL_SEC,
  SESSION_KEY_SECRET,
  SESSION_TTL_SEC,
  type JwtSessionIssuerOptions,
  type SigningKey,
  type StartedSession,
  type VerifiedSession,
} from './session-issuer.js';
export { MagicLinkService, MAGIC_LINK_TTL_SEC, type MagicLinkOptions } from './magic-link.js';
export { LoginFlow, LOGIN_STATE_TTL_SEC, type BeginLogin, type CompletedLogin, type LoginFlowOptions } from './login-flow.js';
export {
  OAuthLoginProvider,
  type AuthorizationRequest,
  type CodeExchange,
  type LoginProvider,
  type OAuthClientConfig,
  type OAuthProviderSpec,
  type TokenResponse,
} from './providers/oauth.js';
export {
  bitbucketProvider,
  githubProvider,
  GITLAB_COM,
  gitlabProvider,
  googleProvider,
  LoginProviderRegistry,
  loginProvidersFromEnv,
  microsoftProvider,
} from './providers/catalog.js';

/** Directory of this package's SQL migrations (pass to platform-core `migrate`). */
export const ACCOUNTS_MIGRATIONS = fileURLToPath(new URL('../migrations', import.meta.url));
export { PgEmailConsentStore } from './email-consent-store.js';
