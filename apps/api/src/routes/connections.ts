/**
 * Git host connections (contracts v0.8 `GitConnection`, "connections and repos API").
 *
 *   POST   /v1/connections              start the host-specific flow (see ConnectStart)
 *   POST   /v1/connections/callback     finish a redirect flow (the web app forwards the host's query parameters)
 *   GET    /v1/connections              list (paginated)
 *   DELETE /v1/connections/:id          remove; also deactivates every target read through it
 *   GET    /v1/connections/:id/repos    repo picker: GitHostClient.listRepos with "already added" flags (paginated)
 *
 * Flows per provider:
 *   github                        -> redirect to the GitHub App installation page (auth 'app'); a workspace with no
 *                                    GitHub link yet goes through GitHub's sign-in page first (githubClientId) and the
 *                                    callback links the person's existing installations (see discoverGitHubInstallations)
 *   gitlab/bitbucket/azure-devops/gitea -> OAuth authorization-code redirect (auth 'oauth'), or a token form (auth 'token')
 *   generic                       -> a generated SSH deploy key (auth 'deploy-key'); the public half is returned once
 *
 * Redirect flows carry a signed, expiring `state` bound to (tenant, caller, provider, host): the callback refuses a state
 * minted for another workspace or caller, so an installation id or OAuth code cannot be attached to the wrong tenant.
 * Credentials go straight to the SecretStore (tenant_secrets, KMS) and are referenced by `secretRef`; they are never
 * returned, logged or audited. Every error carries a stable `details.code` (see ConnectErrorCode) for the web UI.
 */
import { createHash, createHmac, generateKeyPairSync, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  GIT_PROVIDERS,
  type GitConnection,
  type GitConnectionStore,
  type GitHostRegistry,
  type GitProviderKey,
  type RemoteRepo,
  type SecretStore,
} from '@cvecatcher/contracts';
import { isPersonalConnection, LEGACY_PERSONAL_ACCOUNT, PERSONAL_CONNECTION_PROVIDERS, personalAccount } from '@cvecatcher/platform-core';
import type { ApiDeps } from '../deps.js';
import { HttpError, isRecord, readJson, requireRecord } from '../http.js';
import type { Permission } from '../rbac.js';
import type { RequestContext, Route } from '../router.js';
import { assertPublicHost, classifyHostLiteral, cursorPage, deactivateTargetsOf, parseLimit, repoKey, type RepoRouteDeps } from './repos.js';

// ---------------------------------------------------------------- errors

/** Stable error codes (details.code) of the connection and repo routes. The web UI switches on these. */
export type ConnectErrorCode =
  | 'invalid_request'
  | 'unsupported_provider'
  | 'unsupported_auth'
  | 'not_configured'
  | 'invalid_state'
  | 'state_expired'
  | 'host_rejected'
  | 'connection_not_found'
  | 'connection_exists'
  | 'repo_not_found'
  | 'repo_exists'
  | 'target_not_found'
  | 'limit_reached'
  | 'invalid_git_url'
  | 'not_a_git_repository'
  | 'private_network_url'
  | 'upload_rejected'
  | 'provider_error'
  | 'app_not_read_only';

export function apiError(status: number, code: ConnectErrorCode, message: string, extra: Record<string, unknown> = {}): HttpError {
  return new HttpError(status, message, { code, ...extra });
}

// ---------------------------------------------------------------- ports

/** OAuth app registration per provider (public client ids only; client secrets stay inside the exchanger). */
export interface OAuthAppConfig {
  clientId: string;
  /** Scopes requested; defaults per provider (read-only repo access + webhooks). */
  scopes?: string[];
}

export interface ConnectFlowConfig {
  /** Where the host redirects back to: the web app's callback page, which POSTs to /v1/connections/callback. */
  redirectUri: string;
  /** GitHub App slug (https://github.com/apps/<slug>). */
  githubAppSlug?: string;
  /**
   * The GitHub App's public client id. When set, a workspace with no GitHub link yet starts on GitHub's sign-in page
   * (login/oauth/authorize) instead of the installation page. An account that already has
   * the App installed lands on the installation's settings page, and GitHub never sends people back from it (the
   * Setup URL and "Redirect on update" are greyed out while "Request user authorization during installation" is on).
   * The sign-in page returns at once with a `code`, the callback finds the person's installations, and only someone
   * with none is sent on to install the App. With install-time authorization switched off, it is
   * also how an installation id that comes back without a code is confirmed (`confirm_identity`).
   */
  githubClientId?: string;
  oauth?: Partial<Record<'gitlab' | 'bitbucket' | 'azure-devops' | 'gitea', OAuthAppConfig>>;
  /** HMAC key for the `state` parameter (32+ random bytes, from tenant-independent server secrets). */
  stateSecret: string;
  /** Lifetime of a `state`. Default 15 minutes. */
  stateTtlSeconds?: number;
}

/**
 * Host-side half of a redirect flow (implemented next to GitHostClient, WP-90). Must VERIFY, not trust:
 * - github: exchange `code` (user-to-server OAuth during installation) and confirm the user can access `installationId`;
 * - oauth providers: exchange `code` for access + refresh token and read the authorised account/organisation id.
 *
 * GitLab, Gitea and Bitbucket OAuth/token connections are scoped to the PERSON ("every repo I can read"); the
 * exchanger answers account `*` and the person's provider user id in `userId`. The connection is then stored per user
 * (account `user:<userId>`), so any number of workspaces (and people) can connect the same host, and its webhooks are
 * routed by repository instead of by account.
 */
export interface ConnectExchanger {
  complete(input: {
    provider: GitProviderKey;
    host?: string;
    code?: string;
    installationId?: string;
    redirectUri: string;
  }): Promise<{ account: string; auth: GitConnection['auth']; credential?: string; userId?: string }>;
  /**
   * GitHub App: exchange a user-to-server `code` (from GitHub's sign-in page) and return the ids of the App
   * installations the person can access, read-only ones only when the operator requires it. Never trust the query.
   */
  githubInstallations?(input: { host?: string; code: string; redirectUri: string }): Promise<string[]>;
  /** Token form: checks a PAT/project token against the host and returns the account it is scoped to. */
  inspectToken?(input: { provider: GitProviderKey; host?: string; token: string }): Promise<{ account: string; userId?: string }>;
}

/** What the connection routes need beyond ApiDeps. TODO: add these fields to ApiDeps (deps.ts). */
export interface ConnectionRouteDeps extends RepoRouteDeps {
  gitConnections?: GitConnectionStore;
  gitHosts?: GitHostRegistry;
  connectFlows?: ConnectFlowConfig;
  connectExchanger?: ConnectExchanger;
  /** tenant_secrets (KMS). Credentials of connections are stored here under `secretRef`. */
  connectionSecrets?: SecretStore;
}

/**
 * TODO(contract-change): dedicated `connections.read` / `connections.write` permissions (workspace admin/owner).
 * Until rbac.ts has them, the closest existing pair that reads / changes tenant configuration is used.
 */
export const CONNECTIONS_READ: Permission = 'teams.read';
export const CONNECTIONS_WRITE: Permission = 'teams.write';

// ---------------------------------------------------------------- provider defaults

const OAUTH_PROVIDERS = ['gitlab', 'bitbucket', 'azure-devops', 'gitea'] as const;
type OAuthProvider = (typeof OAUTH_PROVIDERS)[number];
const isOAuthProvider = (p: GitProviderKey): p is OAuthProvider => (OAUTH_PROVIDERS as readonly string[]).includes(p);

export const DEFAULT_OAUTH_SCOPES: Record<OAuthProvider, string[]> = {
  gitlab: ['read_api', 'read_repository'],
  bitbucket: ['repository', 'webhook'],
  // Azure DevOps resource id + refresh token.
  'azure-devops': ['499b84ac-1321-427f-aa17-267ca6975798/.default', 'offline_access'],
  gitea: ['read:repository', 'read:organization'],
};

/** Public cloud base URL per provider (used when no `host` is given). */
export const CLOUD_HOSTS: Partial<Record<GitProviderKey, string>> = {
  github: 'https://github.com',
  gitlab: 'https://gitlab.com',
  bitbucket: 'https://bitbucket.org',
  'azure-devops': 'https://dev.azure.com',
  gitea: 'https://gitea.com',
};

/** Authorization URL of each provider's OAuth flow. */
export function oauthAuthorizeUrl(provider: OAuthProvider, host: string | undefined, app: OAuthAppConfig, redirectUri: string, state: string): string {
  const scopes = app.scopes ?? DEFAULT_OAUTH_SCOPES[provider];
  let u: URL;
  switch (provider) {
    case 'gitlab':
      u = new URL('/oauth/authorize', host ?? CLOUD_HOSTS.gitlab);
      break;
    case 'gitea':
      u = new URL('/login/oauth/authorize', host ?? CLOUD_HOSTS.gitea);
      break;
    case 'bitbucket':
      // Bitbucket Cloud only (Data Center uses the token form).
      u = new URL('https://bitbucket.org/site/oauth2/authorize');
      break;
    case 'azure-devops':
      u = new URL('https://login.microsoftonline.com/common/oauth2/v2.0/authorize');
      break;
  }
  u.searchParams.set('client_id', app.clientId);
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('redirect_uri', redirectUri);
  u.searchParams.set('state', state);
  if (provider !== 'bitbucket') u.searchParams.set('scope', scopes.join(' '));
  return u.toString();
}

/** GitHub's sign-in page for the App (user-to-server OAuth): returns to `redirectUri` with `code` and `state`. */
export function githubAuthorizeUrl(clientId: string, host: string | undefined, redirectUri: string, state: string): string {
  const u = new URL('/login/oauth/authorize', host ?? 'https://github.com');
  u.searchParams.set('client_id', clientId);
  u.searchParams.set('redirect_uri', redirectUri);
  u.searchParams.set('state', state);
  return u.toString();
}

export function githubInstallUrl(slug: string, host: string | undefined, state: string): string {
  // GitHub Enterprise Server serves apps under /github-apps/.
  const u = host ? new URL(`/github-apps/${encodeURIComponent(slug)}/installations/new`, host) : new URL(`https://github.com/apps/${encodeURIComponent(slug)}/installations/new`);
  u.searchParams.set('state', state);
  return u.toString();
}

// ---------------------------------------------------------------- signed state

export interface ConnectState {
  /** tenant */
  t: string;
  /** caller (pseudonymous actor ref) */
  a: string;
  p: GitProviderKey;
  h?: string;
  /** expiry, seconds since epoch */
  e: number;
  /** nonce */
  n: string;
}

export function signState(secret: string, s: ConnectState): string {
  const body = Buffer.from(JSON.stringify(s)).toString('base64url');
  const mac = createHmac('sha256', secret).update(body).digest('base64url');
  return `${body}.${mac}`;
}

/** Returns the state if the MAC is valid; expiry is checked by the caller (distinct error code). */
export function verifyState(secret: string, token: string): ConnectState | null {
  const [body, mac, more] = token.split('.');
  if (!body || !mac || more !== undefined) return null;
  const want = createHmac('sha256', secret).update(body).digest();
  const got = Buffer.from(mac, 'base64url');
  if (got.length !== want.length || !timingSafeEqual(got, want)) return null;
  try {
    const s = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as unknown;
    if (!isRecord(s) || typeof s['t'] !== 'string' || typeof s['a'] !== 'string' || typeof s['p'] !== 'string' || typeof s['e'] !== 'number') return null;
    return s as unknown as ConnectState;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- deploy keys

/** SSH wire string (uint32 length + bytes). */
function sshString(b: Buffer): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(b.length);
  return Buffer.concat([len, b]);
}

/** New ed25519 key pair: OpenSSH public key line, PKCS#8 PEM private key, SHA256 fingerprint (as `ssh-keygen -l`). */
export function generateDeployKey(comment = 'cvecatcher'): { publicKey: string; privateKeyPem: string; fingerprint: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const jwk = publicKey.export({ format: 'jwk' });
  const raw = Buffer.from(String(jwk.x), 'base64url');
  const blob = Buffer.concat([sshString(Buffer.from('ssh-ed25519')), sshString(raw)]);
  const fingerprint = `SHA256:${createHash('sha256').update(blob).digest('base64').replace(/=+$/, '')}`;
  return {
    publicKey: `ssh-ed25519 ${blob.toString('base64')} ${comment}`,
    privateKeyPem: String(privateKey.export({ format: 'pem', type: 'pkcs8' })),
    fingerprint,
  };
}

// ---------------------------------------------------------------- views and helpers

export interface ConnectionView {
  id: string;
  provider: GitProviderKey;
  host: string | null;
  auth: GitConnection['auth'];
  account: string;
  createdAt: string;
}

/** Public view: never the secretRef or the creator. */
export function connectionView(c: GitConnection): ConnectionView {
  return { id: c.id, provider: c.provider, host: c.host ?? null, auth: c.auth, account: c.account, createdAt: c.createdAt };
}

export type ConnectStart =
  | { flow: 'redirect'; provider: GitProviderKey; url: string; expiresAt: string }
  | { flow: 'form'; provider: GitProviderKey; fields: { name: 'token' | 'host'; label: string; required: boolean; secret: boolean }[] }
  | { flow: 'created'; connection: ConnectionView; deployKey?: { publicKey: string; fingerprint: string } };

/** Normalises a self-managed host base URL: https only, origin only, no credentials. Private addresses are rejected in hosted mode. */
export function normaliseHost(raw: unknown, selfHosted: boolean): string | undefined {
  if (raw === undefined || raw === null || raw === '') return undefined;
  if (typeof raw !== 'string' || raw.length > 300) throw apiError(400, 'invalid_request', 'host must be an https URL');
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw apiError(400, 'invalid_request', 'host must be an https URL');
  }
  if (u.protocol !== 'https:' || u.username || u.password || (u.pathname !== '/' && u.pathname !== '') || u.search || u.hash) {
    throw apiError(400, 'invalid_request', 'host must be an https origin, e.g. https://gitlab.example.com');
  }
  if (!selfHosted && isPrivateHostname(u.hostname)) throw apiError(400, 'private_network_url', 'host points to a private network');
  return u.origin;
}

/** Literal-address and reserved-name check (no DNS). See repos.ts for the resolved-address check. */
export function isPrivateHostname(hostname: string): boolean {
  return classifyHostLiteral(hostname) !== 'public';
}

async function body(ctx: RequestContext): Promise<Record<string, unknown>> {
  return requireRecord(await readJson(ctx.req));
}

function need<T>(v: T | undefined, what: string): T {
  if (v === undefined) throw apiError(503, 'not_configured', `${what} is not configured`);
  return v;
}

function provider(v: unknown): GitProviderKey {
  if (typeof v !== 'string' || !(GIT_PROVIDERS as readonly string[]).includes(v)) {
    throw apiError(400, 'unsupported_provider', `provider must be one of ${GIT_PROVIDERS.join(', ')}`);
  }
  return v as GitProviderKey;
}

const deps = (ctx: RequestContext) => ctx.deps as ApiDeps & ConnectionRouteDeps;
const nowSec = (ctx: RequestContext) => Math.floor(Date.parse(ctx.now()) / 1000);
const CONNECTION_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

async function storeCredential(ctx: RequestContext, p: GitProviderKey, value: string): Promise<string> {
  const ref = `git-connection/${p}/${randomUUID()}`;
  await need(deps(ctx).connectionSecrets, 'secret store').put(ctx.tenant.tenantId, ref, value);
  return ref;
}

/**
 * The account a connection is stored under. Person-scoped hosts (GitLab, Gitea, Bitbucket by OAuth or token)
 * answer `*` ("every repo I can read"); with the person's provider user id it becomes `user:<id>`. Without one (an
 * exchanger from before WP-101) it stays `*`. Every other account is kept as the host named it.
 */
export function connectionAccount(provider: GitProviderKey, auth: GitConnection['auth'], account: string, userId: string | undefined): string {
  if (account !== LEGACY_PERSONAL_ACCOUNT || !PERSONAL_CONNECTION_PROVIDERS.includes(provider) || (auth !== 'oauth' && auth !== 'token')) return account;
  if (userId === undefined) return account;
  try {
    return personalAccount(userId);
  } catch {
    throw apiError(400, 'host_rejected', 'the host did not name the connecting user', { reason: 'no_user' satisfies HostRejectedReason });
  }
}

async function createConnection(
  ctx: RequestContext,
  input: { provider: GitProviderKey; host?: string; auth: GitConnection['auth']; account: string; credential: string },
): Promise<GitConnection> {
  const store = need(deps(ctx).gitConnections, 'git connections');
  // One connection per (tenant, provider, host, account). For a person-scoped connection that is one per person.
  const existing = (await store.list(ctx.tenant)).find((c) => c.provider === input.provider && c.host === input.host && c.account === input.account);
  if (existing) throw apiError(409, 'connection_exists', 'this account is already connected', { connectionId: existing.id });
  // Installation / organisation scoped: webhooks route by account to exactly one workspace, so another workspace that
  // already connected the same account is refused. Person-scoped connections route by repository: no limit.
  if (!isPersonalConnection(input)) {
    const routed = await store.routeByAccount(input.provider, input.account, input.host);
    if (routed && routed.tenantId !== ctx.tenant.tenantId) {
      throw apiError(409, 'connection_exists', 'this account is connected to another workspace');
    }
  }
  const secretRef = await storeCredential(ctx, input.provider, input.credential);
  const actor = await ctx.principal.actorRef();
  const c = await store.create(
    ctx.tenant,
    { provider: input.provider, ...(input.host ? { host: input.host } : {}), auth: input.auth, account: input.account, secretRef, createdBy: actor },
    ctx.now(),
  );
  await ctx.audit('connection.create', { type: 'git-connection', id: c.id }, { provider: c.provider, auth: c.auth, host: c.host ?? null });
  ctx.logger.info('git connection created', { connection_id: c.id, provider: c.provider, auth: c.auth });
  return c;
}

async function getConnection(ctx: RequestContext, id: string | undefined): Promise<GitConnection> {
  if (!id || !CONNECTION_ID.test(id)) throw apiError(400, 'invalid_request', 'invalid connection id');
  const c = await need(deps(ctx).gitConnections, 'git connections').get(ctx.tenant, id);
  if (!c) throw apiError(404, 'connection_not_found', 'connection not found');
  return c;
}

// ---------------------------------------------------------------- handlers

async function startConnection(ctx: RequestContext): Promise<{ status: number; json: ConnectStart }> {
  const d = deps(ctx);
  const b = await body(ctx);
  const p = provider(b['provider']);
  const host = normaliseHost(b['host'], d.selfHosted === true);
  if (host && (p === 'bitbucket' || p === 'azure-devops') && b['auth'] !== 'token') {
    throw apiError(400, 'unsupported_auth', `self-managed ${p} connects with a token`);
  }
  // The name may resolve inside: checked before the person's token or an OAuth code is sent there.
  if (host) await assertPublicHost(new URL(host).hostname, d as unknown as RepoRouteDeps);
  const auth = b['auth'] ?? (p === 'github' ? 'app' : p === 'generic' ? 'deploy-key' : 'oauth');

  if (p === 'generic') {
    if (auth !== 'deploy-key') throw apiError(400, 'unsupported_auth', 'generic connects with a deploy key');
    const key = generateDeployKey(`cvecatcher-${ctx.tenant.tenantId}`);
    const c = await createConnection(ctx, { provider: p, auth: 'deploy-key', account: key.fingerprint, credential: key.privateKeyPem });
    return { status: 201, json: { flow: 'created', connection: connectionView(c), deployKey: { publicKey: key.publicKey, fingerprint: key.fingerprint } } };
  }

  if (auth === 'token') {
    if (p === 'github') throw apiError(400, 'unsupported_auth', 'GitHub connects through the GitHub App');
    const token = b['token'];
    if (token === undefined) {
      // Nothing is written, but POST routes must leave an audit trace (router fails closed otherwise).
      await ctx.audit('connection.start', { type: 'git-provider', id: p }, { flow: 'token-form' });
      return {
        status: 200,
        json: {
          flow: 'form',
          provider: p,
          fields: [
            { name: 'token', label: p === 'azure-devops' ? 'Personal access token (Code: read)' : 'Access token (read repository)', required: true, secret: true },
            { name: 'host', label: 'Base URL for self-managed instances', required: false, secret: false },
          ],
        },
      };
    }
    if (typeof token !== 'string' || token.length < 8 || token.length > 2000 || /\s/.test(token)) throw apiError(400, 'invalid_request', 'token is malformed');
    let account: string;
    const ex = d.connectExchanger;
    if (ex?.inspectToken) {
      let seen: { account: string; userId?: string };
      try {
        seen = await ex.inspectToken({ provider: p, ...(host ? { host } : {}), token });
      } catch {
        throw apiError(400, 'host_rejected', 'the host did not accept this token');
      }
      account = connectionAccount(p, 'token', seen.account, seen.userId);
    } else {
      // No inspector wired: the caller names the account (self-hosted operators).
      if (typeof b['account'] !== 'string' || !b['account'] || b['account'].length > 200) throw apiError(400, 'invalid_request', 'account is required');
      account = b['account'];
    }
    const c = await createConnection(ctx, { provider: p, ...(host ? { host } : {}), auth: 'token', account, credential: token });
    return { status: 201, json: { flow: 'created', connection: connectionView(c) } };
  }

  const flows = need(d.connectFlows, 'connect flows');
  const { state, expiresAt } = await newState(ctx, flows, p, host);
  if (p === 'github') {
    if (auth !== 'app') throw apiError(400, 'unsupported_auth', 'GitHub connects through the GitHub App');
    const slug = need(flows.githubAppSlug, 'GitHub App');
    // No GitHub link in this workspace yet: GitHub's sign-in page first, so an App that is already installed is found
    // and linked without the installation settings page (which never redirects back). See githubClientId.
    const linked = (await need(d.gitConnections, 'git connections').list(ctx.tenant)).some((c) => c.provider === 'github' && (c.host ?? undefined) === host);
    const signIn = !!flows.githubClientId && !linked && !!d.connectExchanger?.githubInstallations;
    const url = signIn ? githubAuthorizeUrl(flows.githubClientId!, host, flows.redirectUri, state) : githubInstallUrl(slug, host, state);
    await ctx.audit('connection.start', { type: 'git-provider', id: p }, { flow: signIn ? 'app-sign-in' : 'app' });
    return { status: 200, json: { flow: 'redirect', provider: p, url, expiresAt } };
  }
  if (auth !== 'oauth' || !isOAuthProvider(p)) throw apiError(400, 'unsupported_auth', `auth must be oauth or token for ${p}`);
  const app = need(flows.oauth?.[p], `${p} OAuth app`);
  await ctx.audit('connection.start', { type: 'git-provider', id: p }, { flow: 'oauth' });
  return { status: 200, json: { flow: 'redirect', provider: p, url: oauthAuthorizeUrl(p, host, app, flows.redirectUri, state), expiresAt } };
}

async function newState(ctx: RequestContext, flows: ConnectFlowConfig, p: GitProviderKey, host: string | undefined): Promise<{ state: string; expiresAt: string }> {
  const exp = nowSec(ctx) + (flows.stateTtlSeconds ?? 900);
  const state = signState(flows.stateSecret, { t: ctx.tenant.tenantId, a: await ctx.principal.actorRef(), p, ...(host ? { h: host } : {}), e: exp, n: randomUUID() });
  return { state, expiresAt: new Date(exp * 1000).toISOString() };
}

/**
 * WP-140 (live bug): why a connection was not confirmed, as `details.reason` next to `host_rejected`, so the web app
 * can say the real cause instead of one generic "admin rights" hint. Logged as a warning (reason only, no tokens).
 */
export type HostRejectedReason = 'host_error' | 'no_code' | 'confirm_identity' | 'not_confirmed' | 'exchange_failed' | 'no_user' | 'no_installation';

function rejected(ctx: RequestContext, provider: GitProviderKey, reason: HostRejectedReason, message: string, extra: Record<string, unknown> = {}): HttpError {
  ctx.logger.warn('connection not confirmed', { provider, reason });
  return apiError(400, 'host_rejected', message, { reason, ...extra });
}

/**
 * A GitHub App installation can come back WITHOUT our `state`: the person installed the
 * App from github.com (or the website), or GitHub's "setup on update" redirect, and was signed out at the time, so
 * the web app kept `installation_id` (+ `code`, `setup_action`) through sign-in and forwards it here. The state is
 * synthesised for the current workspace and person, so the rest of the flow is identical. A user-to-server `code` is
 * what proves the signed-in person can access an installation (the exchanger checks GET /user/installations). Owner
 * 2026-12-04: the App no longer asks for it during installation, so that "Redirect on update" can send people back;
 * without a code an installation this workspace already has is re-linked, and any other one goes through GitHub's
 * sign-in page first (`confirm_identity`), which returns at once with a code.
 */
async function callbackState(ctx: RequestContext, flows: ConnectFlowConfig, b: Record<string, unknown>): Promise<ConnectState> {
  const raw = b['state'];
  if (raw === undefined || raw === null || raw === '') {
    const inst = b['installationId'] ?? b['installation_id'];
    const hasInst = typeof inst === 'string' ? inst !== '' : typeof inst === 'number';
    if (!hasInst) throw apiError(400, 'invalid_state', 'state is missing');
    // Without a code nothing is linked from this alone: finishConnection only re-links an installation this workspace
    // already has, and sends anyone else through GitHub's sign-in page first (confirm_identity).
    return { t: ctx.tenant.tenantId, a: await ctx.principal.actorRef(), p: 'github', e: nowSec(ctx) + (flows.stateTtlSeconds ?? 900), n: 'github-setup' };
  }
  if (typeof raw !== 'string' || raw.length > 4000) throw apiError(400, 'invalid_state', 'state is missing');
  const s = verifyState(flows.stateSecret, raw);
  // Bound to the workspace AND the person who started the flow.
  if (!s || s.t !== ctx.tenant.tenantId || s.a !== (await ctx.principal.actorRef())) throw apiError(400, 'invalid_state', 'state is invalid for this workspace');
  return s;
}

async function finishConnection(ctx: RequestContext): Promise<{ status: number; json: { connection: ConnectionView } }> {
  const d = deps(ctx);
  const flows = need(d.connectFlows, 'connect flows');
  const b = await body(ctx);
  const s = await callbackState(ctx, flows, b);
  if (s.e < nowSec(ctx)) throw apiError(400, 'state_expired', 'the connect flow expired; start again');
  if (typeof b['error'] === 'string') throw rejected(ctx, s.p, 'host_error', 'the host reported an authorization error', { hostError: b['error'].slice(0, 100) });
  const code = typeof b['code'] === 'string' && b['code'].length <= 2000 ? b['code'] : undefined;
  const installationId = b['installationId'] ?? b['installation_id'];
  const inst = typeof installationId === 'string' || typeof installationId === 'number' ? String(installationId) : undefined;
  if (inst !== undefined && !/^\d{1,20}$/.test(inst)) throw apiError(400, 'invalid_request', 'installationId must be numeric');
  if (s.p === 'github' && !inst && code && d.connectExchanger?.githubInstallations) return discoverGitHubInstallations(ctx, flows, s, code);
  if (s.p === 'github' ? !inst : !code) throw apiError(400, 'invalid_request', s.p === 'github' ? 'installationId is required' : 'code is required');
  // WP-140 (live bug): the App is already installed and linked to this workspace (the person removed a repository and
  // went through GitHub again, or changed which repositories the App sees: GitHub then sends setup_action=update, often
  // without a code). The state proves the flow started in this workspace by this person; the link exists already, so
  // nothing is exchanged and the existing connection is returned instead of an error.
  if (s.p === 'github' && inst) {
    const existing = (await need(d.gitConnections, 'git connections').list(ctx.tenant)).find((c) => c.provider === 'github' && (c.host ?? undefined) === (s.h ?? undefined) && c.account === inst);
    if (existing) {
      await ctx.audit('connection.relinked', { type: 'git-connection', id: existing.id }, { provider: 'github', setupAction: typeof b['setup_action'] === 'string' ? b['setup_action'].slice(0, 20) : null });
      return { status: 200, json: { connection: connectionView(existing) } };
    }
    if (!code) {
      // With "Request user authorization during installation" off, GitHub sends people back from an
      // install or a repository change with only installation_id. Proof that this person can access the installation
      // then comes from GitHub's sign-in page, which returns at once with a code (discoverGitHubInstallations).
      if (flows.githubClientId) {
        const { state } = await newState(ctx, flows, 'github', s.h);
        throw rejected(ctx, s.p, 'confirm_identity', 'confirm with GitHub that this installation is yours', {
          authorizeUrl: githubAuthorizeUrl(flows.githubClientId, s.h, flows.redirectUri, state),
        });
      }
      throw rejected(ctx, s.p, 'no_code', 'GitHub did not send the confirmation code for this installation');
    }
  }
  let result: Awaited<ReturnType<ConnectExchanger['complete']>>;
  try {
    result = await need(d.connectExchanger, 'connect exchanger').complete({
      provider: s.p,
      ...(s.h ? { host: s.h } : {}),
      ...(code ? { code } : {}),
      ...(inst ? { installationId: inst } : {}),
      redirectUri: flows.redirectUri,
    });
  } catch (e) {
    // The exchanger names the step that failed (hosted ConnectExchangeError.step); never the token or code.
    throw exchangeFailure(ctx, s.p, e);
  }
  if (s.p === 'github' && result.account !== inst) throw rejected(ctx, s.p, 'not_confirmed', 'the installation was not confirmed for this user');
  const c = await createConnection(ctx, {
    provider: s.p,
    ...(s.h ? { host: s.h } : {}),
    auth: result.auth,
    account: connectionAccount(s.p, result.auth, result.account, result.userId),
    // GitHub App: the app's private key mints installation tokens; only the installation id needs storing.
    credential: result.credential ?? JSON.stringify({ installationId: result.account }),
  });
  return { status: 201, json: { connection: connectionView(c) } };
}

/** Maps an exchanger failure to the stable `host_rejected` reasons (never the token or code). */
function exchangeFailure(ctx: RequestContext, p: GitProviderKey, e: unknown): HttpError {
  if (e instanceof HttpError) return e;
  ctx.logger.warn('connect exchange failed', { provider: p, error: e instanceof Error ? e.name : 'unknown' });
  const step = e && typeof (e as { step?: unknown }).step === 'string' ? (e as { step: string }).step : '';
  if (/not accessible/.test(step)) return rejected(ctx, p, 'not_confirmed', 'the installation is not one this GitHub account can access');
  if (/confirmation|code missing/.test(step)) return rejected(ctx, p, 'no_code', 'the host did not send a confirmation code');
  return rejected(ctx, p, 'exchange_failed', 'the host did not confirm the connection');
}

/**
 * The callback of GitHub's sign-in page (startConnection, githubClientId): a `code` and no installation id. The code
 * proves which App installations the person can access; each one that no workspace has yet is linked to this one, and
 * one this workspace already has is kept. Installations route webhooks to exactly one workspace (createConnection), so
 * one that belongs to another workspace is not linked: when that leaves nothing, the answer is `connection_exists`
 * with reason `other_workspace`. A person with no installation at all gets `host_rejected` / `no_installation` and
 * `installUrl`, a fresh installation page the web app sends them on to.
 */
async function discoverGitHubInstallations(ctx: RequestContext, flows: ConnectFlowConfig, s: ConnectState, code: string): Promise<{ status: number; json: { connection: ConnectionView } }> {
  const d = deps(ctx);
  const store = need(d.gitConnections, 'git connections');
  let ids: string[];
  try {
    ids = await d.connectExchanger!.githubInstallations!({ ...(s.h ? { host: s.h } : {}), code, redirectUri: flows.redirectUri });
  } catch (e) {
    throw exchangeFailure(ctx, 'github', e);
  }
  ids = [...new Set(ids.filter((i) => /^\d{1,20}$/.test(i)))].slice(0, 20);
  const mine = (await store.list(ctx.tenant)).filter((c) => c.provider === 'github' && (c.host ?? undefined) === (s.h ?? undefined));
  let first: GitConnection | undefined;
  let created = false;
  let elsewhere = 0;
  for (const inst of ids) {
    const existing = mine.find((c) => c.account === inst);
    if (existing) {
      first ??= existing;
      continue;
    }
    const routed = await store.routeByAccount('github', inst, s.h);
    if (routed && routed.tenantId !== ctx.tenant.tenantId) {
      elsewhere++;
      continue;
    }
    const c = await createConnection(ctx, { provider: 'github', ...(s.h ? { host: s.h } : {}), auth: 'app', account: inst, credential: JSON.stringify({ installationId: inst }) });
    if (!created) first = c;
    created = true;
  }
  if (first) {
    if (!created) await ctx.audit('connection.relinked', { type: 'git-connection', id: first.id }, { provider: 'github', setupAction: 'sign-in' });
    return { status: created ? 201 : 200, json: { connection: connectionView(first) } };
  }
  if (elsewhere) {
    ctx.logger.warn('connection not confirmed', { provider: 'github', reason: 'other_workspace' });
    throw apiError(409, 'connection_exists', 'your GitHub App installation is connected to another workspace', { reason: 'other_workspace' });
  }
  const { state } = await newState(ctx, flows, 'github', s.h);
  throw rejected(ctx, 'github', 'no_installation', 'the GitHub App is not installed on an account you can access', {
    installUrl: githubInstallUrl(need(flows.githubAppSlug, 'GitHub App'), s.h, state),
  });
}

export interface RemoteRepoView extends RemoteRepo {
  alreadyAdded: boolean;
  targetId: string | null;
}

export const connectionRoutes: Route[] = [
  { method: 'POST', path: '/v1/connections', permission: CONNECTIONS_WRITE, handler: startConnection },
  { method: 'POST', path: '/v1/connections/callback', permission: CONNECTIONS_WRITE, handler: finishConnection },
  {
    method: 'GET',
    path: '/v1/connections',
    permission: CONNECTIONS_READ,
    async handler(ctx) {
      const all = (await need(deps(ctx).gitConnections, 'git connections').list(ctx.tenant)).map(connectionView).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
      return { json: cursorPage(all, (c) => c.id, ctx.url, parseLimit(ctx.url)) };
    },
  },
  {
    method: 'DELETE',
    path: '/v1/connections/:id',
    permission: CONNECTIONS_WRITE,
    async handler(ctx) {
      const d = deps(ctx);
      const c = await getConnection(ctx, ctx.params['id']);
      const deactivated = await deactivateTargetsOf(ctx.tenant, d, c.id, ctx.now());
      await need(d.gitConnections, 'git connections').remove(ctx.tenant, c.id);
      await d.connectionSecrets?.delete?.(ctx.tenant.tenantId, c.secretRef);
      await ctx.audit('connection.delete', { type: 'git-connection', id: c.id }, { provider: c.provider, deactivatedTargets: deactivated.length });
      return { json: { deleted: c.id, deactivatedTargets: deactivated } };
    },
  },
  {
    method: 'GET',
    path: '/v1/connections/:id/repos',
    permission: CONNECTIONS_READ,
    async handler(ctx) {
      const d = deps(ctx);
      const c = await getConnection(ctx, ctx.params['id']);
      let remote: RemoteRepo[];
      try {
        remote = await need(d.gitHosts, 'git hosts').forProvider(c.provider).listRepos(ctx.tenant, c);
      } catch (e) {
        if (e instanceof HttpError) throw e;
        ctx.logger.warn('listRepos failed', { connection_id: c.id, provider: c.provider, error: e instanceof Error ? e.name : 'unknown' });
        throw apiError(502, 'provider_error', 'the Git host did not answer; try again');
      }
      const targets = d.repoTargets ? await d.repoTargets.list(ctx.tenant) : [];
      const added = new Map(targets.map((t) => [repoKey(t.provider ?? 'github', t.host, t.ref), t.id]));
      const q = (ctx.url.searchParams.get('q') ?? '').toLowerCase();
      const views: RemoteRepoView[] = remote
        .filter((r) => !q || r.fullName.toLowerCase().includes(q))
        .sort((a, b) => (a.fullName < b.fullName ? -1 : a.fullName > b.fullName ? 1 : 0))
        .map((r) => {
          const id = added.get(repoKey(c.provider, c.host, r.fullName)) ?? null;
          return { ...r, alreadyAdded: id !== null, targetId: id };
        });
      return { json: cursorPage(views, (r) => r.fullName, ctx.url, parseLimit(ctx.url)) };
    },
  },
];

/** Alias the integrator registers in router.ts (the brief's convention). */
export const routes: Route[] = connectionRoutes;
