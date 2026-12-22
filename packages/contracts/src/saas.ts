/**
 * Accounts and sign-in, Git hosts, limits, email, finding triage, feature flags, e-mail consent.
 * Every interface here has an in-memory fake in `./fakes/saas.ts`.
 */
import type { Finding, Region, Target, TenantId } from './domain.js';
import type { Keyed, TenantContext } from './interfaces.js';

// ---------------------------------------------------------------- accounts and sign-in

/** Where a person can sign in from. `microsoft` covers Azure DevOps and Entra ID; `email` is a magic link. */
export type LoginProviderKey = 'github' | 'gitlab' | 'bitbucket' | 'microsoft' | 'google' | 'email';
export const LOGIN_PROVIDERS: readonly LoginProviderKey[] = ['github', 'gitlab', 'bitbucket', 'microsoft', 'google', 'email'];

/** Workspace roles (customer side). They map onto apps/api RBAC roles. */
export type WorkspaceRole = 'owner' | 'admin' | 'member' | 'viewer';

/** A person. Personal data (email, name) lives only here and in personal_refs; everything else references `id`. */
export interface User {
  id: string;
  email: string;
  displayName: string;
  createdAt: string;
  /** Set once the email address is proven (magic link or a provider that verified it). */
  emailVerifiedAt?: string;
}

/** One sign-in method linked to a user: provider + the provider's stable subject id (never the email). */
export interface Identity {
  userId: string;
  provider: LoginProviderKey;
  /** Provider's stable user id (GitHub numeric id, Google `sub`, ...). For `email`: the normalised address hash. */
  subject: string;
  /** For self-managed GitLab/Bitbucket: the base URL; absent for the public cloud. */
  host?: string;
  linkedAt: string;
}

/** A workspace is a tenant: sign-up creates one and makes the user its owner. */
export interface Membership {
  tenantId: TenantId;
  userId: string;
  role: WorkspaceRole;
  joinedAt: string;
}

export interface Invite {
  id: string;
  tenantId: TenantId;
  email: string;
  role: WorkspaceRole;
  invitedBy: string;
  createdAt: string;
  expiresAt: string;
  acceptedAt?: string;
}

/** What the OAuth/OIDC callback hands the accounts service after the provider confirmed the person. */
export interface ProviderProfile {
  provider: LoginProviderKey;
  subject: string;
  email: string;
  emailVerified: boolean;
  displayName: string;
  host?: string;
  /** The account name at the provider (GitHub login), for the free-scan audit trail. */
  login?: string;
  /** When the account was created at the provider (GitHub `created_at`), for the optional minimum age. */
  accountCreatedAt?: string;
  /**
   * Every address the provider verified for this account (GitHub /user/emails, noreply aliases excluded).
   * An invite to any of them can be accepted; `email` stays the one address the user record holds.
   */
  verifiedEmails?: string[];
}

export interface AccountsStore {
  /** Finds the user for this identity, or links it to the user with the same VERIFIED email, or creates a user. */
  signIn(profile: ProviderProfile, now: string): Promise<{ user: User; created: boolean }>;
  getUser(userId: string): Promise<User | null>;
  identities(userId: string): Promise<Identity[]>;
  memberships(userId: string): Promise<Membership[]>;
  members(tenantId: TenantId): Promise<Membership[]>;
  /** Creates a workspace (tenant) with the user as owner. */
  createWorkspace(input: { name: string; ownerId: string; region: Region }, now: string): Promise<{ tenantId: TenantId }>;
  setRole(tenantId: TenantId, userId: string, role: WorkspaceRole): Promise<void>;
  removeMember(tenantId: TenantId, userId: string): Promise<void>;
  createInvite(invite: Omit<Invite, 'id' | 'acceptedAt'>): Promise<Invite>;
  acceptInvite(inviteId: string, userId: string, now: string): Promise<Membership>;
  /** GDPR erasure of a person: identities, memberships, invites; the user row is anonymised. */
  eraseUser(userId: string): Promise<void>;
}

/** Signed session for the web app and API (our own issuer; replaces bring-your-own OIDC for the hosted product). */
export interface SessionClaims {
  sub: string; // user id
  tenantId: TenantId;
  role: WorkspaceRole;
  /** Issued-at and expiry, seconds since epoch. */
  iat: number;
  exp: number;
}

export interface SessionIssuer {
  issue(claims: Omit<SessionClaims, 'iat' | 'exp'>, now: number): Promise<string>;
  verify(token: string, now: number): Promise<SessionClaims | null>;
}

// ---------------------------------------------------------------- Git hosts

/** Git hosts a repo target can live on. `generic`: any HTTPS/SSH Git URL, read-only (no PRs, no webhooks). */
export type GitProviderKey = 'github' | 'gitlab' | 'bitbucket' | 'azure-devops' | 'gitea' | 'generic';
export const GIT_PROVIDERS: readonly GitProviderKey[] = ['github', 'gitlab', 'bitbucket', 'azure-devops', 'gitea', 'generic'];

/** How a workspace is connected to a Git host. The credential lives in tenant_secrets (KMS), referenced by `secretRef`. */
export interface GitConnection {
  id: string;
  tenantId: TenantId;
  provider: GitProviderKey;
  /** Base URL for self-managed hosts (https://gitlab.example.com); absent for the public cloud of the provider. */
  host?: string;
  /** app: GitHub App installation; oauth: user OAuth token with refresh; token: PAT/project token; deploy-key: SSH key (generic). */
  auth: 'app' | 'oauth' | 'token' | 'deploy-key';
  /** Provider-side account/installation/organisation id the connection is scoped to. */
  account: string;
  secretRef: string;
  createdAt: string;
  createdBy: string;
}

export interface RemoteRepo {
  provider: GitProviderKey;
  /** Target.ref form: "owner/name" (GitLab: full group path, Azure DevOps: "org/project/repo"). */
  fullName: string;
  defaultBranch: string;
  private: boolean;
  archived: boolean;
  webUrl: string;
}

export interface CommitStatus {
  state: 'pending' | 'success' | 'failure' | 'none';
  /** Human-readable checks, for the PR summary. */
  checks: { name: string; state: 'pending' | 'success' | 'failure' }[];
}

/**
 * A Git host, behind the same calls GitHubClient already has (so every existing caller works unchanged), plus repo
 * listing for the connect flow and CI status for Fix. GitHub's implementation is the existing GitHubAppClient.
 */
export interface GitHostClient extends Keyed<GitProviderKey> {
  readFile(ctx: TenantContext, repo: string, path: string, ref?: string): Promise<string | null>;
  checkout(ctx: TenantContext, repo: string, ref: string): Promise<{ path: string; cleanup(): Promise<void> }>;
  checkoutFiles?(ctx: TenantContext, repo: string, ref: string, match: (path: string) => boolean): Promise<{
    path: string; commit: string; files: { path: string; sha?: string; size?: number }[]; cleanup(): Promise<void>;
    skipped?: { path: string; reason: string }[];
  }>;
  changedPaths?(ctx: TenantContext, repo: string, base: string, head: string): Promise<string[] | null>;
  /** Repos visible to one connection (paged by the implementation; sorted by fullName). */
  listRepos(ctx: TenantContext, connection: GitConnection): Promise<RemoteRepo[]>;
  /** Teams/groups with access, for ownership routing; [] when the host has no such concept. */
  listRepoTeams(ctx: TenantContext, repo: string): Promise<{ slug: string; permission: 'admin' | 'maintain' | 'push' | 'pull' }[]>;
  /** Pull/merge request lifecycle for remediators that do not go through Renovate. Absent on `generic`. */
  openPullRequest?(ctx: TenantContext, repo: string, pr: { base: string; head: string; title: string; body: string }): Promise<{ number: number; url: string }>;
  mergePullRequest?(ctx: TenantContext, repo: string, prNumber: number, method: 'squash' | 'merge'): Promise<void>;
  getPullRequest?(ctx: TenantContext, repo: string, prNumber: number): Promise<{ number: number; body: string; headRef: string; merged: boolean } | null>;
  commitStatus?(ctx: TenantContext, repo: string, ref: string): Promise<CommitStatus>;
}

/** Resolves the client for a target. `Target.provider` absent means 'github' (every target before v0.8). */
export interface GitHostRegistry {
  forProvider(provider: GitProviderKey): GitHostClient;
  /** Host and connection pick the client when one provider has several connections (two GitLab instances). */
  forTarget(target: Pick<Target, 'provider' | 'host' | 'connectionId'>): GitHostClient;
}

export interface GitConnectionStore {
  create(ctx: TenantContext, c: Omit<GitConnection, 'id' | 'createdAt' | 'tenantId'>, now: string): Promise<GitConnection>;
  list(ctx: TenantContext): Promise<GitConnection[]>;
  get(ctx: TenantContext, id: string): Promise<GitConnection | null>;
  remove(ctx: TenantContext, id: string): Promise<void>;
  /**
   * Webhook routing. Cross-tenant by design, so it returns ids only, never connection details. null when no workspace,
   * or more than one, connected this account (app/installation connections).
   */
  routeByAccount(provider: GitProviderKey, account: string, host?: string): Promise<{ tenantId: TenantId; connectionId: string } | null>;
  /**
   * contracts v0.9: person-scoped connections (account `user:<provider user id>`) route by repository: every
   * active repo target of any workspace for (provider, repo, host). Ids only; capped by the implementation.
   */
  routeByRepository?(provider: GitProviderKey, repo: string, host?: string): Promise<{ tenantId: TenantId; targetId: string }[]>;
}

/** A normalised push / PR / installation event from any host's webhook (apps/webhook-bridge). */
export type GitHostEvent =
  | { kind: 'push'; provider: GitProviderKey; connectionAccount: string; repo: string; ref: string; before: string; after: string; changedPaths?: string[] }
  | { kind: 'pull-request'; provider: GitProviderKey; connectionAccount: string; repo: string; number: number; action: 'opened' | 'closed' | 'merged' | 'updated' }
  | { kind: 'ci-status'; provider: GitProviderKey; connectionAccount: string; repo: string; sha: string; state: CommitStatus['state'] }
  | { kind: 'installation'; provider: GitProviderKey; connectionAccount: string; action: 'created' | 'deleted' | 'repos-changed' };

// ---------------------------------------------------------------- limits

/** What one workspace may use. `null` = unlimited. The operator sets them for the whole installation (VC_LIMITS). */
export interface WorkspaceLimits {
  privateRepos: number | null;
  publicRepos: number | null;
  members: number | null;
  /** Minutes between scheduled rescans of one target. */
  rescanIntervalMinutes: number;
  /** Products every workspace gets. */
  entitlements: ('detect' | 'watch' | 'fix' | 'comply' | 'vendor')[];
  slack: boolean;
  sso: boolean;
  autoFix: boolean;
  /** Most packages one repository scan may inventory; over it the scan fails with a plain, non-retryable reason. null = no limit. */
  packagesPerScan: number | null;
  /** Days of check history kept for the workspace. */
  historyDays: number;
}

/** Countable things a limit applies to. */
export type LimitedResource = 'privateRepos' | 'publicRepos' | 'members';

/** What the rest of the system asks before doing something a limit covers. */
export interface LimitGuard {
  limits(tenantId: TenantId): Promise<WorkspaceLimits>;
  /** Throws LimitError when adding `n` more of `resource` would exceed the limit. */
  assertCanAdd(tenantId: TenantId, resource: LimitedResource, n: number): Promise<void>;
}

const LIMIT_LABEL: Record<LimitedResource, string> = { privateRepos: 'private repositories', publicRepos: 'public repositories', members: 'members' };

export class LimitError extends Error {
  constructor(readonly resource: LimitedResource, readonly limit: number) {
    super(`This installation allows ${limit} ${LIMIT_LABEL[resource]} per workspace; whoever runs it can raise the limit`);
  }
}

// ---------------------------------------------------------------- email

export interface EmailMessage {
  /** Recipient user id or invite email; resolved to an address only inside the Mailer. */
  to: { userId: string } | { email: string };
  template: EmailTemplateKey;
  /** Template data. No source code, no secrets; finding data only as ids, package names and versions. */
  data: Record<string, unknown>;
  /** Stable key so a retry never sends twice. */
  idempotencyKey: string;
}

export type EmailTemplateKey =
  | 'magic-link' | 'invite' | 'finding-alert' | 'weekly-digest' | 'fix-released'
  // One mail when a scan someone asked for (added the repository, pressed "Try again") finishes.
  | 'scan-done'
  // After a daily re-match or scheduled rescan, one mail per repository listing findings that had no fixed version at
  // the previous check and have one now (unsubscribe category fix-released).
  | 'fix-available'
  // Data-rights notices (mandatory: always sent, no unsubscribe): deletion scheduled (with the undo window), deletion
  // completed (the receipt), connected-host source data about to be deleted.
  | 'deletion-scheduled' | 'deletion-completed' | 'source-data-expiring';

export interface Mailer extends Keyed<'smtp' | 'postmark' | 'resend' | 'ses' | 'fake'> {
  send(message: EmailMessage): Promise<{ messageId: string }>;
}

// ---------------------------------------------------------------- triage

/**
 * A person's decision that keeps a finding out of the actionable list without changing what was found.
 * `not-affected` also moves the finding to NOT_AFFECTED (VEX statement with the justification).
 */
export interface Suppression {
  kind: 'snooze' | 'accepted-risk' | 'not-affected';
  /** snooze: until this time; accepted-risk: review date. */
  until?: string;
  /** OpenVEX justification for not-affected. */
  justification?: 'component_not_present' | 'vulnerable_code_not_present' | 'vulnerable_code_not_in_execute_path' | 'vulnerable_code_cannot_be_controlled_by_adversary' | 'inline_mitigations_already_exist';
  reason: string;
  by: string; // user id
  at: string;
}

export interface TriageStore {
  suppress(ctx: TenantContext, findingId: string, s: Suppression): Promise<void>;
  unsuppress(ctx: TenantContext, findingId: string, by: string, at: string): Promise<void>;
  assign(ctx: TenantContext, findingId: string, assignee: { teamId?: string; userId?: string }, by: string, at: string): Promise<void>;
  /** Active suppressions (expired snoozes excluded at `now`). */
  suppressions(ctx: TenantContext, findingIds: string[], now: string): Promise<Map<string, Suppression>>;
}

// ---------------------------------------------------------------- public free scan

export interface PublicScanRequest {
  /** Public HTTPS Git URL (any host) or an uploaded lockfile's id. */
  source: { gitUrl: string } | { uploadId: string };
  /** Hashed client address for rate limiting; never the raw IP. */
  clientKey: string;
  requestedAt: string;
}

export interface PublicScanRecord {
  id: string;
  /** Unguessable token for the private report link: only on creation (stored as a hash, WP-96). */
  token?: string;
  status: 'queued' | 'running' | 'done' | 'failed' | 'rejected';
  source: PublicScanRequest['source'];
  /** Rejection or failure reason in plain words (too large, rate limited, not a public repo, ...). */
  reason?: string;
  requestedAt: string;
  finishedAt?: string;
  expiresAt: string;
}

export type FindingWithSuppression = Finding & { suppression?: Suppression };

// ---------------------------------------------------------------- feature flags (contracts v0.10, WP-105)

/**
 * Capabilities the operator can switch on or off without a restart: globally, or for one workspace. Defaults:
 * packages/platform-core/src/flags/defaults.ts, overridden by VC_FLAG_<KEY>.
 */
export type FeatureFlagKey =
  | 'auto-fix' | 'comply' | 'slack' | 'sso' | 'ai' | 'email-digest'
  | 'host-gitlab' | 'host-bitbucket' | 'host-azure-devops' | 'host-gitea' | 'host-generic' | 'repo-upload'
  | 'login-gitlab' | 'login-bitbucket' | 'login-microsoft' | 'login-email' | 'login-google'
  // Scans read dependency files only. Reading source code (reachability analysis: is the vulnerable function actually
  // called?) is opt-in per workspace.
  | 'source-analysis';
export const FEATURE_FLAGS: readonly FeatureFlagKey[] = [
  'auto-fix', 'comply', 'slack', 'sso', 'ai', 'email-digest',
  'host-gitlab', 'host-bitbucket', 'host-azure-devops', 'host-gitea', 'host-generic', 'repo-upload',
  'login-gitlab', 'login-bitbucket', 'login-microsoft', 'login-email', 'login-google', 'source-analysis',
];

export interface FeatureFlags {
  /** Workspace override if set, else the global value, else the built-in default (off for paid features). */
  isEnabled(flag: FeatureFlagKey, tenantId?: TenantId): Promise<boolean>;
  /** Every flag's effective value for one workspace (for /v1/me and the web app). */
  snapshot(tenantId?: TenantId): Promise<Record<FeatureFlagKey, boolean>>;
  setGlobal(flag: FeatureFlagKey, enabled: boolean, by: string): Promise<void>;
  setForTenant(flag: FeatureFlagKey, tenantId: TenantId, enabled: boolean | null, by: string): Promise<void>;
}

// ---------------------------------------------------------------- product telemetry and feedback (contracts v0.10, WP-106)

/**
 * A product-usage event. Pseudonymous by construction: workspace id and an opaque actor hash, never names, emails,
 * repo names, package names or source code. Props are small enumerations and counts only (the schema in
 * packages/telemetry rejects anything else).
 */
export interface ProductEvent {
  name: ProductEventName;
  tenantId: TenantId;
  /** HMAC of the user id with a server pepper; absent for system events. */
  actor?: string;
  at: string;
  props?: Record<string, string | number | boolean>;
}

export type ProductEventName =
  // activation funnel
  | 'signed_up' | 'workspace_created' | 'host_connected' | 'repo_added' | 'first_scan_completed' | 'report_viewed'
  // engagement and outcomes
  | 'finding_triaged' | 'fix_pr_opened' | 'fix_pr_merged' | 'fix_pr_failed_ci' | 'invite_sent' | 'digest_opened' | 'upgrade_clicked'
  // scan health (system)
  | 'scan_completed' | 'scan_failed' | 'coverage_gap_seen'
  // explicit feedback
  | 'feedback_given' | 'finding_reported_wrong';

export interface EventSink {
  /** Fire-and-forget from the caller's view: never throws into a request; drops when the workspace opted out. */
  record(event: ProductEvent): Promise<void>;
}

/** What a person tells us directly (a finding is wrong, a thumbs up/down, a one-line comment). */
export interface FeedbackEntry {
  tenantId: TenantId;
  actor: string;
  kind: 'finding-wrong' | 'thumbs' | 'comment';
  /** finding-wrong: the advisory id and ecosystem only (public data), never the repo or package path. */
  advisoryId?: string;
  ecosystem?: string;
  reason?: 'not-used' | 'wrong-version' | 'already-fixed' | 'not-exploitable' | 'other';
  rating?: 1 | -1;
  /** Free text, length-capped, kept 180 days, never sent to an AI provider without redaction. */
  text?: string;
  at: string;
}

// ---------------------------------------------------------------- e-mail consent

/**
 * Optional e-mail (alerts, the weekly summary) is opt-in per person, default off. Mandatory mail (sign-in, invitations,
 * data-rights receipts) ignores this. Stored on the person, removed by account deletion, part of the account export.
 */
export interface EmailConsentState {
  /** Set when the person says yes; opting out clears it. */
  optedInAt?: string;
  /** When the person last said no: unticked the box, or used a one-click unsubscribe. */
  optedOutAt?: string;
}

/** Has the person opted in to optional e-mail? Default: no. */
export function hasEmailOptIn(st: EmailConsentState | null | undefined): boolean {
  if (!st?.optedInAt) return false;
  return !st.optedOutAt || st.optedOutAt < st.optedInAt;
}

/** Persistence of EmailConsentState (packages/accounts PgEmailConsentStore; FakeEmailConsentStore in fakes). */
export interface EmailConsentStore {
  /** null for an unknown or erased person. */
  get(userId: string): Promise<EmailConsentState | null>;
  /** Sets optedInAt, clears optedOutAt. */
  optIn(userId: string, at: string): Promise<void>;
  /** Sets optedOutAt, clears optedInAt. */
  optOut(userId: string, at: string): Promise<void>;
}
