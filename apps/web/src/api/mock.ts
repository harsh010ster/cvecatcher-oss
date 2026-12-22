import type { AccountDeletion, DueDays, DuePolicySettings, EmailConsent, Environment, FirstScan, RepoPage, InvitePreview } from './types.js';
import { MOCK_INSIGHTS } from './mock-insights.js';
import { mockScanReport } from './mock-scan-reports.js';
import type { FeedbackBody } from '../client/components/feedback.js';
/**
 * In-memory stand-in for apps/api (/v1), used by tests and by `pnpm --filter @cvecatcher/web dev`.
 * It follows the Wave 13 routes: sign-in, workspaces, members and invites, connections and the repo picker, repos
 * (add, add by URL, upload, remove), a first scan that finishes after `scanMs`, triage (suppress, assign, history),
 * limits with `limit_reached` errors, teams and coverage. Data of products the tenant lacks is stripped from findings.
 *
 * Node-only (imports contract fakes); never bundled.
 */
import { ALL_FLAGS_ON, hostEnabled } from '../client/flags.js';
import { findingGroupKey, type Finding, type GitProviderKey, type WorkspaceLimits, type Product, type Team, type WorkspaceRole } from '@cvecatcher/contracts';
import { ADV_LODASH, ADV_LOG4J, ADV_REQUESTS, sampleAsset, sampleFinding, sampleFix, sampleTeam } from '@cvecatcher/contracts/fakes';
import { compareFindings, isKev, isOpen, upgradeGroups } from '../client/model.js';
import { DEFAULT_DUE_DAYS, fixedAtOf, isFixedSinceLastScan, noveltyOf, overdueStreak, rankByUrgency, urgencyOf, weekStart, weeklyTrend, type ExploitationNow } from '../client/urgency.js';
import type { ApiUpstream, UpstreamResponse } from '../upstream.js';
import { buildCheckTimeline, nextCheckAt } from '../client/report/checks.js';
import { matchesClientFilters } from './client.js';
import {
  ApiError,
  FINDING_STATES,
  PRIORITY_TIERS,
  type AddByUrlInput,
  type AddReposItem,
  type AddReposResult,
  type ApiClient,
  type AuthProvider,
  type BulkItemResult,
  type Assignee,
  type BulkResult,
  type Connection,
  type ConnectCallbackInput,
  type ConnectStart,
  type ConnectStartInput,
  type Coverage,
  type CoverageTarget,
  type CreatedInvite,
  type FindingCounts,
  type FindingItem,
  type FindingQuery,
  type FindingsPage,
  type HistoryEvent,
  type HistoryPage,
  type Invite,
  type Member,
  type Page,
  type RemoteRepo,
  type Repo,
  type Session,
  type SuppressionView,
  type TriageAction,
  type UploadFile,
  type UploadResult,
  FEATURE_FLAG_KEYS,
  type FeatureFlagKey,
  type FeatureFlags,
  type FlagAdmin,
  EXPORT_COLUMNS,
  type AuditExport,
  type DownloadedFile,
  type ExportRequest,
  type AuditRow,
  type ReportScope,
  type ReportSummary,
  type ReportTrend,
  type RepoTimeline,
  type ScanProgress,
  type ScanReport,
  type ScanReportHead,
  type ScanReportPage,
  type Suggestion,
} from './types.js';

export type MockWorld = 'demo' | 'new';

export interface MockApiOptions {
  /**
   * 'demo' (default): a workspace with a GitHub connection, scanned repos and findings.
   * 'new': a workspace created at sign-up, nothing connected; findings appear when a repo's first scan finishes.
   */
  world?: MockWorld;
  products?: Product[];
  findings?: Finding[];
  teams?: Team[];
  tenantName?: string;
  roles?: string[];
  role?: WorkspaceRole;
  /** false: GET /v1/me answers 401 until sign-in (default true). */
  signedIn?: boolean;
  pageSize?: number;
  /** How long a first scan takes. Default 45 s. */
  scanMs?: number;
  /** Clock (tests use fake timers). */
  now?: () => number;
  /** Disable the session's legacy `products` field to exercise the entitlement fallback. */
  meWithoutProducts?: boolean;
  /**
   * WP-105 flag defaults (default: every flag on; DEFAULT_FLAGS gives a fresh installation). Flagged
   * endpoints answer 404 feature_disabled like the real api; GET /v1/me carries the snapshot.
   */
  flags?: Partial<FeatureFlags>;
  /** Send no `flags` in GET /v1/me (a deployment without flags). */
  meWithoutFlags?: boolean;
  /** Limit overrides over MOCK_LIMITS (nothing limited), e.g. tiny limits for limit tests. */
  limits?: Partial<MockLimits>;
  /** Which Git host apps are registered (GET /v1/me `gitHosts`). Default: absent (unknown, older API). */
  gitHosts?: Partial<Record<GitProviderKey, boolean>>;
  /**
   * Give the demo workspace a history relative to the clock (first-seen dates over the last weeks, fixes, a
   * daily rescan, an EPSS jump today), so the reports page has a trend and new / known / fixed to show. Default off
   * (tests of other views keep the fixed demo dates); `dev` turns it on.
   */
  history?: boolean;
  /** Today's exploitation data per advisory id (KEV now, EPSS today), as the real summary sends it. */
  exploitation?: Record<string, ExploitationNow>;
  /** False = the data-rights routes are not switched on (404), like a deployment before WP-141. Default true. */
  dataRights?: boolean;
}

/** What the mock's scans "find" per step (real-looking counts for the progress screen). */
export const MOCK_SCAN_COUNTS = { files: 14, packages: 312 } as const;

const CSRF = 'csrf-mock-token';

/** A finding as the launch product would have it: no AI verdict, no AI upgrade-risk estimate, no AI-authored change. */
function withoutAi(f: Finding): Finding {
  const { verdict, remediation, ...rest } = f;
  const out: Finding = { ...rest };
  if (verdict && verdict.source !== 'ai') out.verdict = verdict;
  if (remediation && !remediation.aiAuthored) out.remediation = remediation;
  if (f.fix?.risk?.source === 'ai') {
    const { risk: _r, ...fix } = f.fix;
    out.fix = fix;
  }
  return out;
}
const TENANT = 't-acme';
const USER = 'u-owner';
/** The personal ref id the mock gives a workspace user (the real api pseudonymises; never an e-mail). */
export const mockPersonRef = (userId: string): string => `pr-${userId}`;
const DAY = 86_400_000;
type MockLimits = Pick<WorkspaceLimits, 'privateRepos' | 'members'>;
export const MOCK_LIMITS: MockLimits = { privateRepos: null, members: null };

interface MockMember {
  userId: string;
  role: WorkspaceRole;
  joinedAt: string;
  displayName: string;
  email: string;
}

interface MockInvite extends Invite {
  token: string;
  tenantId: string;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const ok = (id: string): BulkItemResult => ({ id, ok: true });
const bad = (id: string, status: number, code: string, error: string): BulkItemResult => ({ id, ok: false, status, code, error });

/** Repos every mock connection can see. Findings of the demo dataset live in some of them. */
function remoteCatalogue(provider: GitProviderKey): RemoteRepo[] {
  const repos: [string, boolean, boolean][] = [
    ['acme/orders', true, false],
    ['acme/web', true, false],
    ['acme/data-pipeline', true, false],
    ['acme/internal-tools', true, false],
    ['acme/legacy-reports', true, false],
    ['acme/payments', true, false],
    ['acme/docs', false, false],
    ['acme/old-site', false, true],
  ];
  return repos.map(([fullName, priv, archived]) => ({ provider, fullName, defaultBranch: 'main', private: priv, archived, webUrl: `https://example.invalid/${fullName}`, alreadyAdded: false, targetId: null }));
}

export class MockApiClient implements ApiClient {
  readonly products: Product[];
  readonly calls: string[] = [];
  signedIn: boolean;
  role: WorkspaceRole;
  /** Last email a magic link was "sent" to (tests read it; the real api never echoes it). */
  lastMagicLink: { email: string; token: string } | undefined;
  private readonly allFindings: Finding[];
  private readonly teams: Team[];
  private readonly tenantName: string;
  private readonly roles: string[];
  private readonly pageSize: number;
  private readonly scanMs: number;
  private readonly clock: () => number;
  private readonly meWithoutProducts: boolean;
  private readonly meWithoutFlags: boolean;
  private readonly gitHosts: Partial<Record<GitProviderKey, boolean>> | undefined;
  /** Flag defaults, global values and per-workspace overrides (`${tenantId}|${flag}`). */
  private readonly flagDefaults: FeatureFlags;
  readonly globalFlags = new Map<FeatureFlagKey, boolean>();
  readonly workspaceFlags = new Map<string, boolean>();
  private workspaces: { tenantId: string; name: string; role: WorkspaceRole; joinedAt: string }[];
  private currentTenant = TENANT;
  private readonly connections: Connection[] = [];
  private readonly repos: Repo[] = [];
  /** targetId -> time the first scan finishes. */
  private readonly scans = new Map<string, number>();
  /** Scans that stop: targetId -> cause code + plain reason (tests set it; refs containing "too-large" do it). */
  readonly failScans = new Map<string, { cause: string; reason: string }>();
  /** Scans that stop moving (no update for 11 minutes): the progress screen says "taking longer than usual". */
  readonly stallScans = new Set<string>();
  dataRights: boolean;
  accountDeletion: AccountDeletion | null = null;
  private readonly suppressions = new Map<string, SuppressionView>();
  private readonly assignments = new Map<string, { to: Assignee; at: string; by: string }>();
  /** People page teams (team id -> person refs) and when "Assigned to me" was last opened. */
  private readonly teamMembers = new Map<string, Set<string>>();
  private assignmentsSeenAt: string | null = null;
  private readonly history = new Map<string, HistoryEvent[]>();
  private readonly members: MockMember[];
  private readonly invites: MockInvite[] = [];
  private readonly pendingStates = new Map<string, { provider: GitProviderKey; host?: string }>();
  private seq = 0;
  private readonly withHistory: boolean;
  private readonly exploitationNow: Record<string, ExploitationNow>;
  /** WP-115 "Suggest a feature / report a problem" (tests read it). */
  readonly suggestions: Suggestion[] = [];
  /** Set to make POST /v1/feedback reject kind "suggestion" like the WP-106 route does today. */
  rejectSuggestionKind = false;

  private readonly limits: MockLimits;

  constructor(opts: MockApiOptions = {}) {
    const world = opts.world ?? 'demo';
    const demo = opts.findings || opts.teams ? undefined : demoDataset();
    this.clock = opts.now ?? (() => Date.now());
    this.limits = { ...MOCK_LIMITS, ...opts.limits };
    this.products = opts.products ?? ['detect'];
    this.withHistory = opts.history === true;
    this.exploitationNow = { ...(opts.exploitation ?? (this.withHistory && demo ? DEMO_EXPLOITATION : {})) };
    const base = opts.findings ?? demo?.findings ?? [];
    const noAi = opts.flags?.ai === false;
    this.allFindings = [...(this.withHistory && demo ? demoHistory(base, this.clock()) : base)].map((f) => (noAi ? withoutAi(f) : f)).sort(compareFindings);
    this.teams = [...(opts.teams ?? demo?.teams ?? [])].sort((a, b) => cmp(a.id, b.id));
    this.tenantName = opts.tenantName ?? 'Acme';
    this.roles = opts.roles ?? ['tenant-admin'];
    this.role = opts.role ?? 'owner';
    this.signedIn = opts.signedIn ?? true;
    this.pageSize = opts.pageSize ?? 50;
    this.scanMs = opts.scanMs ?? 45_000;
    this.dataRights = opts.dataRights ?? true;
    this.meWithoutProducts = opts.meWithoutProducts ?? false;
    this.meWithoutFlags = opts.meWithoutFlags ?? false;
    this.gitHosts = opts.gitHosts;
    this.flagDefaults = { ...ALL_FLAGS_ON, ...opts.flags };
    const joined = '2026-01-01T00:00:00.000Z';
    this.workspaces = [{ tenantId: TENANT, name: this.tenantName, role: this.role, joinedAt: joined }];
    this.members = [
      { userId: USER, role: this.role, joinedAt: joined, displayName: 'You', email: 'you@acme.example' },
      ...(world === 'demo'
        ? [
            { userId: 'u-2', role: 'admin' as const, joinedAt: joined, displayName: 'Sam', email: 'sam@acme.example' },
            { userId: 'u-3', role: 'member' as const, joinedAt: joined, displayName: 'Kim', email: 'kim@acme.example' },
          ]
        : []),
    ];
    if (world === 'demo') {
      const c: Connection = { id: 'conn-github-acme', provider: 'github', host: null, auth: 'app', account: '4242', createdAt: joined };
      this.connections.push(c);
      const refs = [...new Set(this.allFindings.map((f) => f.targetRef))].sort();
      for (const ref of refs) {
        const r = this.repoFor(c, ref);
        this.repos.push(r);
        this.scans.set(r.id, 0);
      }
    }
  }

  // ------------------------------------------------------------ helpers

  private now(): string {
    return new Date(this.clock()).toISOString();
  }

  private has(p: Product): boolean {
    return this.products.includes(p);
  }

  private guardSignedIn(): void {
    if (!this.signedIn) throw new ApiError(401, 'sign-in required', 'session_required');
  }

  private guardWrite(): void {
    this.guardSignedIn();
    if (this.role === 'viewer') throw new ApiError(403, 'viewers cannot change this workspace', 'forbidden');
  }

  private guardManager(): void {
    this.guardWrite();
    if (this.role !== 'owner' && this.role !== 'admin') throw new ApiError(403, 'only owners and admins manage members', 'forbidden');
  }

  private repoFor(c: Connection, ref: string): Repo {
    return { id: `repo-${c.provider}-${ref.replace(/[^a-z0-9]+/gi, '-')}`, kind: 'repo', provider: c.provider, host: c.host, ref, defaultBranch: 'main', environment: 'prod', internetFacing: true, connectionId: c.id, vendoredScan: false, includeTestFixtures: false };
  }

  /** WP-115 scan history per repo: the last scan, and the one before (a daily rescan in history mode). */
  private scanTimes(r: Repo): { lastScanAt: string | null; previousScanAt: string | null } {
    const done = this.scans.get(r.id);
    if (done === undefined || done > this.clock()) return { lastScanAt: null, previousScanAt: null };
    if (this.withHistory && done === 0) return { lastScanAt: new Date(this.clock() - 2 * HOUR).toISOString(), previousScanAt: new Date(this.clock() - DAY - 2 * HOUR).toISOString() };
    return { lastScanAt: new Date(Math.max(done, Date.parse('2026-01-01T00:00:00.000Z'))).toISOString(), previousScanAt: null };
  }

  private scanned(targetRef: string): boolean {
    const repo = this.repos.find((r) => r.ref === targetRef);
    if (!repo) return false;
    const done = this.scans.get(repo.id);
    return done !== undefined && done <= this.clock();
  }

  /** Findings of repos whose first scan finished, with triage state attached. */
  private findings(): FindingItem[] {
    return this.allFindings.filter((f) => this.scanned(f.targetRef)).map((f) => this.view(f));
  }

  private findingById(id: string): Finding | undefined {
    return this.allFindings.find((x) => x.id === id && this.scanned(x.targetRef));
  }

  /** What the real api returns: no fix data without Watch, no remediation data without Fix. */
  private view(f: Finding): FindingItem {
    const out: FindingItem = { ...f, aiDerived: f.verdict?.source === 'ai' || f.fix?.risk?.source === 'ai' || f.remediation?.aiAuthored === true };
    if (!this.has('watch')) delete out.fix;
    if (!this.has('fix')) delete out.remediation;
    const s = this.activeSuppression(f.id);
    out.suppression = s ?? null;
    out.assignment = this.assignments.get(f.id)?.to ?? null;
    return out;
  }

  private activeSuppression(id: string): SuppressionView | undefined {
    const s = this.suppressions.get(id);
    if (!s) return undefined;
    if (s.until && s.until <= this.now()) {
      this.suppressions.delete(id);
      this.event(id, { type: 'expired', kind: s.kind });
      return undefined;
    }
    return s;
  }

  private event(id: string, e: Omit<HistoryEvent, 'id' | 'at'>): void {
    const list = this.history.get(id) ?? [];
    list.push({ id: `ev-${++this.seq}`, at: this.now(), ...e });
    this.history.set(id, list);
  }

  private privateRepoCount(): number {
    return this.repos.filter((r) => r.kind === 'upload' || remoteCatalogue(r.provider).find((x) => x.fullName === r.ref)?.private !== false).length;
  }

  private assertLimit(privateRepos: number): void {
    const limit = this.limits.privateRepos;
    if (limit === null || privateRepos <= 0) return;
    if (this.privateRepoCount() + privateRepos > limit) {
      throw new ApiError(409, `This installation allows ${limit} private repositories per workspace`, 'limit_reached', { resource: 'privateRepos', limit, requested: privateRepos });
    }
  }

  private startScan(ids: string[]): AddReposResult['firstScan'] {
    for (const id of ids) {
      if (this.scans.has(id)) continue;
      this.scans.set(id, this.clock() + this.scanMs);
      const ref = this.repos.find((r) => r.id === id)?.ref ?? '';
      if (/too-large/.test(ref)) this.failScans.set(id, { cause: 'too_many_files', reason: 'This repository has more dependency files than one scan can read.' });
    }
    return { status: ids.length ? 'started' : 'already_started', targetIds: ids };
  }

  // ------------------------------------------------------------ feature flags

  /** Effective value for a workspace (override > global > default); no workspace = global. */
  flag(f: FeatureFlagKey, tenantId: string | undefined = this.currentTenant): boolean {
    const o = tenantId ? this.workspaceFlags.get(`${tenantId}|${f}`) : undefined;
    return o ?? this.globalFlags.get(f) ?? this.flagDefaults[f];
  }

  flagSnapshot(tenantId: string | undefined = this.currentTenant): FeatureFlags {
    return Object.fromEntries(FEATURE_FLAG_KEYS.map((f) => [f, this.flag(f, tenantId)])) as FeatureFlags;
  }

  private requireFlag(f: FeatureFlagKey): void {
    if (!this.flag(f)) throw new ApiError(404, 'This feature is not available', 'feature_disabled', { code: 'feature_disabled', flag: f });
  }

  private guardOperator(): void {
    if (!this.roles.includes('platform-admin')) throw new ApiError(403, 'forbidden', undefined, { permission: 'coverage.admin' });
  }

  async getFlagAdmin(): Promise<FlagAdmin> {
    this.calls.push('getFlagAdmin');
    this.guardOperator();
    return {
      flags: FEATURE_FLAG_KEYS.map((flag) => {
        const g = this.globalFlags.get(flag);
        const overrides = [...this.workspaceFlags.entries()]
          .filter(([k]) => k.endsWith(`|${flag}`))
          .map(([k, enabled]) => ({ tenantId: k.slice(0, k.length - flag.length - 1), enabled, by: 'pr_operator', at: new Date(this.clock()).toISOString() }));
        return { flag, default: this.flagDefaults[flag], global: g ?? null, effective: g ?? this.flagDefaults[flag], overrides };
      }),
      changes: [],
    };
  }

  readonly feedback: FeedbackBody[] = [];
  async sendFeedback(body: FeedbackBody): Promise<void> {
    this.calls.push(`sendFeedback ${body.kind}`);
    this.feedback.push(body);
  }

  async setGlobalFlags(flags: Partial<FeatureFlags>): Promise<void> {
    this.calls.push(`setGlobalFlags ${Object.keys(flags).sort().join(',')}`);
    this.guardOperator();
    for (const [k, v] of Object.entries(flags)) {
      if (!(FEATURE_FLAG_KEYS as readonly string[]).includes(k) || typeof v !== 'boolean') throw new ApiError(400, 'unknown flag', 'unknown_flag');
      this.globalFlags.set(k as FeatureFlagKey, v);
    }
  }

  async setWorkspaceFlag(flag: FeatureFlagKey, tenantId: string, enabled: boolean | null): Promise<void> {
    this.calls.push(`setWorkspaceFlag ${flag} ${tenantId} ${String(enabled)}`);
    this.guardOperator();
    if (!(FEATURE_FLAG_KEYS as readonly string[]).includes(flag)) throw new ApiError(404, 'unknown flag', 'unknown_flag');
    if (enabled === null) this.workspaceFlags.delete(`${tenantId}|${flag}`);
    else this.workspaceFlags.set(`${tenantId}|${flag}`, enabled);
  }

  // ------------------------------------------------------------ session

  async getSession(): Promise<Session> {
    this.calls.push('getSession');
    this.guardSignedIn();
    const current = this.workspaces.find((w) => w.tenantId === this.currentTenant)!;
    return {
      tenantId: current.tenantId,
      tenantName: current.name,
      products: [...this.products],
      roles: [...this.roles],
      entitlementsKnown: true,
      user: { id: USER, email: 'you@acme.example', displayName: 'You', emailVerified: true },
      personRef: mockPersonRef(USER),
      workspaces: this.workspaces.map((w) => ({ ...w, current: w.tenantId === this.currentTenant })),
      role: current.role,
      csrfToken: CSRF,
      flags: this.meWithoutFlags ? { ...ALL_FLAGS_ON } : this.flagSnapshot(),
      ...(this.gitHosts ? { gitHosts: { ...this.gitHosts } } : {}),
    };
  }

  /** GET /v1/me as the real route answers (no tenantName/products unless asked for the legacy shape). */
  meBody(): Record<string, unknown> {
    const current = this.workspaces.find((w) => w.tenantId === this.currentTenant)!;
    return {
      tenantId: current.tenantId,
      roles: [...this.roles],
      ...(this.meWithoutProducts ? {} : { products: [...this.products] }),
      user: { id: USER, email: 'you@acme.example', displayName: 'You', emailVerified: true, createdAt: '2026-01-01T00:00:00.000Z' },
      workspaces: this.workspaces.map((w) => ({ ...w, current: w.tenantId === this.currentTenant })),
      session: { tenantId: current.tenantId, role: current.role },
      csrfToken: CSRF,
      ...(this.meWithoutFlags ? {} : { flags: this.flagSnapshot() }),
      ...(this.gitHosts ? { gitHosts: { ...this.gitHosts } } : {}),
    };
  }

  async listProviders(): Promise<AuthProvider[]> {
    this.calls.push('listProviders');
    const all = [{ key: 'github' }, { key: 'gitlab' }, { key: 'bitbucket' }, { key: 'microsoft' }, { key: 'google' }, { key: 'email' }];
    // Like the real route: sign-in methods beyond GitHub only while their login-* flag is on (global).
    return all.filter((p) => p.key === 'github' || this.flag(`login-${p.key}` as FeatureFlagKey, undefined));
  }

  async startEmailSignIn(email: string): Promise<{ expiresAt: string }> {
    this.calls.push('startEmailSignIn');
    if (!email.includes('@')) throw new ApiError(400, 'email is invalid', 'invalid_input');
    this.lastMagicLink = { email, token: `mock-magic-link-${++this.seq}` };
    return { expiresAt: new Date(this.clock() + 15 * 60_000).toISOString() };
  }

  /** The verify step of a magic link or provider callback: signs the person in. */
  completeSignIn(token?: string): boolean {
    if (token !== undefined && token !== this.lastMagicLink?.token) return false;
    this.signedIn = true;
    this.lastMagicLink = undefined;
    return true;
  }

  async signOut(): Promise<void> {
    this.calls.push('signOut');
    this.signedIn = false;
  }

  async createWorkspace(name: string): Promise<{ tenantId: string }> {
    this.calls.push('createWorkspace');
    this.guardSignedIn();
    if (!name.trim()) throw new ApiError(400, 'name must be a non-empty string', 'invalid_input');
    const tenantId = `t-${++this.seq}`;
    this.workspaces.push({ tenantId, name: name.trim(), role: 'owner', joinedAt: this.now() });
    this.currentTenant = tenantId;
    return { tenantId };
  }

  async switchWorkspace(tenantId: string): Promise<void> {
    this.calls.push(`switchWorkspace ${tenantId}`);
    this.guardSignedIn();
    const w = this.workspaces.find((x) => x.tenantId === tenantId);
    if (!w) throw new ApiError(404, 'not a member of this workspace', 'not_member');
    this.currentTenant = tenantId;
    this.role = w.role;
  }

  /** Test helper: an invite another workspace sent to this person. */
  seedInvite(role: WorkspaceRole = 'member'): { id: string; token: string } {
    const inv: MockInvite = { id: `inv-${++this.seq}`, email: 'you@acme.example', role, createdAt: this.now(), expiresAt: new Date(this.clock() + 7 * DAY).toISOString(), token: `tok-${this.seq}`, tenantId: 't-globex' };
    this.invites.push(inv);
    return { id: inv.id, token: inv.token };
  }

  async previewInvite(inviteId: string, token: string): Promise<InvitePreview | null> {
    this.calls.push(`previewInvite ${inviteId}`);
    const inv = this.invites.find((i) => i.id === inviteId);
    if (!inv || !inv.email || inv.expiresAt <= this.now() || inv.token !== token) return null;
    return { email: inv.email, role: inv.role, expiresAt: inv.expiresAt };
  }

  /**
   * The e-mail opt-in (same rules as apps/api routes/email-consent.ts). The mock starts as "asked, not opted in" so the
   * first-run card stays out of unrelated tests; set `emailConsent = { optedIn: false, asked: false }` to see it.
   */
  emailConsent: EmailConsent = { optedIn: false, asked: true, optedOutAt: '2026-11-29T00:00:00.000Z' };

  async getEmailConsent(): Promise<EmailConsent> {
    this.calls.push('getEmailConsent');
    this.guardSignedIn();
    return { ...this.emailConsent };
  }

  async setEmailConsent(optedIn: boolean): Promise<EmailConsent> {
    this.calls.push(`setEmailConsent:${optedIn}`);
    this.guardSignedIn();
    const at = new Date(this.clock()).toISOString();
    this.emailConsent = optedIn ? { optedIn: true, optedInAt: at, asked: true } : { optedIn: false, optedOutAt: at, asked: true };
    return { ...this.emailConsent };
  }

  /** The workspace's due dates (null = never set: the default policy). Same rules as apps/api routes/settings.ts. */
  duePolicy: DueDays | null = null;
  private policy(): DueDays {
    return this.duePolicy ?? { ...DEFAULT_DUE_DAYS };
  }

  async getDuePolicy(): Promise<DuePolicySettings> {
    this.calls.push('getDuePolicy');
    this.guardSignedIn();
    return { policy: this.policy(), isDefault: this.duePolicy === null, defaultPolicy: { ...DEFAULT_DUE_DAYS } };
  }

  async setDuePolicy(policy: DueDays): Promise<DuePolicySettings> {
    this.calls.push(`setDuePolicy ${JSON.stringify(policy)}`);
    this.guardManager();
    const ok = (v: unknown) => typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= 3650;
    if (!ok(policy.exploited)) throw new ApiError(400, 'exploited must be a whole number of days from 1 to 3650', 'invalid_input');
    for (const k of ['critical', 'high', 'medium', 'low'] as const) {
      if (policy[k] !== null && !ok(policy[k])) throw new ApiError(400, `${k} must be a whole number of days from 1 to 3650, or null for no due date`, 'invalid_input');
    }
    this.duePolicy = { ...policy };
    return { policy: this.policy(), isDefault: false, defaultPolicy: { ...DEFAULT_DUE_DAYS } };
  }

  async acceptInvite(inviteId: string, token?: string): Promise<{ tenantId: string; role: WorkspaceRole }> {
    this.calls.push(`acceptInvite ${inviteId}`);
    this.guardSignedIn();
    const inv = this.invites.find((i) => i.id === inviteId);
    if (!inv || inv.expiresAt <= this.now()) throw new ApiError(410, 'invite is unknown, used or expired', 'invite_invalid');
    if (token !== undefined && token !== inv.token) throw new ApiError(410, 'invite is unknown, used or expired', 'invite_invalid');
    this.invites.splice(this.invites.indexOf(inv), 1);
    if (!this.workspaces.some((w) => w.tenantId === inv.tenantId)) this.workspaces.push({ tenantId: inv.tenantId, name: inv.tenantId === 't-globex' ? 'Globex' : inv.tenantId, role: inv.role, joinedAt: this.now() });
    return { tenantId: inv.tenantId, role: inv.role };
  }

  // ------------------------------------------------------------ findings

  async getCounts(): Promise<FindingCounts> {
    this.calls.push('getCounts');
    this.guardSignedIn();
    const all = this.findings();
    const open = all.filter(isOpen);
    const byState: FindingCounts['byState'] = {};
    for (const s of FINDING_STATES) {
      const n = all.filter((f) => f.state === s).length;
      if (n) byState[s] = n;
    }
    const byPriority: FindingCounts['byPriority'] = {};
    for (const t of PRIORITY_TIERS) {
      const n = open.filter((f) => f.priority.tier === t).length;
      if (n) byPriority[t] = n;
    }
    const byTeam: Record<string, number> = {};
    for (const f of open) byTeam[f.owner.teamId] = (byTeam[f.owner.teamId] ?? 0) + 1;
    return { total: all.length, kev: open.filter(isKev).length, byState, byPriority, byTeam };
  }

  async listFindings(q: FindingQuery): Promise<FindingsPage> {
    this.calls.push(`listFindings${queryKey(q)}`);
    this.guardSignedIn();
    const matches = this.findings().filter(
      (f) =>
        (!q.team || f.owner.teamId === q.team) &&
        (!q.state || f.state === q.state) &&
        (!q.priority || f.priority.tier === q.priority) &&
        (!q.ownership || f.owner.resolvedBy === 'default') &&
        matchesClientFilters(f, q),
    );
    const start = q.cursor ? Number(q.cursor) : 0;
    const size = q.limit ?? this.pageSize;
    return { items: matches.slice(start, start + size), nextCursor: start + size < matches.length ? String(start + size) : null };
  }

  async getFinding(id: string): Promise<FindingItem> {
    this.calls.push(`getFinding ${id}`);
    this.guardSignedIn();
    const f = this.findingById(id);
    if (!f) throw new ApiError(404, 'finding not found', 'not_found');
    // As the api: every file of the finding's row (same advisory, package version and repo).
    const key = findingGroupKey(f);
    const files = this.allFindings
      .filter((x) => this.scanned(x.targetRef) && findingGroupKey(x) === key)
      .map((x) => ({ findingId: x.id, manifestPath: x.asset.location.manifestPath ?? null, state: x.state }))
      .sort((a, b) => cmp(a.manifestPath ?? '', b.manifestPath ?? '') || cmp(a.findingId, b.findingId));
    return { ...this.view(f), files };
  }

  async getHistory(id: string): Promise<HistoryPage> {
    this.calls.push(`getHistory ${id}`);
    this.guardSignedIn();
    const f = this.findingById(id);
    if (!f) throw new ApiError(404, 'finding not found', 'not_found');
    const a = this.assignments.get(id);
    return {
      findingId: id,
      state: f.state,
      current: { suppression: this.activeSuppression(id) ?? null, assignment: a ? { assignee: { ...a.to } } : null },
      items: [...(this.history.get(id) ?? [])],
      nextCursor: null,
    };
  }

  private bulk(ids: readonly string[], one: (f: Finding) => BulkItemResult): BulkResult {
    this.guardWrite();
    if (ids.length === 0 || ids.length > 500) throw new ApiError(400, 'ids must hold 1 to 500 finding ids', ids.length ? 'bulk_limit' : 'invalid_ids');
    const results = [...new Set(ids)].map((id) => {
      const f = this.findingById(id);
      return f ? one(f) : bad(id, 404, 'not_found', 'finding not found');
    });
    const succeeded = results.filter((r) => r.ok).length;
    return { results, succeeded, failed: results.length - succeeded };
  }

  async suppress(ids: readonly string[], a: TriageAction): Promise<BulkResult> {
    this.calls.push(`suppress ${a.kind} ${ids.length}`);
    if (!a.reason.trim()) throw new ApiError(400, 'reason must be a non-empty string', 'invalid_reason');
    if (a.kind !== 'not-affected' && Date.parse(a.until) <= this.clock()) throw new ApiError(400, 'until must be in the future', 'invalid_until');
    return this.bulk(ids, (f) => {
      const s: SuppressionView = { kind: a.kind, reason: a.reason.trim(), at: this.now(), ...(a.kind === 'not-affected' ? { justification: a.justification } : { until: a.until }) };
      this.suppressions.set(f.id, s);
      this.event(f.id, { type: 'suppressed', kind: a.kind, ...(s.until ? { until: s.until } : {}), ...(s.justification ? { justification: s.justification } : {}), reason: s.reason, by: USER });
      return ok(f.id);
    });
  }

  async unsuppress(ids: readonly string[]): Promise<BulkResult> {
    this.calls.push(`unsuppress ${ids.length}`);
    return this.bulk(ids, (f) => {
      const was = this.activeSuppression(f.id);
      if (!was) return bad(f.id, 409, 'not_suppressed', 'finding is not suppressed');
      this.suppressions.delete(f.id);
      this.event(f.id, { type: 'unsuppressed', kind: was.kind, by: USER });
      return ok(f.id);
    });
  }

  async assign(ids: readonly string[], to: Assignee | null): Promise<BulkResult> {
    const teamId = to?.teamId ?? null;
    const userId = to?.userId ?? null;
    this.calls.push(`assign ${teamId ?? (userId ? `user:${userId}` : '-')} ${ids.length}`);
    if (teamId && !this.teams.some((t) => t.id === teamId)) throw new ApiError(400, 'unknown team', 'unknown_team');
    if (userId && !this.members.some((m) => mockPersonRef(m.userId) === userId)) throw new ApiError(400, 'user not found', 'unknown_user');
    return this.bulk(ids, (f) => {
      if (teamId || userId) this.assignments.set(f.id, { to: { ...(teamId ? { teamId } : {}), ...(userId ? { userId } : {}) }, at: this.now(), by: mockPersonRef(USER) });
      else this.assignments.delete(f.id);
      this.event(f.id, { type: 'assigned', teamId, userId, by: USER });
      return ok(f.id);
    });
  }

  /** Teams the signed-in person is in (People page). */
  private myTeams(): string[] {
    const me = mockPersonRef(USER);
    return [...this.teamMembers].filter(([, refs]) => refs.has(me)).map(([t]) => t);
  }

  /** For tests and the dev server: an assignment someone else made (it counts in "Assigned to me"). */
  assignAs(ids: readonly string[], to: Assignee, byUserId: string, at = this.now()): void {
    for (const id of ids) this.assignments.set(id, { to: { ...to }, at, by: mockPersonRef(byUserId) });
  }

  async getNewAssignments(): Promise<number> {
    this.calls.push('getNewAssignments');
    this.guardSignedIn();
    const me = mockPersonRef(USER);
    const teams = this.myTeams();
    const rows = new Set<string>();
    for (const f of this.allFindings) {
      const a = this.assignments.get(f.id);
      if (!a || a.by === me || !isOpen(f) || !this.scanned(f.targetRef)) continue;
      if (this.assignmentsSeenAt !== null && a.at <= this.assignmentsSeenAt) continue;
      if (a.to.userId === me || (a.to.teamId && teams.includes(a.to.teamId))) rows.add(findingGroupKey(f));
    }
    return rows.size;
  }

  async markAssignmentsSeen(): Promise<void> {
    this.calls.push('markAssignmentsSeen');
    this.guardSignedIn();
    this.assignmentsSeenAt = this.now();
  }

  async getCoverage(): Promise<Coverage> {
    this.calls.push('getCoverage');
    this.guardSignedIn();
    const targets: CoverageTarget[] = this.repos
      .filter((r) => {
        const done = this.scans.get(r.id);
        return done !== undefined && done <= this.clock();
      })
      .map((r) => {
        const done = this.scans.get(r.id)!;
        const legacy = r.ref === 'acme/legacy-reports';
        return {
          targetId: r.id,
          scanId: `scan-${r.id}`,
          recordedAt: new Date(Math.max(done, Date.parse('2026-01-01T00:00:00.000Z'))).toISOString(),
          total: 120,
          checked: legacy ? 96 : 120,
          ratio: legacy ? 0.8 : 1,
          byEcosystem: [{ key: legacy ? 'maven' : 'npm', total: 120, checked: legacy ? 96 : 120, ratio: legacy ? 0.8 : 1 }],
          gaps: legacy ? [{ kind: 'unresolved_version', ecosystem: 'maven', basename: 'build.gradle', entries: 24, components: 24 }] : [],
        };
      })
      .sort((a, b) => cmp(a.targetId, b.targetId));
    const total = targets.reduce((n, t) => n + t.total, 0);
    const checked = targets.reduce((n, t) => n + t.checked, 0);
    return { summary: { targets: targets.length, total, checked, ratio: total ? Math.round((checked / total) * 10_000) / 10_000 : 1 }, targets };
  }

  // ------------------------------------------------------------ WP-115 reports

  private reportScope(repo?: string): { scope: ReportScope; findings: FindingItem[]; repos: Repo[] } {
    this.guardSignedIn();
    if (!repo) return { scope: { kind: 'workspace' }, findings: this.findings(), repos: [...this.repos] };
    const r = this.repos.find((x) => x.id === repo);
    if (!r) throw new ApiError(404, 'repo not found', 'not_found');
    return { scope: { kind: 'repo', targetId: r.id, ref: r.ref }, findings: this.findings().filter((f) => f.targetRef === r.ref), repos: [r] };
  }

  /**
   * WP-123 repository timeline: in history mode a daily check over the last two weeks (the last one is the summary's
   * last scan), otherwise the scans the mock knows (first scan, then the summary's previous/last). Built with the same
   * pure function as the web uses for the read-only view (client/report/checks.ts).
   */
  async getRepoTimeline(repo: string, limit = 30): Promise<RepoTimeline> {
    this.calls.push(`getRepoTimeline ${repo}`);
    this.guardSignedIn();
    const r = this.repos.find((x) => x.id === repo);
    if (!r) throw new ApiError(404, 'repo not found', 'not_found');
    const times = this.scanTimes(r);
    const checks: { checkId: string; checkedAt: string }[] = [];
    if (times.lastScanAt) {
      const last = Date.parse(times.lastScanAt);
      const n = this.withHistory ? 14 : times.previousScanAt ? 2 : 1;
      for (let i = n - 1; i >= 0; i--) checks.push({ checkId: `check-${r.id}-${i}`, checkedAt: new Date(last - i * DAY).toISOString() });
    }
    const findings = this.findings().filter((f) => f.targetRef === r.ref);
    const entries = buildCheckTimeline(findings, checks).slice(0, Math.max(1, Math.min(200, limit)));
    return {
      generatedAt: this.now(),
      repo: { targetId: r.id, ref: r.ref },
      entries,
      nextCheckAt: nextCheckAt(times.lastScanAt, this.clock()),
      exact: false,
    };
  }

  /**
   * Saved scan reports: one per scan the mock knows (the last, and the one before in history mode).
   * The older report holds the findings first seen by then, as open (their later triage was not there yet).
   */
  private async scanReports(): Promise<ScanReport[]> {
    const cov = new Map((await this.getCoverage()).targets.map((t) => [t.targetId, t]));
    this.calls.pop();
    const out: ScanReport[] = [];
    for (const r of this.repos) {
      const times = this.scanTimes(r);
      const findings = this.findings().filter((f) => f.targetRef === r.ref && f.state !== 'FIXED');
      const base = { targetId: r.id, targetRef: r.ref, ...(cov.get(r.id) ? { coverage: cov.get(r.id)! } : {}) };
      if (times.lastScanAt) out.push(mockScanReport({ ...base, id: `rpt_${r.id}_last`, scannedAt: times.lastScanAt, revision: 'a1b2c3d', findings }));
      if (times.previousScanAt) {
        const then = times.previousScanAt;
        const older = findings.filter((f) => f.createdAt <= then).map((f) => ({ ...f, suppression: null, state: 'AFFECTED' as const }));
        out.push(mockScanReport({ ...base, id: `rpt_${r.id}_prev`, scannedAt: then, revision: '9f8e7d6', findings: older }));
      }
    }
    return out.sort((a, b) => cmp(b.scannedAt, a.scannedAt) || cmp(a.id, b.id));
  }

  private static head(r: ScanReport): ScanReportHead {
    const { findings: _f, gaps: _g, ...head } = r;
    return head;
  }

  async listScanReports(q: { repo?: string; before?: string; limit?: number } = {}): Promise<ScanReportPage> {
    this.calls.push(`listScanReports${q.repo ? ` ${q.repo}` : ''}`);
    this.guardSignedIn();
    const limit = q.limit ?? 50;
    const all = (await this.scanReports()).filter((r) => (!q.repo || r.targetId === q.repo) && (!q.before || r.scannedAt < q.before));
    const items = all.slice(0, limit);
    return { items: items.map(MockApiClient.head), nextBefore: all.length > limit ? items.at(-1)!.scannedAt : null };
  }

  async latestScanReports(): Promise<ScanReportHead[]> {
    this.calls.push('latestScanReports');
    this.guardSignedIn();
    const seen = new Set<string>();
    return (await this.scanReports()).filter((r) => (seen.has(r.targetId) ? false : (seen.add(r.targetId), true))).map(MockApiClient.head);
  }

  async getScanReport(id: string): Promise<ScanReport> {
    this.calls.push(`getScanReport ${id}`);
    this.guardSignedIn();
    const r = (await this.scanReports()).find((x) => x.id === id);
    if (!r) throw new ApiError(404, 'report not found', 'not_found');
    return r;
  }

  private exploitationMap(): Map<string, ExploitationNow> {
    return new Map(Object.entries(this.exploitationNow));
  }

  async getReportSummary(repo?: string): Promise<ReportSummary> {
    this.calls.push(`getReportSummary${repo ? ` ${repo}` : ''}`);
    const { scope, findings, repos } = this.reportScope(repo);
    const nowMs = this.clock();
    const exp = this.exploitationMap();
    const open = findings.filter((f) => isOpen(f) && !f.suppression);
    const ranked = rankByUrgency(open, nowMs, exp, this.policy());
    const cov = await this.getCoverage();
    this.calls.pop();
    const covTargets = cov.targets.filter((t) => repos.some((r) => r.id === t.targetId));
    const eco = new Map<string, { total: number; checked: number }>();
    for (const t of covTargets) for (const e of t.byEcosystem) {
      const x = eco.get(e.key) ?? { total: 0, checked: 0 };
      eco.set(e.key, { total: x.total + e.total, checked: x.checked + e.checked });
    }
    const total = covTargets.reduce((n, t) => n + t.total, 0);
    const checked = covTargets.reduce((n, t) => n + t.checked, 0);
    const ratio = (c: number, t: number) => (t ? Math.round((c / t) * 10_000) / 10_000 : 1);
    const refOf = new Map(this.repos.map((r) => [r.id, r.ref]));
    const gaps = covTargets.flatMap((t) => t.gaps.map((g) => ({ targetId: t.targetId, ref: refOf.get(t.targetId) ?? t.targetId, ...g })));
    const scans = new Map(repos.map((r) => [r.ref, this.scanTimes(r)]));
    const watch = this.has('watch');
    const weekAgo = weekStart(nowMs);
    const exploited = (f: Finding) => exp.get(f.advisoryId)?.kev ?? isKev(f);
    const fixed = findings.filter((f) => isFixedSinceLastScan(f, scans));
    const groups = watch ? upgradeGroups(ranked.map((r) => r.finding)) : [];
    return {
      generatedAt: this.now(),
      scope,
      tiles: { open: open.length, exploited: open.filter(exploited).length, withFix: watch ? open.filter((f) => !!f.fix).length : null, coverage: covTargets.length ? ratio(checked, total) : null, notChecked: gaps.reduce((n, g) => n + g.components, 0) },
      byPriority: Object.fromEntries(PRIORITY_TIERS.map((t) => [t, open.filter((f) => f.priority.tier === t).length])) as ReportSummary['byPriority'],
      suppressed: findings.filter((f) => isOpen(f) && f.suppression).length,
      coverage: covTargets.length ? { total, checked, ratio: ratio(checked, total), byEcosystem: [...eco].sort(([a], [b]) => cmp(a, b)).map(([key, v]) => ({ key, ...v, ratio: ratio(v.checked, v.total) })) } : null,
      gaps,
      freshness: this.withHistory || covTargets.length
        ? [
            { source: 'epss', fetchedAt: new Date(nowMs - 3 * HOUR).toISOString(), ageHours: 3, stale: false },
            { source: 'kev', fetchedAt: new Date(nowMs - 3 * HOUR).toISOString(), ageHours: 3, stale: false },
            { source: 'osv', fetchedAt: new Date(nowMs - HOUR).toISOString(), ageHours: 1, stale: false },
          ]
        : [],
      staleAfterHours: 48,
      topUpgrades: groups.slice(0, 8).map((g) => ({ packageName: g.packageName, ecosystem: g.ecosystem, from: g.from, to: g.to, bump: g.bump, withinConstraint: g.withinConstraint, fixes: g.findings.length, kev: g.kev, findingIds: g.findings.map((f) => f.id).sort(), repos: g.repos, ...(g.prUrl ? { prUrl: g.prUrl } : {}) })),
      locked: watch ? [] : ['watch'],
      repos: repos.map((r) => ({ targetId: r.id, ref: r.ref, ...this.scanTimes(r) })).sort((a, b) => cmp(a.ref, b.ref)),
      changes: {
        newSinceLastScan: open.filter((f) => noveltyOf(f, scans).kind === 'new').length,
        fixedSinceLastScan: fixed.length,
        fixed: fixed.map((f) => ({ findingId: f.id, advisoryId: f.advisoryId, packageName: f.asset.name, version: f.asset.version, targetRef: f.targetRef, tier: f.priority.tier, fixedAt: fixedAtOf(f)! })),
      },
      fixFirst: ranked.slice(0, 10).map(({ finding: f, urgency }) => ({
        findingId: f.id, advisoryId: f.advisoryId, packageName: f.asset.name, version: f.asset.version, targetRef: f.targetRef, tier: f.priority.tier, firstSeenAt: f.createdAt,
        isNew: noveltyOf(f, scans).kind === 'new', ...(f.fix ? { fixVersion: f.fix.targetVersion } : {}), urgency,
      })),
      exploitation: Object.fromEntries([...exp].filter(([id]) => open.some((f) => f.advisoryId === id))),
      goals: { exploitedOpen: open.filter(exploited).length, exploitedTotal: findings.filter((f) => !f.suppression && exploited(f)).length, fixedThisWeek: findings.filter((f) => f.state === 'FIXED' && Date.parse(fixedAtOf(f)!) >= weekAgo).length, overdue: ranked.filter((r) => r.urgency.overdueDays > 0).length },
      duePolicy: this.policy(),
    };
  }

  async getReportTrend(repo?: string, weeks = 12): Promise<ReportTrend> {
    this.calls.push(`getReportTrend${repo ? ` ${repo}` : ''}`);
    const { scope, findings } = this.reportScope(repo);
    const live = findings.filter((f) => !f.suppression);
    return { generatedAt: this.now(), scope, weeks: weeklyTrend(live, this.clock(), weeks), streakWeeks: overdueStreak(live, this.clock(), weeks, this.exploitationMap(), this.policy()) };
  }

  /** Small stand-in files; like the api, no product or plan is needed. `failExport` makes every download fail. */
  failExport: ApiError | undefined;
  async downloadExport(req: ExportRequest): Promise<DownloadedFile> {
    this.calls.push(`downloadExport ${req.kind}${req.kind === 'findings' && req.filter ? ` ${JSON.stringify(req.filter)}` : ''}`);
    this.guardSignedIn();
    if (this.failExport) throw this.failExport;
    const day = new Date(this.clock()).toISOString().slice(0, 10);
    switch (req.kind) {
      case 'audit-log': return { name: 'audit.jsonl', type: 'application/x-ndjson', data: '{"seq":1,"action":"mock"}\n' };
      case 'findings': return { name: `cvecatcher-findings-${day}.csv`, type: 'text/csv', data: `${EXPORT_COLUMNS.join(',')}\r\n` };
      case 'vex': return { name: `cvecatcher-vex-${day}.json`, type: 'application/json', data: '{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}' };
      case 'sbom': return { name: `${req.repo}.${req.format === 'spdx' ? 'spdx' : 'cdx'}.json`, type: 'application/json', data: '{}' };
      case 'sbom-zip': return { name: `sbom-bundle-${day}.zip`, type: 'application/zip', data: new Uint8Array([0x50, 0x4b, 5, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]) };
      case 'cra': return { name: `cra-${req.repo}.json`, type: 'application/json', data: '{"kind":"cra_sbom_evidence"}' };
    }
  }

  async getAuditExport(repo?: string): Promise<AuditExport> {
    this.calls.push(`getAuditExport${repo ? ` ${repo}` : ''}`);
    const { scope, findings } = this.reportScope(repo);
    const exp = this.exploitationMap();
    const rows = [...findings].sort((a, b) => cmp(a.id, b.id)).map((f): AuditRow => {
      const u = urgencyOf(f, this.clock(), exp.get(f.advisoryId), this.policy());
      const open = isOpen(f);
      return {
        findingId: f.id, advisoryId: f.advisoryId, aliases: [...f.aliases].sort().join(' '), repository: f.targetRef, package: f.asset.name, version: f.asset.version,
        ecosystem: f.asset.ecosystem ?? null, manifestPath: f.asset.location.manifestPath ?? null, priority: f.priority.tier, score: f.priority.score, exploited: u.exploited, epss: u.epss,
        state: f.state, suppression: f.suppression ? f.suppression.kind : null, fixVersion: f.fix ? f.fix.targetVersion : null, firstSeenAt: f.createdAt, fixedAt: fixedAtOf(f),
        updatedAt: f.updatedAt, team: f.owner.teamId, dueAt: open ? u.dueAt : null, overdueDays: open ? u.overdueDays : 0,
      };
    });
    return { generatedAt: this.now(), scope, rows };
  }

  /** Real stages from the mock's scan timer: in line, fetching, matching, writing, done. */
  async getScanProgress(targetIds: readonly string[]): Promise<ScanProgress[]> {
    this.calls.push('getScanProgress');
    this.guardSignedIn();
    const now = this.clock();
    const { files, packages } = MOCK_SCAN_COUNTS;
    return targetIds.map((targetId): ScanProgress => {
      const done = this.scans.get(targetId);
      if (done === undefined) return { targetId, stage: 'queued' };
      const started = done - this.scanMs;
      const at = (t: number) => new Date(Math.min(now, t)).toISOString();
      if (this.stallScans.has(targetId)) return { targetId, stage: 'fetching', detail: `Reading 3 of ${files} dependency files`, done: 3, total: files, updatedAt: new Date(now - 11 * 60_000).toISOString() };
      const fail = this.failScans.get(targetId);
      const left = (done - now) / this.scanMs;
      if (fail && left <= 0.5) return { targetId, stage: 'failed', reason: fail.reason, cause: fail.cause, detail: fail.reason, updatedAt: at(started + this.scanMs * 0.5) };
      if (done <= now) return { targetId, stage: 'done', detail: `Checked ${packages} packages`, packages, updatedAt: at(done) };
      if (left > 0.85) return { targetId, stage: 'queued', detail: 'Waiting for a free scanner', updatedAt: at(started) };
      if (left > 0.5) {
        const read = Math.max(1, Math.round(files * (1 - (left - 0.5) / 0.35)));
        return { targetId, stage: 'fetching', detail: `Reading ${read} of ${files} dependency files`, done: read, total: files, updatedAt: new Date(now).toISOString() };
      }
      if (left > 0.15) return { targetId, stage: 'matching', detail: `Matching ${packages} packages`, packages, updatedAt: new Date(now).toISOString() };
      return { targetId, stage: 'writing', packages, updatedAt: new Date(now).toISOString() };
    });
  }

  async sendSuggestion(sg: Suggestion): Promise<void> {
    this.calls.push(`sendSuggestion ${sg.topic}`);
    this.guardSignedIn();
    if (!sg.text.trim()) throw new ApiError(400, 'text is required', 'invalid_input');
    this.suggestions.push({ topic: sg.topic, text: sg.text });
  }

  // ------------------------------------------------------------ teams

  async listTeams(): Promise<Team[]> {
    this.calls.push('listTeams');
    this.guardSignedIn();
    return this.teams.map((t) => ({ ...t, channels: { ...t.channels } }));
  }

  async listTeamMembers(): Promise<Record<string, string[]> | null> {
    this.calls.push('listTeamMembers');
    this.guardSignedIn();
    return Object.fromEntries(this.teams.map((t) => [t.id, [...(this.teamMembers.get(t.id) ?? [])].sort()]));
  }

  async createTeam(id: string, name: string): Promise<Team> {
    this.calls.push(`createTeam ${id}`);
    this.guardManager();
    if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(id)) throw new ApiError(400, 'team id must match [a-z0-9][a-z0-9._-]*', 'invalid_input');
    const t: Team = { id, tenantId: TENANT, name, channels: { email: 'members' }, notifyThreshold: 'high' };
    this.teams.push(t);
    return { ...t, channels: { ...t.channels } };
  }

  async deleteTeam(id: string): Promise<void> {
    this.calls.push(`deleteTeam ${id}`);
    this.guardManager();
    const i = this.teams.findIndex((t) => t.id === id);
    if (i < 0) throw new ApiError(404, 'team not found', 'unknown_team');
    if (id === 'unassigned') throw new ApiError(409, 'the default team cannot be deleted', 'default_team');
    this.teams.splice(i, 1);
    this.teamMembers.delete(id);
  }

  async addTeamMember(teamId: string, personRef: string): Promise<void> {
    this.calls.push(`addTeamMember ${teamId} ${personRef}`);
    this.guardManager();
    if (!this.teams.some((t) => t.id === teamId)) throw new ApiError(404, 'team not found', 'unknown_team');
    if (!this.members.some((m) => mockPersonRef(m.userId) === personRef)) throw new ApiError(404, 'person not found', 'unknown_user');
    const set = this.teamMembers.get(teamId) ?? new Set<string>();
    set.add(personRef);
    this.teamMembers.set(teamId, set);
  }

  async removeTeamMember(teamId: string, personRef: string): Promise<void> {
    this.calls.push(`removeTeamMember ${teamId} ${personRef}`);
    this.guardManager();
    if (!this.teamMembers.get(teamId)?.delete(personRef)) throw new ApiError(404, 'not a member of this team', 'not_member');
  }

  async updateTeam(team: Team): Promise<Team> {
    this.calls.push(`updateTeam ${team.id}`);
    this.guardManager();
    const i = this.teams.findIndex((t) => t.id === team.id);
    const next = { ...team, channels: { ...team.channels } };
    if (i >= 0) this.teams[i] = next;
    else this.teams.push(next);
    return { ...next };
  }

  // ------------------------------------------------------------ connections and repos

  async listConnections(): Promise<Connection[]> {
    this.calls.push('listConnections');
    this.guardSignedIn();
    return this.connections.map((c) => ({ ...c }));
  }

  async startConnection(input: ConnectStartInput): Promise<ConnectStart> {
    this.calls.push(`startConnection ${input.provider}`);
    this.guardManager();
    const p = input.provider;
    if (!hostEnabled(this.flagSnapshot(), p)) this.requireFlag(`host-${p}` as FeatureFlagKey);
    if (p === 'generic') {
      const c = this.addConnection({ provider: 'generic', host: null, auth: 'deploy-key', account: `SHA256:mock${this.seq}` });
      return { flow: 'created', connection: c, deployKey: { publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyOnlyForTheDemo cvecatcher', fingerprint: c.account } };
    }
    if (input.auth === 'token' || ((p === 'bitbucket' || p === 'azure-devops') && input.host)) {
      if (!input.token) {
        return {
          flow: 'form',
          provider: p,
          fields: [
            { name: 'token', label: p === 'azure-devops' ? 'Personal access token (Code: read)' : 'Access token (read repository)', required: true, secret: true },
            { name: 'host', label: 'Base URL for self-managed instances', required: false, secret: false },
          ],
        };
      }
      if (input.token.length < 8) throw new ApiError(400, 'token is malformed', 'invalid_request');
      return { flow: 'created', connection: this.addConnection({ provider: p, host: input.host ?? null, auth: 'token', account: `${p}-account` }) };
    }
    if (input.host && !/^https:\/\/[^/]+\/?$/.test(input.host)) throw new ApiError(400, 'host must be an https origin, e.g. https://gitlab.example.com', 'invalid_request');
    const state = `state-${++this.seq}`;
    this.pendingStates.set(state, { provider: p, ...(input.host ? { host: input.host.replace(/\/$/, '') } : {}) });
    const q = p === 'github' ? `installation_id=${1000 + this.seq}&setup_action=install&state=${state}` : `code=mock-code&state=${state}`;
    return { flow: 'redirect', provider: p, url: `/connect/callback?${q}`, expiresAt: new Date(this.clock() + 15 * 60_000).toISOString() };
  }

  private addConnection(c: Omit<Connection, 'id' | 'createdAt'>): Connection {
    const existing = this.connections.find((x) => x.provider === c.provider && x.host === c.host && x.account === c.account);
    if (existing) throw new ApiError(409, 'this account is already connected', 'connection_exists', { connectionId: existing.id });
    const conn: Connection = { ...c, id: `conn-${c.provider}-${++this.seq}`, createdAt: this.now() };
    this.connections.push(conn);
    return { ...conn };
  }

  async finishConnection(input: ConnectCallbackInput): Promise<Connection> {
    this.calls.push('finishConnection');
    this.guardManager();
    // Like apps/api, a GitHub install without our state is linked when GitHub's code proves access.
    const s = input.state ? this.pendingStates.get(input.state) : input.installationId && input.code ? { provider: 'github' as const } : undefined;
    if (!s) throw new ApiError(400, input.state ? 'state is invalid for this workspace' : 'state is missing', 'invalid_state');
    if (input.state) this.pendingStates.delete(input.state);
    if (input.error) throw new ApiError(400, 'the host reported an authorization error', 'host_rejected', { hostError: input.error });
    if (s.provider === 'github' ? !input.installationId : !input.code) throw new ApiError(400, 'code is required', 'invalid_request');
    return this.addConnection({ provider: s.provider, host: s.host ?? null, auth: s.provider === 'github' ? 'app' : 'oauth', account: input.installationId ?? `${s.provider}-org` });
  }

  async deleteConnection(id: string): Promise<{ deactivatedTargets: string[] }> {
    this.calls.push(`deleteConnection ${id}`);
    this.guardManager();
    const i = this.connections.findIndex((c) => c.id === id);
    if (i < 0) throw new ApiError(404, 'connection not found', 'connection_not_found');
    this.connections.splice(i, 1);
    const gone = this.repos.filter((r) => r.connectionId === id).map((r) => r.id);
    for (const rid of gone) this.repos.splice(this.repos.findIndex((r) => r.id === rid), 1);
    return { deactivatedTargets: gone.sort() };
  }

  async listRemoteRepos(connectionId: string, q?: string): Promise<Page<RemoteRepo>> {
    this.calls.push(`listRemoteRepos ${connectionId}`);
    this.guardSignedIn();
    const c = this.connections.find((x) => x.id === connectionId);
    if (!c) throw new ApiError(404, 'connection not found', 'connection_not_found');
    const items = remoteCatalogue(c.provider)
      .filter((r) => !q || r.fullName.toLowerCase().includes(q.toLowerCase()))
      .map((r) => {
        const added = this.repos.find((x) => x.ref === r.fullName && x.provider === c.provider);
        return { ...r, alreadyAdded: !!added, targetId: added?.id ?? null };
      });
    return { items, nextCursor: null };
  }

  async listRepos(): Promise<RepoPage> {
    this.calls.push('listRepos');
    this.guardSignedIn();
    return {
      items: [...this.repos].sort((a, b) => cmp(a.id, b.id)).map((r) => ({ ...r })),
      nextCursor: null,
    };
  }

  async addRepos(items: readonly AddReposItem[]): Promise<AddReposResult> {
    this.calls.push(`addRepos ${items.length}`);
    this.guardWrite();
    if (!items.length) throw new ApiError(400, 'repos must not be empty', 'invalid_request');
    const toAdd: { item: AddReposItem; c: Connection; r: RemoteRepo }[] = [];
    const skipped: AddReposResult['skipped'] = [];
    for (const item of items) {
      const c = this.connections.find((x) => x.id === item.connectionId);
      if (!c) throw new ApiError(404, 'connection not found', 'connection_not_found');
      const r = remoteCatalogue(c.provider).find((x) => x.fullName.toLowerCase() === item.fullName.toLowerCase());
      if (!r) throw new ApiError(404, 'the connection cannot see this repository', 'repo_not_found', { fullName: item.fullName });
      const prev = this.repos.find((x) => x.ref === r.fullName && x.provider === c.provider);
      if (prev) skipped.push({ connectionId: c.id, fullName: r.fullName, reason: 'already_added', targetId: prev.id });
      else if (r.archived) skipped.push({ connectionId: c.id, fullName: r.fullName, reason: 'archived' });
      else toAdd.push({ item, c, r });
    }
    this.assertLimit(toAdd.filter((x) => x.r.private).length);
    const added = toAdd.map(({ item, c, r }) => {
      const repo = { ...this.repoFor(c, r.fullName), environment: item.environment, internetFacing: item.internetFacing };
      this.repos.push(repo);
      return { ...repo };
    });
    return { added, skipped, firstScan: this.startScan(added.map((a) => a.id)) };
  }

  async addRepoByUrl(input: AddByUrlInput): Promise<AddReposResult> {
    this.calls.push('addRepoByUrl');
    this.guardWrite();
    const m = /^(?:https:\/\/|ssh:\/\/git@|git@)([^/:]+)[/:](.+?)(?:\.git)?\/?$/.exec(input.gitUrl.trim());
    // WP-140 (QA N9): like apps/api routes/flags.ts, a public https://github.com/<owner>/<repo> link is allowed while
    // `host-generic` is off; any other Git server still needs the flag.
    const publicGitHub = !!m && m[1]!.toLowerCase() === 'github.com' && /^https:\/\//.test(input.gitUrl.trim()) && !input.deployKey;
    if (!publicGitHub) this.requireFlag('host-generic');
    if (!m) throw new ApiError(400, 'not a Git URL (https or ssh)', 'invalid_git_url');
    if (/^(localhost|127\.|10\.|192\.168\.)/.test(m[1]!)) throw new ApiError(400, 'the URL points to a private network', 'private_network_url');
    const ref = m[2]!;
    const existing = this.repos.find((r) => r.ref === ref);
    if (existing) throw new ApiError(409, 'this repository is already added', 'repo_exists', { targetId: existing.id });
    this.assertLimit(input.deployKey ? 1 : 0);
    const repo: Repo = { id: `repo-url-${ref.replace(/[^a-z0-9]+/gi, '-')}`, kind: 'repo', provider: publicGitHub ? 'github' : 'generic', host: publicGitHub ? null : `https://${m[1]}`, ref, ...(publicGitHub ? { private: false } : {}), defaultBranch: null, environment: input.environment ?? 'prod', internetFacing: input.internetFacing ?? false, connectionId: input.deployKey ?? null, vendoredScan: false, includeTestFixtures: false };
    this.repos.push(repo);
    return { added: [{ ...repo }], skipped: [], firstScan: this.startScan([repo.id]) };
  }

  async uploadFiles(name: string, files: readonly UploadFile[]): Promise<UploadResult> {
    this.calls.push(`uploadFiles ${files.length}`);
    this.guardWrite();
    this.requireFlag('repo-upload');
    if (!/^[A-Za-z0-9][A-Za-z0-9 ._/-]{0,119}$/.test(name)) throw new ApiError(400, 'name is required (letters, digits, space, . _ / -; up to 120 characters)', 'invalid_request');
    if (!files.length || files.some((f) => !f.content)) throw new ApiError(400, 'no dependency file found in the upload', 'upload_rejected', { reason: 'empty' });
    const id = `upload-${name.replace(/[^a-z0-9]+/gi, '-').toLowerCase()}`;
    let repo = this.repos.find((r) => r.id === id);
    const created = !repo;
    if (!repo) {
      this.assertLimit(1);
      repo = { id, kind: 'upload', provider: 'generic', host: null, ref: name, defaultBranch: null, environment: 'prod', internetFacing: false, connectionId: null, vendoredScan: false };
      this.repos.push(repo);
      // The demo: a lockfile with one vulnerable lodash.
      if (!this.allFindings.some((f) => f.targetRef === name)) {
        this.allFindings.push(sampleFinding(sampleAsset('lodash', '4.17.20', 'npm', { id: `asset-${id}`, location: { targetId: id, manifestPath: files[0]!.path, direct: true } }), ADV_LODASH, { targetRef: name, state: 'FIX_AVAILABLE', fix: sampleFix() }));
        this.allFindings.sort(compareFindings);
      }
    }
    this.startScan([repo.id]);
    return { target: { ...repo }, created, upload: { outcome: 'stored', components: 42, coverageGaps: [], detectRequested: true } };
  }

  async removeRepo(id: string): Promise<void> {
    this.calls.push(`removeRepo ${id}`);
    this.guardWrite();
    const i = this.repos.findIndex((r) => r.id === id);
    if (i < 0) throw new ApiError(404, 'repo not found', 'target_not_found');
    this.repos.splice(i, 1);
    this.scans.delete(id);
  }

  async rescanRepo(id: string): Promise<FirstScan> {
    this.calls.push(`rescanRepo ${id}`);
    this.guardWrite();
    if (!this.repos.some((r) => r.id === id)) throw new ApiError(404, 'repo not found', 'target_not_found');
    this.scans.delete(id);
    this.failScans.delete(id);
    this.stallScans.delete(id);
    return this.startScan([id]);
  }

  // ---- WP-140 "Your data" (apps/api routes/data-rights.ts)
  private guardDataRights(): void {
    this.guardSignedIn();
    if (!this.dataRights) throw new ApiError(404, 'not found', 'not_found');
  }

  async downloadMyData(): Promise<DownloadedFile> {
    this.calls.push('downloadMyData');
    this.guardDataRights();
    const data = JSON.stringify({ workspace: this.currentTenant, exportedAt: this.now(), tables: { repos: this.repos, members: this.members.map((m) => ({ userId: m.userId, role: m.role })) } }, null, 2);
    return { name: `cvecatcher-export-${this.currentTenant}.json`, type: 'application/json', data };
  }

  async downloadAccessLog(): Promise<DownloadedFile> {
    this.calls.push('downloadAccessLog');
    this.guardDataRights();
    const rows = this.repos.slice(0, 3).map((r) => `${this.now()},${r.ref},dependency files,daily check`);
    return { name: 'access-log.csv', type: 'text/csv', data: ['at,repository,what,why', ...rows].join('\n') + '\n' };
  }

  async getAccountDeletion(): Promise<AccountDeletion | null> {
    this.calls.push('getAccountDeletion');
    this.guardDataRights();
    return this.accountDeletion ? { ...this.accountDeletion } : null;
  }

  async requestAccountDeletion(): Promise<AccountDeletion> {
    this.calls.push('requestAccountDeletion');
    this.guardDataRights();
    const now = this.clock();
    this.accountDeletion = { id: `del-${++this.seq}`, status: 'pending', requestedAt: new Date(now).toISOString(), executeAfter: new Date(now + 7 * DAY).toISOString(), undoable: true, undoWindowDays: 7 };
    return { ...this.accountDeletion };
  }

  async cancelAccountDeletion(): Promise<AccountDeletion> {
    this.calls.push('cancelAccountDeletion');
    this.guardDataRights();
    if (!this.accountDeletion || this.accountDeletion.status !== 'pending') throw new ApiError(409, 'nothing to undo', 'not_pending');
    this.accountDeletion = { ...this.accountDeletion, status: 'cancelled', undoable: false };
    return { ...this.accountDeletion };
  }

  async updateRepo(id: string, patch: { environment?: Environment; internetFacing?: boolean; includeTestFixtures?: boolean }): Promise<Repo> {
    this.calls.push(`updateRepo ${id}`);
    this.guardWrite();
    const r = this.repos.find((x) => x.id === id);
    if (!r) throw new ApiError(404, 'repo not found', 'target_not_found');
    if (patch.environment !== undefined) r.environment = patch.environment;
    if (patch.internetFacing !== undefined) r.internetFacing = patch.internetFacing;
    if (patch.includeTestFixtures !== undefined) r.includeTestFixtures = patch.includeTestFixtures;
    return { ...r };
  }

  async setIncludeTestFixtures(id: string, include: boolean): Promise<Repo> {
    this.calls.push(`setIncludeTestFixtures ${id} ${include}`);
    this.guardWrite();
    const r = this.repos.find((x) => x.id === id);
    if (!r) throw new ApiError(404, 'repo not found', 'target_not_found');
    r.includeTestFixtures = include;
    return { ...r };
  }

  // ------------------------------------------------------------ members

  private inWorkspace(tenantId: string): void {
    this.guardSignedIn();
    if (tenantId !== this.currentTenant) throw new ApiError(403, 'switch to this workspace first', 'workspace_mismatch');
  }

  async listMembers(tenantId: string): Promise<Member[]> {
    this.calls.push('listMembers');
    this.inWorkspace(tenantId);
    const showEmail = this.role === 'owner' || this.role === 'admin';
    return this.members.map((m) => ({ userId: m.userId, personRef: mockPersonRef(m.userId), role: m.role, joinedAt: m.joinedAt, displayName: m.displayName, ...(showEmail ? { email: m.email } : {}) }));
  }

  async setMemberRole(tenantId: string, userId: string, role: WorkspaceRole): Promise<void> {
    this.calls.push(`setMemberRole ${userId} ${role}`);
    this.inWorkspace(tenantId);
    this.guardManager();
    const m = this.members.find((x) => x.userId === userId);
    if (!m) throw new ApiError(404, 'not a member of this workspace', 'not_member');
    if (this.role !== 'owner' && (m.role === 'owner' || role === 'owner')) throw new ApiError(403, 'only owners change the owner role', 'forbidden');
    if (m.role === 'owner' && role !== 'owner' && this.members.filter((x) => x.role === 'owner').length === 1) throw new ApiError(409, 'a workspace needs an owner', 'last_owner');
    m.role = role;
  }

  async removeMember(tenantId: string, userId: string): Promise<void> {
    this.calls.push(`removeMember ${userId}`);
    this.inWorkspace(tenantId);
    if (userId !== USER) this.guardManager();
    const i = this.members.findIndex((x) => x.userId === userId);
    if (i < 0) throw new ApiError(404, 'not a member of this workspace', 'not_member');
    if (this.members[i]!.role === 'owner' && this.members.filter((x) => x.role === 'owner').length === 1) throw new ApiError(409, 'a workspace needs an owner', 'last_owner');
    this.members.splice(i, 1);
    for (const refs of this.teamMembers.values()) refs.delete(mockPersonRef(userId));
  }

  async listInvites(tenantId: string): Promise<Invite[]> {
    this.calls.push('listInvites');
    this.inWorkspace(tenantId);
    this.guardManager();
    return this.invites.filter((i) => i.tenantId === tenantId && i.expiresAt > this.now()).map(({ token: _t, tenantId: _x, ...i }) => i);
  }

  async createInvite(tenantId: string, email: string, role: WorkspaceRole): Promise<CreatedInvite> {
    this.calls.push(`createInvite ${role}`);
    this.inWorkspace(tenantId);
    this.guardManager();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw new ApiError(400, 'email is invalid', 'invalid_input');
    if (role === 'owner' && this.role !== 'owner') throw new ApiError(403, 'only owners invite owners', 'forbidden');
    const limit = this.limits.members;
    if (limit !== null && this.members.length + this.invites.filter((i) => i.tenantId === tenantId).length + 1 > limit) {
      throw new ApiError(409, `This installation allows ${limit} members per workspace`, 'limit_reached', { resource: 'members', limit, requested: 1 });
    }
    const inv: MockInvite = { id: `inv-${++this.seq}`, email, role, createdAt: this.now(), expiresAt: new Date(this.clock() + 7 * DAY).toISOString(), token: `tok-${this.seq}`, tenantId };
    this.invites.push(inv);
    return { invite: { id: inv.id, email, role, createdAt: inv.createdAt, expiresAt: inv.expiresAt }, inviteUrl: `/invite/${inv.id}?token=${inv.token}`, emailed: true };
  }

}

/** Stable key of a findings query for `calls` (tests assert the query a view sent). */
export function queryKey(q: FindingQuery): string {
  const parts = Object.entries(q)
    .filter(([, v]) => v !== undefined && v !== '')
    .sort(([a], [b]) => cmp(a, b))
    .map(([k, v]) => `${k}=${String(v)}`);
  return parts.length ? `?${parts.join('&')}` : '';
}

// ---------------------------------------------------------------- the mock served over HTTP (dev server)

/** Serves MockApiClient over the same /v1 routes HttpApiClient calls, for the dev server and the server tests. */
export function createMockUpstream(api: MockApiClient): ApiUpstream {
  const json = (status: number, body: unknown, extra: Record<string, string> = {}): UpstreamResponse => ({
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...extra },
    body: new TextEncoder().encode(JSON.stringify(body)),
  });
  const redirect = (location: string, cookie?: string): UpstreamResponse => json(302, { redirect: location }, { location, ...(cookie ? { 'set-cookie': cookie } : {}) });
  const SESSION = '__Host-vc_session=mock~mock; Path=/; HttpOnly; Secure; SameSite=Lax';
  return async (req) => {
    const url = new URL(req.path, 'http://mock.invalid');
    const p = url.pathname;
    const s = url.searchParams;
    const m = req.method;
    let body: Record<string, unknown> = {};
    if (req.body && req.body.length) {
      try {
        body = JSON.parse(new TextDecoder().decode(req.body)) as Record<string, unknown>;
      } catch {
        return json(400, { error: 'body is not JSON', details: { code: 'invalid_body' } });
      }
    }
    if (m !== 'GET' && api.signedIn && !p.startsWith('/v1/auth/') && req.headers['x-csrf-token'] !== CSRF) {
      return json(403, { error: 'missing or invalid CSRF token', details: { code: 'csrf_failed' } });
    }
    const seg = p.split('/').slice(2).map(decodeURIComponent);
    const str = (k: string) => (typeof body[k] === 'string' ? (body[k] as string) : undefined);
    try {
      // sign-in (browser navigations answer 302 like the real routes)
      if (m === 'GET' && p === '/v1/auth/providers') return json(200, { providers: await api.listProviders() });
      if (m === 'GET' && seg[0] === 'invites' && seg.length === 2) {
        const inv = await api.previewInvite(seg[1]!, s.get('token') ?? '');
        return inv ? json(200, { invite: inv }) : json(410, { error: 'invite is unknown, used or expired', details: { code: 'invite_invalid' } });
      }
      if (m === 'GET' && p === '/v1/email-consent') return json(200, await api.getEmailConsent());
      if (m === 'PUT' && p === '/v1/email-consent') return json(200, await api.setEmailConsent((body as { optedIn?: unknown }).optedIn === true));
      if (m === 'GET' && p === '/v1/settings/due-policy') return json(200, await api.getDuePolicy());
      if (m === 'PUT' && p === '/v1/settings/due-policy') return json(200, await api.setDuePolicy(body as unknown as DueDays));
      if (m === 'GET' && seg[0] === 'auth' && seg[2] === 'start') {
        const returnTo = s.get('returnTo') ?? '/';
        return redirect(`/v1/auth/${seg[1]}/callback?code=mock&state=mock&returnTo=${encodeURIComponent(returnTo)}`, '__Secure-vc_login=mock; Path=/v1/auth; HttpOnly; Secure; SameSite=Lax');
      }
      if (m === 'GET' && seg[0] === 'auth' && seg[2] === 'callback') {
        api.completeSignIn();
        return redirect(s.get('returnTo') ?? '/', SESSION);
      }
      if (m === 'POST' && p === '/v1/auth/email/start') return json(202, { sent: true, ...(await api.startEmailSignIn(str('email') ?? '')) });
      // Like the real api, GET never spends the token (it opens the landing page); POST { token } signs in.
      if (m === 'GET' && p === '/v1/auth/email/verify') {
        const token = s.get('token') ?? '';
        return /^[A-Za-z0-9._~-]{8,512}$/.test(token) ? redirect(`/sign-in/email?token=${encodeURIComponent(token)}`) : redirect('/sign-in?error=link_invalid');
      }
      if (m === 'POST' && p === '/v1/auth/email/verify') return api.completeSignIn(str('token') ?? '') ? redirect('/', SESSION) : redirect('/sign-in?error=link_invalid');
      if (m === 'POST' && p === '/v1/auth/logout') {
        await api.signOut();
        return json(200, { signedOut: true }, { 'set-cookie': '__Host-vc_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax' });
      }
      if (m === 'GET' && p === '/v1/me') {
        await api.getSession();
        return json(200, api.meBody());
      }
      // WP-105 operator flags
      if (m === 'POST' && p === '/v1/feedback' && body['kind'] === 'suggestion') {
        if (api.rejectSuggestionKind) return json(400, { error: 'kind must be one of finding-wrong, thumbs, comment' });
        return (await api.sendSuggestion({ topic: body['topic'] === 'problem' ? 'problem' : 'suggestion', text: str('text') ?? '' }), json(201, { ok: true }));
      }
      if (m === 'POST' && p === '/v1/feedback') return (await api.sendFeedback(body as unknown as FeedbackBody), json(201, { ok: true }));
      if (m === 'GET' && p === '/v1/admin/flags') return json(200, await api.getFlagAdmin());
      // WP-106 operator insights (aggregates only); the same platform-admin guard as the flags page.
      if (m === 'GET' && p === '/v1/admin/insights') return (await api.getFlagAdmin(), json(200, MOCK_INSIGHTS));
      if (m === 'PUT' && p === '/v1/admin/flags') return (await api.setGlobalFlags((body['flags'] ?? {}) as Partial<FeatureFlags>), json(200, { flags: api.flagSnapshot(undefined) }));
      if (m === 'PUT' && seg[0] === 'admin' && seg[1] === 'flags' && seg[3] === 'workspaces' && seg[2] && seg[4]) {
        const enabled = body['enabled'];
        await api.setWorkspaceFlag(seg[2] as FeatureFlagKey, seg[4], enabled === true ? true : enabled === false ? false : null);
        return json(200, { flag: seg[2], tenantId: seg[4], override: enabled ?? null });
      }
      // workspaces and members
      if (m === 'POST' && p === '/v1/workspaces') return json(201, { ...(await api.createWorkspace(str('name') ?? '')), csrfToken: CSRF });
      if (seg[0] === 'workspaces' && seg[1]) {
        const t = seg[1];
        if (m === 'POST' && seg[2] === 'switch') return (await api.switchWorkspace(t), json(200, { tenantId: t, csrfToken: CSRF }));
        if (m === 'GET' && seg[2] === 'members') return json(200, { members: await api.listMembers(t), nextCursor: null });
        if (m === 'PUT' && seg[2] === 'members' && seg[3]) return (await api.setMemberRole(t, seg[3], str('role') as WorkspaceRole), json(200, { userId: seg[3] }));
        if (m === 'DELETE' && seg[2] === 'members' && seg[3]) return (await api.removeMember(t, seg[3]), json(200, { removed: true }));
        if (m === 'GET' && seg[2] === 'invites') return json(200, { invites: await api.listInvites(t) });
        if (m === 'POST' && seg[2] === 'invites') return json(201, await api.createInvite(t, str('email') ?? '', (str('role') ?? 'member') as WorkspaceRole));
      }
      if (m === 'POST' && seg[0] === 'invites' && seg[2] === 'accept') return json(200, { membership: await api.acceptInvite(seg[1]!, str('token')) });
      // findings and triage
      if (m === 'GET' && p === '/v1/findings/counts') return json(200, await api.getCounts());
      if (m === 'GET' && p === '/v1/findings') {
        const q: FindingQuery = {};
        for (const k of ['team', 'state', 'priority', 'repo', 'fix', 'suppressed', 'ownership', 'cursor'] as const) {
          const v = s.get(k);
          if (v) (q as Record<string, string>)[k] = v;
        }
        if (s.get('limit')) q.limit = Number(s.get('limit'));
        return json(200, await api.listFindings(q));
      }
      if (m === 'GET' && seg[0] === 'findings' && seg[1] && seg[2] === 'history') return json(200, await api.getHistory(seg[1]));
      if (m === 'GET' && seg[0] === 'findings' && seg[1] && !seg[2]) return json(200, await api.getFinding(seg[1]));
      const ids = Array.isArray(body['ids']) ? (body['ids'] as string[]) : [];
      if (m === 'POST' && p === '/v1/triage/suppress') return json(200, await api.suppress(ids, body as unknown as TriageAction));
      if (m === 'POST' && p === '/v1/triage/unsuppress') return json(200, await api.unsuppress(ids));
      if (m === 'POST' && p === '/v1/triage/assign') {
        const to = { ...(str('teamId') ? { teamId: str('teamId')! } : {}), ...(str('userId') ? { userId: str('userId')! } : {}) };
        return json(200, await api.assign(ids, to.teamId || to.userId ? to : null));
      }
      if (m === 'GET' && p === '/v1/assignments/new') return json(200, { count: await api.getNewAssignments(), seenAt: null });
      if (m === 'POST' && p === '/v1/assignments/seen') return (await api.markAssignmentsSeen(), json(200, { seenAt: new Date().toISOString() }));
      if (m === 'GET' && p === '/v1/coverage') return json(200, { ...(await api.getCoverage()), trendLimit: 1 });
      // WP-115 reports
      if (m === 'GET' && seg[0] === 'repos' && seg[1] && seg[2] === 'timeline') return json(200, await api.getRepoTimeline(seg[1], Number(s.get('limit') ?? 30)));
      if (m === 'GET' && p === '/v1/reports/scans') {
        if (s.get('view') === 'latest') return json(200, { items: await api.latestScanReports() });
        const page = await api.listScanReports({ ...(s.get('repo') ? { repo: s.get('repo')! } : {}), ...(s.get('before') ? { before: s.get('before')! } : {}), ...(s.get('limit') ? { limit: Number(s.get('limit')) } : {}) });
        return json(200, { items: page.items, ...(page.nextBefore ? { nextBefore: page.nextBefore } : {}) });
      }
      if (m === 'GET' && seg[0] === 'reports' && seg[1] === 'scans' && seg[2] && !seg[3]) return json(200, await api.getScanReport(seg[2]));
      if (m === 'GET' && p === '/v1/reports/summary') return json(200, await api.getReportSummary(s.get('repo') ?? undefined));
      if (m === 'GET' && p === '/v1/reports/trend') return json(200, await api.getReportTrend(s.get('repo') ?? undefined, Number(s.get('weeks') ?? 12)));
      if (m === 'GET' && p === '/v1/reports/export') return json(200, { ...(await api.getAuditExport(s.get('repo') ?? undefined)), columns: EXPORT_COLUMNS });
      // teams
      if (m === 'GET' && p === '/v1/teams') return json(200, { teams: await api.listTeams(), defaultTeamId: 'unassigned', members: await api.listTeamMembers() });
      if (m === 'PUT' && seg[0] === 'teams' && seg[1] && seg[2] === 'members' && seg[3]) return (await api.addTeamMember(seg[1], seg[3]), json(201, { teamId: seg[1], memberRef: seg[3], added: true }));
      if (m === 'DELETE' && seg[0] === 'teams' && seg[1] && seg[2] === 'members' && seg[3]) return (await api.removeTeamMember(seg[1], seg[3]), json(200, { removed: true }));
      if (m === 'DELETE' && seg[0] === 'teams' && seg[1] && !seg[2]) return (await api.deleteTeam(seg[1]), json(200, { id: seg[1], deleted: true }));
      if (m === 'PUT' && seg[0] === 'teams' && seg[1] && !seg[2]) return json(200, await api.updateTeam({ ...(body as unknown as Team), id: seg[1], tenantId: TENANT }));
      // connections and repos
      if (m === 'GET' && p === '/v1/connections') return json(200, { items: await api.listConnections(), nextCursor: null });
      if (m === 'POST' && p === '/v1/connections') return json(200, await api.startConnection(body as unknown as ConnectStartInput));
      if (m === 'POST' && p === '/v1/connections/callback') return json(201, { connection: await api.finishConnection(body as unknown as ConnectCallbackInput) });
      if (m === 'DELETE' && seg[0] === 'connections' && seg[1]) return json(200, { deleted: seg[1], ...(await api.deleteConnection(seg[1])) });
      if (m === 'GET' && seg[0] === 'connections' && seg[1] && seg[2] === 'repos') return json(200, await api.listRemoteRepos(seg[1], s.get('q') ?? undefined));
      if (m === 'GET' && p === '/v1/repos') return json(200, await api.listRepos());
      if (m === 'POST' && p === '/v1/repos') return json(201, await api.addRepos((body['repos'] as AddReposItem[]) ?? []));
      if (m === 'POST' && p === '/v1/repos/url') return json(201, await api.addRepoByUrl(body as unknown as AddByUrlInput));
      if (m === 'POST' && p === '/v1/repos/upload') return json(201, await api.uploadFiles(s.get('name') ?? '', (body['files'] as UploadFile[]) ?? []));
      if (m === 'PUT' && seg[0] === 'repos' && seg[1] && !seg[2]) {
        return json(200, { repo: await api.updateRepo(seg[1], body as { environment?: Environment; internetFacing?: boolean; includeTestFixtures?: boolean }), changed: Object.keys(body) });
      }
      if (m === 'DELETE' && seg[0] === 'repos' && seg[1]) return (await api.removeRepo(seg[1]), json(200, { deactivated: seg[1] }));
      // WP-141 routes: retry now, and the scan status with its cause code.
      if (m === 'POST' && seg[0] === 'scans' && seg[1] && seg[2] === 'retry') {
        const r = await api.rescanRepo(seg[1]);
        return json(202, { targetId: r.targetIds[0] ?? seg[1], status: 'started' });
      }
      if (m === 'GET' && p === '/v1/scans') {
        const items = await api.getScanProgress((s.get('targets') ?? '').split(',').filter(Boolean));
        return json(200, { items: items.map((x) => ({ ...x, cause: x.cause ?? null, needsAction: false, retry: { allowed: true, reason: null, retryAfterSeconds: null } })) });
      }
      if (m === 'GET' && p === '/v1/scan-progress') return json(200, { items: await api.getScanProgress((s.get('targets') ?? '').split(',').filter(Boolean)) });
      // WP-140 data rights
      if (m === 'GET' && p === '/v1/data/export') {
        const f = await api.downloadMyData();
        return { status: 200, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-disposition': `attachment; filename="${f.name}"` }, body: typeof f.data === 'string' ? new TextEncoder().encode(f.data) : f.data };
      }
      if (m === 'GET' && p === '/v1/data/access-log') {
        const f = await api.downloadAccessLog();
        return { status: 200, headers: { 'content-type': 'text/csv; charset=utf-8', 'cache-control': 'no-store', 'content-disposition': `attachment; filename="${f.name}"` }, body: typeof f.data === 'string' ? new TextEncoder().encode(f.data) : f.data };
      }
      // Same shape as apps/api routes/data-rights.ts: the request sits under `deletion`.
      if (m === 'GET' && p === '/v1/data/account-deletion') return json(200, { deletion: await api.getAccountDeletion(), undoWindowDays: 7 });
      if (m === 'POST' && p === '/v1/data/account-deletion') return json(202, { deletion: await api.requestAccountDeletion(), undoWindowDays: 7, workspaces: [] });
      if (m === 'DELETE' && p === '/v1/data/account-deletion') return json(200, { deletion: await api.cancelAccountDeletion() });
      return json(404, { error: 'not found', details: { code: 'not_found' } });
    } catch (e) {
      if (e instanceof ApiError) return json(e.status, { error: e.message, details: { ...e.details, ...(e.code ? { code: e.code } : {}) } });
      return json(500, { error: 'internal error' });
    }
  };
}

// ---------------------------------------------------------------- demo data

const HOUR = 3_600_000;

/** WP-115 demo: today's exploitation data. minimist's EPSS jumped today; log4j stays on KEV. */
export const DEMO_EXPLOITATION: Record<string, ExploitationNow> = {
  'CVE-2021-44906': { kev: false, epss: 0.42 },
  'CVE-2021-44228': { kev: true, kevSince: '2021-12-10T00:00:00.000Z', epss: 0.97 },
};

/**
 * WP-115 demo history relative to `now`: first-seen dates over the last weeks (one finding new since the last scan),
 * the fixed finding fixed since the last scan, and a few findings fixed in earlier weeks for the trend.
 */
export function demoHistory(findings: readonly Finding[], now: number): Finding[] {
  const daysAgo = (d: number) => new Date(now - d * DAY).toISOString();
  const firstSeen = [40, 26, 12, 61, 0.3, 75, 30];
  const out = findings.map((f, i) => {
    const createdAt = daysAgo(firstSeen[i % firstSeen.length]!);
    if (f.state === 'FIXED') return { ...f, createdAt, fixedAt: daysAgo(0.5), updatedAt: daysAgo(0.5) };
    return { ...f, createdAt, updatedAt: createdAt };
  });
  const template = findings.find((f) => f.state === 'FIXED');
  if (template) {
    for (const [i, [seen, fixedDays]] of ([[80, 70], [66, 52], [50, 44], [38, 30], [24, 17], [15, 9], [9, 4]] as const).entries()) {
      const version = `4.17.${10 - i}`;
      out.push({ ...template, id: `${template.id}|hist-${i}`, asset: { ...template.asset, id: `${template.asset.id}-h${i}`, version }, createdAt: daysAgo(seen), fixedAt: daysAgo(fixedDays), updatedAt: daysAgo(fixedDays) });
    }
  }
  return out;
}

/** A small, realistic tenant: KEV, AI verdicts, fixes grouped by upgrade, an open PR, and two ownership gaps. */
export function demoDataset(): { findings: Finding[]; teams: Team[] } {
  const NOW = '2026-01-01T00:00:00.000Z';
  const factors = (o: Partial<Finding['priority']['factors']> = {}): Finding['priority']['factors'] => ({ kev: false, internetFacing: true, environment: 'prod', direct: true, malicious: false, ...o });
  const gapOwner = { teamId: 'unassigned', resolvedBy: 'default' as const, matchedRule: 'default team (no rule matched)' };
  const minimist = { ...ADV_LODASH, id: 'CVE-2021-44906', aliases: ['GHSA-xvch-5gv4-984h'] };
  const ordersTarget = 'tgt-orders';
  const log4jFix = sampleFix({ currentVersion: '2.14.1', targetVersion: '2.17.1', bump: 'minor', fixedVersions: ['2.17.1'], withinConstraint: false, risk: { breaking: false, areas: [], confidence: 0.9, source: 'deterministic' } });

  const log4j = sampleFinding(sampleAsset('org.apache.logging.log4j:log4j-core', '2.14.1', 'maven', { location: { targetId: ordersTarget, manifestPath: 'pom.xml', direct: false } }), ADV_LOG4J, {
    targetRef: 'acme/orders',
    owner: { teamId: 'platform', resolvedBy: 'backstage-catalog', matchedRule: 'catalog-info.yaml: component orders, owner group:platform' },
    state: 'AFFECTED',
    priority: { score: 98, tier: 'critical', factors: factors({ cvss: 10, epss: 0.97, kev: true, direct: false }) },
    verdict: {
      verdict: 'affected', confidence: 1, source: 'deterministic', analyzer: 'call-graph', inputHash: 'a1',
      evidence: [{ kind: 'call_path', file: 'src/main/java/acme/orders/AuditLog.java', line: 42, detail: 'AuditLog.write -> Logger.info -> JndiLookup.lookup' }],
    },
    fix: log4jFix,
  });
  const lodashFix = sampleFinding(undefined, ADV_LODASH, {
    state: 'FIX_AVAILABLE',
    priority: { score: 72, tier: 'high', factors: factors({ cvss: 7.2, epss: 0.02 }) },
    verdict: { verdict: 'affected', confidence: 1, source: 'deterministic', analyzer: 'version-match', inputHash: 'b1', evidence: [{ kind: 'version', detail: 'lodash 4.17.20 < 4.17.21' }] },
    fix: sampleFix(),
  });
  const lodashPr = sampleFinding(sampleAsset('lodash', '4.17.19', 'npm', { location: { targetId: 'tgt-web', manifestPath: 'web/package.json', direct: true } }), ADV_LODASH, {
    targetRef: 'acme/web',
    owner: { teamId: 'web', resolvedBy: 'codeowners', matchedRule: 'CODEOWNERS:/web/ @acme/web' },
    state: 'PR_OPEN',
    priority: { score: 64, tier: 'high', factors: factors({ cvss: 7.2 }) },
    verdict: { verdict: 'affected', confidence: 1, source: 'deterministic', analyzer: 'version-match', inputHash: 'c1', evidence: [{ kind: 'version', detail: 'lodash 4.17.19 < 4.17.21' }] },
    fix: sampleFix({ currentVersion: '4.17.19' }),
    remediation: { kind: 'pr', provider: 'github', id: '118', url: 'https://github.com/acme/web/pull/118', branch: 'renovate/lodash-4.x', aiAuthored: false, remediator: 'renovate' },
  });
  const requests = sampleFinding(sampleAsset('requests', '2.28.0', 'pypi', { location: { targetId: 'tgt-data', manifestPath: 'requirements.txt', direct: true } }), ADV_REQUESTS, {
    targetRef: 'acme/data-pipeline',
    owner: { teamId: 'data', resolvedBy: 'ownership-yaml', matchedRule: 'ownership.yaml: repo acme/data-pipeline -> data' },
    state: 'NOT_AFFECTED',
    priority: { score: 41, tier: 'medium', factors: factors({ cvss: 6.1, internetFacing: false }) },
    verdict: {
      verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', confidence: 0.86, source: 'ai', analyzer: 'ai-reachability', modelId: 'claude-sonnet', promptHash: 'p1', inputHash: 'd1',
      evidence: [{ kind: 'call_path', file: 'pipeline/fetch.py', line: 12, detail: 'Session is created without proxies; Proxy-Authorization is never set' }],
    },
  });
  const minimistGap = sampleFinding(sampleAsset('minimist', '1.2.5', 'npm', { location: { targetId: 'tgt-tools', manifestPath: 'tools/package.json', direct: false } }), minimist, {
    targetRef: 'acme/internal-tools', owner: gapOwner, state: 'NEEDS_HUMAN',
    priority: { score: 55, tier: 'high', factors: factors({ cvss: 9.8, internetFacing: false, environment: 'dev', direct: false }) },
    fix: sampleFix({ currentVersion: '1.2.5', targetVersion: '1.2.6', fixedVersions: ['1.2.6'] }),
  });
  const log4jGap = sampleFinding(sampleAsset('org.apache.logging.log4j:log4j-core', '2.14.0', 'maven', { location: { targetId: 'tgt-legacy', manifestPath: 'build.gradle', direct: true } }), ADV_LOG4J, {
    targetRef: 'acme/legacy-reports', owner: gapOwner, state: 'NEW',
    priority: { score: 95, tier: 'critical', factors: factors({ cvss: 10, epss: 0.97, kev: true }) },
    fix: { ...log4jFix, currentVersion: '2.14.0', withinConstraint: true },
  });
  const fixed = sampleFinding(sampleAsset('lodash', '4.17.15'), ADV_LODASH, {
    targetRef: 'acme/payments', state: 'FIXED', fixedAt: NOW,
    priority: { score: 30, tier: 'low', factors: factors({ cvss: 7.2, environment: 'dev', internetFacing: false }) },
  });

  return {
    findings: [log4j, lodashFix, lodashPr, requests, minimistGap, log4jGap, fixed],
    teams: [
      sampleTeam('payments'),
      sampleTeam('platform', { name: 'Platform', onCallSlackGroup: '@platform-oncall', notifyThreshold: 'high' }),
      sampleTeam('web', { name: 'Web', channels: { slack: '#web-sec', email: 'members' } }),
      sampleTeam('data', { name: 'Data', notifyThreshold: 'high' }),
      sampleTeam('unassigned', { name: 'Unassigned (default)', channels: { slack: '#security-triage' }, department: 'security' }),
    ],
  };
}
