import type { FeedbackBody } from '../client/components/feedback.js';
/**
 * The web app's view of the apps/api (/v1) surface. Shapes mirror the Wave 13 routes (apps/api/src/routes: auth,
 * workspaces, connections, repos, billing, triage, findings, teams, coverage); `parse.ts` validates every response
 * the UI renders, so a drift fails with a plain error instead of rendering garbage.
 *
 * Browser-safe: type-only imports from contracts, no Node APIs.
 */
import type {
  Environment,
  FeatureFlagKey,
  Finding,
  FindingState,
  GitProviderKey,
  PriorityTier,
  Product,
  Suppression,
  Team,
  VexJustification,
  WorkspaceRole,
} from '@cvecatcher/contracts';

export type { Environment, FeatureFlagKey, Finding, FindingState, GitProviderKey, PriorityTier, Product, Suppression, Team, VexJustification, WorkspaceRole };

// ---------------------------------------------------------------- findings

/** Suppressed: the finding is hidden from the default view until `until` (snooze, accepted risk) or for good (not affected). */
export interface SuppressionView {
  kind: Suppression['kind'];
  until?: string;
  justification?: VexJustification;
  reason: string;
  at: string;
}

/**
 * A finding as the list and detail routes return it. `suppression` and `assignment` are optional: the Wave 13
 * findings route does not attach triage state yet (see the PR, out-of-scope findings); the mock does.
 */
export type FindingItem = Finding & {
  aiDerived?: boolean;
  suppression?: SuppressionView | null;
  /** A team or a person (personal ref id, never an e-mail); null = nobody. */
  assignment?: Assignee | null;
  /**
   * GET /v1/findings/:id only: every file of this finding's Findings row (same advisory, package
   * version and repo), this finding included. Absent on list items.
   */
  files?: FindingFile[];
};

/** Who a finding is assigned to: a team, or a person by their personal ref id (Member.personRef). */
export interface Assignee {
  teamId?: string;
  userId?: string;
}

/**
 * The Findings page's "Assigned to" filter: '' anyone, 'mine' me and my teams, 'me', 'none', `team:<id>`,
 * `user:<personRef>` (the same values the api's ?assigned= takes).
 */
export type AssignedFilter = 'mine' | 'me' | 'none' | `team:${string}` | `user:${string}`;

export interface FindingFile { findingId: string; manifestPath: string | null; state: FindingState }

/** The Findings page's filters as the Download sends them (GET /v1/reports/export?view=groups). */
export interface FindingsDownloadFilter {
  priority?: PriorityTier;
  /** Repository ref (owner/name). */
  ref?: string;
  team?: string;
  fix?: FixFilter;
  suppressed?: SuppressedFilter;
  assigned?: AssignedFilter;
}

export type FixFilter = 'yes' | 'no';
export type SuppressedFilter = 'hide' | 'only' | 'include';

/** GET /v1/findings query. `team`, `state`, `priority` are served by the api; the rest is also applied client-side. */
export interface FindingQuery {
  team?: string;
  state?: FindingState;
  priority?: PriorityTier;
  /** Target ref (owner/name). */
  repo?: string;
  fix?: FixFilter;
  /** Default 'hide'. */
  suppressed?: SuppressedFilter;
  ownership?: 'default';
  cursor?: string;
  limit?: number;
}

export interface FindingsPage {
  items: FindingItem[];
  nextCursor: string | null;
}

/** GET /v1/findings/counts. `kev` = findings on CISA KEV. */
export interface FindingCounts {
  total: number;
  kev: number;
  byState: Partial<Record<FindingState, number>>;
  byPriority: Partial<Record<PriorityTier, number>>;
  byTeam?: Record<string, number>;
}

/** One entry of GET /v1/findings/:id/history (`type`: suppressed | unsuppressed | expired | assigned). */
export interface HistoryEvent {
  id: string;
  type: string;
  at: string;
  kind?: string;
  until?: string;
  justification?: string;
  teamId?: string | null;
  /** assigned: the person (personal ref id). */
  userId?: string | null;
  /** Free text the actor gave (workspace-internal). */
  reason?: string;
  /** Workspace user id of the actor; shown by name only from the workspace's own member list (the finding page). */
  by?: string;
}

export interface HistoryPage {
  findingId: string;
  state: FindingState;
  current: { suppression: SuppressionView | null; assignment: { assignee: { teamId?: string; userId?: string } } | null };
  items: HistoryEvent[];
  nextCursor: string | null;
}

export type TriageAction =
  | { kind: 'not-affected'; justification: VexJustification; reason: string }
  | { kind: 'snooze'; until: string; reason: string }
  | { kind: 'accepted-risk'; until: string; reason: string };

export type BulkItemResult = { id: string; ok: true } | { id: string; ok: false; status: number; code: string; error: string };
export interface BulkResult {
  results: BulkItemResult[];
  succeeded: number;
  failed: number;
}

// ---------------------------------------------------------------- session, accounts, workspaces

export interface WorkspaceSummary {
  tenantId: string;
  name: string | null;
  role: WorkspaceRole;
  joinedAt: string;
  current: boolean;
}

export interface SessionUser {
  id: string;
  email: string;
  displayName: string;
  emailVerified: boolean;
}

/** GET /v1/me plus the products the workspace holds. */
export interface Session {
  tenantId: string;
  tenantName: string;
  products: Product[];
  roles: string[];
  /** false when entitlements could not be read; the UI then fails closed (Detect only). */
  entitlementsKnown: boolean;
  /** Present for a hosted (signed-in) session. */
  user?: SessionUser;
  workspaces: WorkspaceSummary[];
  /** Role in the current workspace (hosted sessions). */
  role?: WorkspaceRole;
  /** The person's pseudonymous id, as assignments and teams store it (GET /v1/me personRef). */
  personRef?: string;
  /** Sent as x-csrf-token on every mutation of a cookie session. */
  csrfToken?: string;
  /**
   * The workspace's feature flags (GET /v1/me). A deployment that sends none (self-hosted, older API) is read
   * as everything on, which is how those deployments behaved before flags existed.
   */
  flags: FeatureFlags;
  /**
   * Which Git hosts have their app (GitHub App, OAuth app) registered on this server (GET /v1/me `gitHosts`).
   * Absent (older API): unknown, and onboarding behaves as before.
   */
  gitHosts?: Partial<Record<GitProviderKey, boolean>>;
}

/** Effective value of every feature flag for the current workspace. */
export type FeatureFlags = Record<FeatureFlagKey, boolean>;

/** GET /v1/admin/flags (platform operators). */
export interface FlagAdminRow {
  flag: FeatureFlagKey;
  default: boolean;
  global: boolean | null;
  effective: boolean;
  overrides: { tenantId: string; enabled: boolean; by: string; at: string }[];
  updatedAt?: string;
}
export interface FlagChange {
  flag: FeatureFlagKey;
  tenantId?: string;
  from: boolean | null;
  to: boolean | null;
  by: string;
  at: string;
}
export interface FlagAdmin {
  flags: FlagAdminRow[];
  changes: FlagChange[];
}

/** GET /v1/auth/providers: enabled sign-in methods. `email` = magic link. */
export interface AuthProvider {
  key: string;
  host?: string;
}

export interface Member {
  userId: string;
  /** The id assignments and teams use for this person (never an e-mail). */
  personRef?: string;
  role: WorkspaceRole;
  joinedAt: string;
  displayName: string | null;
  /** Only owners and admins see emails. */
  email?: string | null;
}

export interface Invite {
  id: string;
  email: string | null;
  role: WorkspaceRole;
  createdAt: string;
  expiresAt: string;
}

export interface CreatedInvite {
  invite: Invite;
  inviteUrl: string;
  emailed: boolean;
}

// ---------------------------------------------------------------- connections and repos

export interface Connection {
  id: string;
  provider: GitProviderKey;
  host: string | null;
  auth: 'app' | 'oauth' | 'token' | 'deploy-key';
  account: string;
  createdAt: string;
}

export interface ConnectFormField {
  name: 'token' | 'host';
  label: string;
  required: boolean;
  secret: boolean;
}

export type ConnectStart =
  | { flow: 'redirect'; provider: GitProviderKey; url: string; expiresAt: string }
  | { flow: 'form'; provider: GitProviderKey; fields: ConnectFormField[] }
  | { flow: 'created'; connection: Connection; deployKey?: { publicKey: string; fingerprint: string } };

export interface ConnectStartInput {
  provider: GitProviderKey;
  host?: string;
  auth?: 'app' | 'oauth' | 'token' | 'deploy-key';
  token?: string;
}

/** What the host's redirect brought back to /connect/callback. */
export interface ConnectCallbackInput {
  /** Absent for a GitHub install that did not start in the app; the API then needs `code`. */
  state?: string;
  code?: string;
  installationId?: string;
  error?: string;
}

export interface RemoteRepo {
  provider: GitProviderKey;
  fullName: string;
  defaultBranch: string;
  private: boolean;
  archived: boolean;
  webUrl: string;
  alreadyAdded: boolean;
  targetId: string | null;
}

export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

export type RepoPage = Page<Repo>;

export interface Repo {
  id: string;
  kind: 'repo' | 'upload';
  provider: GitProviderKey;
  host: string | null;
  ref: string;
  defaultBranch: string | null;
  environment: Environment;
  internetFacing: boolean;
  connectionId: string | null;
  vendoredScan: boolean;
  /** contracts v0.13: visibility on the Git host; null = unknown (counted as private). Absent: older api. */
  private?: boolean | null;
  /**
   * Scan dependency files under test-fixture directories (fixtures/, testdata/, golden/, __snapshots__/, ...).
   * Default false. Absent: the api has no repository scan settings (the toggle is not shown).
   */
  includeTestFixtures?: boolean;
  /** Dependency files the last scan left out as test fixtures. */
  skippedTestFixtures?: number;
}

export interface FirstScan {
  status: 'started' | 'already_started' | 'not_configured' | 'failed';
  targetIds: string[];
}

export interface AddReposItem {
  connectionId: string;
  fullName: string;
  environment: Environment;
  internetFacing: boolean;
}

export interface AddReposResult {
  added: Repo[];
  skipped: { connectionId?: string; fullName: string; reason: string; targetId?: string }[];
  firstScan: FirstScan;
}

export interface AddByUrlInput {
  gitUrl: string;
  /** Id of a generic deploy-key connection, for private repos on other hosts. */
  deployKey?: string;
  environment?: Environment;
  internetFacing?: boolean;
}

export interface UploadFile {
  /** Repo-relative path, e.g. package-lock.json. */
  path: string;
  content: string;
}

export interface UploadResult {
  target: Repo;
  created: boolean;
  upload: { outcome: string; components: number; coverageGaps: string[]; detectRequested: boolean };
}

// ---------------------------------------------------------------- coverage

export interface CoverageTarget {
  targetId: string;
  scanId: string;
  recordedAt: string;
  total: number;
  checked: number;
  ratio: number;
  byEcosystem: { key: string; total: number; checked: number; ratio: number }[];
  gaps: { kind: string; ecosystem: string | null; basename: string | null; entries: number; components: number }[];
}

export interface Coverage {
  summary: { targets: number; total: number; checked: number; ratio: number };
  targets: CoverageTarget[];
}

// ---------------------------------------------------------------- WP-115 reports

/** GET /v1/reports/summary (apps/api/src/routes/reports.ts). `repo` scope = one target; else the workspace. */
export type ReportScope = { kind: 'workspace' } | { kind: 'repo'; targetId: string; ref: string };

export interface ReportUrgency {
  score: number;
  exploited: boolean;
  epss: number | null;
  since: string;
  dueAt: string | null;
  overdueDays: number;
  daysLeft: number | null;
}

export interface ReportUpgrade {
  packageName: string;
  ecosystem: string;
  from: string[];
  to: string;
  bump: 'patch' | 'minor' | 'major';
  withinConstraint: boolean;
  fixes: number;
  kev: boolean;
  findingIds: string[];
  repos: string[];
  prUrl?: string;
}

export interface ReportSummary {
  generatedAt: string;
  scope: ReportScope;
  tiles: { open: number; exploited: number; withFix: number | null; coverage: number | null; notChecked: number };
  byPriority: Record<PriorityTier, number>;
  suppressed: number;
  coverage: { total: number; checked: number; ratio: number; byEcosystem: { key: string; total: number; checked: number; ratio: number }[] } | null;
  gaps: { targetId: string; ref: string; kind: string; ecosystem: string | null; basename: string | null; entries: number; components: number }[];
  freshness: { source: string; fetchedAt: string; ageHours: number; stale: boolean }[];
  staleAfterHours: number;
  topUpgrades: ReportUpgrade[];
  locked: Product[];
  repos: { targetId: string; ref: string; lastScanAt: string | null; previousScanAt: string | null }[];
  changes: {
    newSinceLastScan: number;
    fixedSinceLastScan: number;
    fixed: { findingId: string; advisoryId: string; packageName: string; version: string; targetRef: string; tier: PriorityTier; fixedAt: string }[];
  };
  fixFirst: {
    findingId: string;
    advisoryId: string;
    packageName: string;
    version: string;
    targetRef: string;
    tier: PriorityTier;
    firstSeenAt: string;
    isNew: boolean;
    fixVersion?: string;
    urgency: ReportUrgency;
  }[];
  /** Today's KEV / EPSS per open advisory; the web re-ranks with it on every view. */
  exploitation: Record<string, { kev: boolean; kevSince?: string; epss?: number }>;
  goals: { exploitedOpen: number; exploitedTotal: number; fixedThisWeek: number; overdue: number };
  /** The workspace's due dates per priority (Settings), else the deployment default. */
  duePolicy: DueDays;
}

/** Days from first seen (or the KEV date) until a finding is due, per priority; null = no due date. */
export interface DueDays { exploited: number; critical: number | null; high: number | null; medium: number | null; low: number | null }

/** GET/PUT /v1/settings/due-policy (each workspace sets its own due dates). */
export interface DuePolicySettings { policy: DueDays; isDefault: boolean; defaultPolicy: DueDays }

/** GET /v1/reports/trend */
export interface ReportTrend {
  generatedAt: string;
  scope: ReportScope;
  weeks: { weekStart: string; opened: number; fixed: number }[];
  streakWeeks: number;
}

// ---------------------------------------------------------------- WP-123 repository timeline

/** One check of a repository (GET /v1/repos/:repo/timeline, apps/api/src/routes/timeline.ts). */
export interface CheckEntry {
  checkId: string;
  checkedAt: string;
  /** Scanned commit when known (the coverage history has none yet: null). */
  revision: string | null;
  /** The repository's first check (nothing to compare with). */
  first: boolean;
  /** Open findings right after this check. */
  counts: { open: number; exploited: number };
  newCount: number;
  fixedCount: number;
  /** At most 100 each. */
  newFindingIds: string[];
  fixedFindingIds: string[];
  /** Nothing new and nothing fixed. */
  quiet: boolean;
}

export interface RepoTimeline {
  generatedAt: string;
  repo: { targetId: string; ref: string };
  /** Newest first. */
  entries: CheckEntry[];
  /** Next daily check, when known. */
  nextCheckAt: string | null;
  /** false: reconstructed from check times and finding dates, not stored per check (see the WP-123 PR). */
  exact: boolean;
}

// ---------------------------------------------------------------- saved scan reports

/** A finding's status when the report was saved. */
export type ScanReportStatus = 'open' | 'not-affected' | 'snoozed' | 'accepted' | 'fixed';
export const SCAN_REPORT_STATUSES: readonly ScanReportStatus[] = ['open', 'snoozed', 'accepted', 'not-affected', 'fixed'];

export interface ScanReportCounts {
  found: number;
  open: number;
  snoozed: number;
  accepted: number;
  notAffected: number;
  fixed: number;
  openByTier: Record<PriorityTier, number>;
  exploitedOpen: number;
  notChecked: number;
}

/** GET /v1/reports/scans: one saved report, without its rows. */
export interface ScanReportHead {
  id: string;
  targetId: string;
  targetRef: string;
  scannedAt: string;
  revision: string | null;
  coverage: { checked: number; total: number } | null;
  counts: ScanReportCounts;
  /** Findings of the scan that were not readable yet when it was saved. */
  missing: number;
}

/** One row: an advisory in one package version of the repository (the Findings list's grouping). */
export interface ScanReportRow {
  advisoryId: string;
  aliases: string[];
  packageName: string;
  version: string;
  ecosystem: string | null;
  files: string[];
  tier: PriorityTier;
  exploited: boolean;
  fixVersion: string | null;
  status: ScanReportStatus;
  teamIds: string[];
  findingIds: string[];
}

export interface ScanReportGapGroup {
  kind: string;
  entries: number;
  components: number;
  files: string[];
  ecosystems: string[];
}

/** GET /v1/reports/scans/:id. */
export interface ScanReport extends ScanReportHead {
  findings: ScanReportRow[];
  gaps: ScanReportGapGroup[];
}

export interface ScanReportPage {
  items: ScanReportHead[];
  /** Pass as `before` for the next (older) page. */
  nextBefore: string | null;
}

export const EXPORT_COLUMNS = [
  'findingId', 'advisoryId', 'aliases', 'repository', 'package', 'version', 'ecosystem', 'manifestPath', 'priority', 'score', 'exploited', 'epss',
  'state', 'suppression', 'fixVersion', 'firstSeenAt', 'fixedAt', 'updatedAt', 'team', 'dueAt', 'overdueDays',
] as const;
export type ExportColumn = (typeof EXPORT_COLUMNS)[number];
export type AuditRow = Record<ExportColumn, string | number | boolean | null>;

/** GET /v1/reports/export?format=json: every finding (open, closed, suppressed). */
export interface AuditExport {
  generatedAt: string;
  scope: ReportScope;
  rows: AuditRow[];
}

/**
 * Where a scan is (GET /v1/scan-progress, WP-128). `unknown`: no progress recorded (a scan started before WP-128, or an
 * api without the route: the http client then infers done from coverage). `failed`: stopped, with a plain reason.
 */
export type ScanStage = 'queued' | 'fetching' | 'matching' | 'writing' | 'done' | 'failed' | 'unknown';
export interface ScanProgress {
  targetId: string;
  stage: ScanStage;
  /** One line for the current step, from the API ("Reading 312 of 901 dependency files", "Matching 12,000 packages"). */
  detail?: string | null;
  /** failed: the plain reason. */
  reason?: string | null;
  /** Dependency files left out as test fixtures by the last scan. */
  skippedFixtures?: number | null;
  /** Dependency files read / found while fetching (real counts from the API), when known. */
  done?: number | null;
  total?: number | null;
  /** Packages found (matching, done), when known. */
  packages?: number | null;
  /** Failed: a stable cause code (too_many_files, took_too_long, ...); the UI words it plainly. */
  cause?: string | null;
  /** When the scan last moved (ISO); a scan with no update for 10 minutes is shown as slow. */
  updatedAt?: string | null;
}
/** WP-128 names, kept for the tracker. */
export type ScanProgressDetail = ScanProgress;
export type TrackedStage = ScanStage;
/** A scan that will not move any more: stop polling. */
export const scanFinished = (p: Pick<ScanProgress, 'stage'>): boolean => p.stage === 'done' || p.stage === 'failed';

/**
 * WP-140 "Your data": GET/POST/DELETE /v1/data/account-deletion (apps/api routes/data-rights.ts). `undoable` while the
 * undo window is open.
 */
export interface AccountDeletion {
  id: string;
  status: 'pending' | 'cancelled' | 'running' | 'completed' | 'failed';
  requestedAt: string;
  executeAfter: string;
  undoable: boolean;
  undoWindowDays?: number;
}
/** What a person types to confirm deleting their account (data-rights.ts ACCOUNT_CONFIRMATION). */
export const ACCOUNT_CONFIRMATION = 'delete my account';

/** WP-115 "Suggest a feature / report a problem". */
export interface Suggestion {
  topic: 'suggestion' | 'problem';
  text: string;
}

/** GET /v1/invites/:id?token=: what the invite page shows before sign-in. */
export interface InvitePreview {
  email: string;
  role: WorkspaceRole;
  expiresAt: string;
}

// ---------------------------------------------------------------- the client

/** Everything the web app needs from the API. HttpApiClient talks to /v1; MockApiClient is in-memory. */
/**
 * GET/PUT /v1/email-consent: the e-mail opt-in, default off. `asked` is false until the person
 * answered once (the first-run card shows until then).
 */
export interface EmailConsent { optedIn: boolean; optedInAt?: string; optedOutAt?: string; asked: boolean }
export interface ApiClient {
  // session and sign-in
  getSession(): Promise<Session>;
  listProviders(): Promise<AuthProvider[]>;
  startEmailSignIn(email: string, returnTo?: string): Promise<{ expiresAt: string }>;
  signOut(): Promise<void>;
  createWorkspace(name: string): Promise<{ tenantId: string }>;
  // WP-106 in-product feedback (POST /v1/feedback): "Is this finding wrong?" and the report thumbs.
  sendFeedback(body: FeedbackBody): Promise<void>;
  // WP-105 operator flags (platform-admin only)
  getFlagAdmin(): Promise<FlagAdmin>;
  setGlobalFlags(flags: Partial<FeatureFlags>): Promise<void>;
  setWorkspaceFlag(flag: FeatureFlagKey, tenantId: string, enabled: boolean | null): Promise<void>;
  switchWorkspace(tenantId: string): Promise<void>;
  // The invited address (with the invite token).
  previewInvite(inviteId: string, token: string): Promise<InvitePreview | null>;
  // The e-mail opt-in (reminders, alerts, weekly summary), default off.
  getEmailConsent(): Promise<EmailConsent>;
  setEmailConsent(optedIn: boolean): Promise<EmailConsent>;
  // Due dates per priority (any member reads; owners and admins change).
  getDuePolicy(): Promise<DuePolicySettings>;
  setDuePolicy(policy: DueDays): Promise<DuePolicySettings>;
  acceptInvite(inviteId: string, token?: string): Promise<{ tenantId: string; role: WorkspaceRole }>;
  // findings and triage
  getCounts(): Promise<FindingCounts>;
  listFindings(query: FindingQuery): Promise<FindingsPage>;
  getFinding(id: string): Promise<FindingItem>;
  getHistory(id: string, cursor?: string): Promise<HistoryPage>;
  suppress(ids: readonly string[], action: TriageAction): Promise<BulkResult>;
  unsuppress(ids: readonly string[]): Promise<BulkResult>;
  /** Assign to a team or a person; null unassigns. */
  assign(ids: readonly string[], to: Assignee | null): Promise<BulkResult>;
  /** "Assigned to me" menu count (assignments to me or my teams since I last opened it). */
  getNewAssignments(): Promise<number>;
  markAssignmentsSeen(): Promise<void>;
  getCoverage(): Promise<Coverage>;
  // WP-115 reports
  getReportSummary(repo?: string): Promise<ReportSummary>;
  getReportTrend(repo?: string, weeks?: number): Promise<ReportTrend>;
  getAuditExport(repo?: string): Promise<AuditExport>;
  /** One file from the Exports page (audit log, findings spreadsheet, SBOM, VEX, CRA draft). */
  downloadExport(req: ExportRequest): Promise<DownloadedFile>;
  // WP-123 one living report per repository
  getRepoTimeline(repo: string, limit?: number): Promise<RepoTimeline>;
  // Saved scan reports (newest first; ?repo= one repository; latest = newest per repository).
  listScanReports(q?: { repo?: string; before?: string; limit?: number }): Promise<ScanReportPage>;
  latestScanReports(): Promise<ScanReportHead[]>;
  getScanReport(id: string): Promise<ScanReport>;
  getScanProgress(targetIds: readonly string[]): Promise<ScanProgress[]>;
  sendSuggestion(s: Suggestion): Promise<void>;
  // teams and notifications
  listTeams(): Promise<Team[]>;
  updateTeam(team: Team): Promise<Team>;
  /** (People page): who is in each team, by personal ref; null when the server keeps no team membership. */
  listTeamMembers(): Promise<Record<string, string[]> | null>;
  createTeam(id: string, name: string): Promise<Team>;
  deleteTeam(id: string): Promise<void>;
  addTeamMember(teamId: string, personRef: string): Promise<void>;
  removeTeamMember(teamId: string, personRef: string): Promise<void>;
  // connections and repos
  listConnections(): Promise<Connection[]>;
  startConnection(input: ConnectStartInput): Promise<ConnectStart>;
  finishConnection(input: ConnectCallbackInput): Promise<Connection>;
  deleteConnection(id: string): Promise<{ deactivatedTargets: string[] }>;
  listRemoteRepos(connectionId: string, q?: string, cursor?: string): Promise<Page<RemoteRepo>>;
  listRepos(cursor?: string): Promise<RepoPage>;
  addRepos(items: readonly AddReposItem[]): Promise<AddReposResult>;
  addRepoByUrl(input: AddByUrlInput): Promise<AddReposResult>;
  uploadFiles(name: string, files: readonly UploadFile[]): Promise<UploadResult>;
  removeRepo(id: string): Promise<void>;
  /** WP-140 repository details: PUT /v1/repos/:id {environment?, internetFacing?, includeTestFixtures?}. */
  updateRepo(id: string, patch: { environment?: Environment; internetFacing?: boolean; includeTestFixtures?: boolean }): Promise<Repo>;
  /** WP-140 "Try again": WP-141's POST /v1/scans/:targetId/retry starts a new scan now (daily scan budget applies). */
  rescanRepo(id: string): Promise<FirstScan>;
  // WP-140 "Your data" (data-rights.ts). A 404 means the deployment has not switched them on yet.
  /** GET /v1/data/export: everything we hold for the workspace, as a JSON file. */
  downloadMyData(): Promise<DownloadedFile>;
  /** GET /v1/data/access-log?format=csv: what we read from the workspace's repositories, as a CSV file (owners and admins). */
  downloadAccessLog(): Promise<DownloadedFile>;
  /** GET /v1/data/account-deletion: null when nothing is requested. */
  getAccountDeletion(): Promise<AccountDeletion | null>;
  /** POST /v1/data/account-deletion { confirm: "delete my account" }. */
  requestAccountDeletion(): Promise<AccountDeletion>;
  /** DELETE /v1/data/account-deletion: undo while the window is open. */
  cancelAccountDeletion(): Promise<AccountDeletion>;
  /** PUT /v1/repos/:id {includeTestFixtures}: applies from the next scan on. */
  setIncludeTestFixtures(id: string, include: boolean): Promise<Repo>;
  // members
  listMembers(tenantId: string): Promise<Member[]>;
  setMemberRole(tenantId: string, userId: string, role: WorkspaceRole): Promise<void>;
  removeMember(tenantId: string, userId: string): Promise<void>;
  listInvites(tenantId: string): Promise<Invite[]>;
  createInvite(tenantId: string, email: string, role: WorkspaceRole): Promise<CreatedInvite>;
}

/** An API failure. `code` is the stable `details.code` of the Wave 13 routes; `details` carries its extra fields. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly code?: string,
    readonly details: Readonly<Record<string, unknown>> = {},
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export const FINDING_STATES: readonly FindingState[] = [
  'NEW',
  'NEEDS_HUMAN',
  'AFFECTED',
  'FIX_AVAILABLE',
  'PR_OPEN',
  'AWAITING_REVIEW',
  'AUTO_MERGED',
  'FIXED',
  'NOT_AFFECTED',
];
export const PRIORITY_TIERS: readonly PriorityTier[] = ['critical', 'high', 'medium', 'low'];
export const PRODUCT_KEYS: readonly Product[] = ['detect', 'watch', 'fix', 'comply', 'vendor'];
/** contracts FEATURE_FLAGS (copied: this module imports types only; a test keeps them equal). */
export const FEATURE_FLAG_KEYS: readonly FeatureFlagKey[] = [
  'auto-fix', 'comply', 'slack', 'sso', 'ai', 'email-digest',
  'host-gitlab', 'host-bitbucket', 'host-azure-devops', 'host-gitea', 'host-generic', 'repo-upload',
  'login-gitlab', 'login-bitbucket', 'login-microsoft', 'login-email', 'login-google', 'source-analysis',
];
export const WORKSPACE_ROLES: readonly WorkspaceRole[] = ['owner', 'admin', 'member', 'viewer'];
export const VEX_JUSTIFICATIONS: readonly VexJustification[] = [
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist',
];
export const ENVIRONMENTS: readonly Environment[] = ['prod', 'staging', 'dev'];

/** What the Exports page can download. `repo` is the repository's id (target id) for the per-repository files. */
export type ExportRequest =
  | { kind: 'audit-log' }
  /** `filter` present: the Findings page's Download (one line per row, the rows that filter shows). */
  | { kind: 'findings'; filter?: FindingsDownloadFilter }
  | { kind: 'vex' }
  | { kind: 'sbom'; repo: string; format: 'cyclonedx' | 'spdx' }
  | { kind: 'sbom-zip'; format: 'cyclonedx' | 'spdx' | 'both' }
  | { kind: 'cra'; repo: string; manufacturerName: string; mainEstablishment: string; contactPoint: string; productName: string };

export interface DownloadedFile {
  name: string;
  type: string;
  data: string | Uint8Array;
}
