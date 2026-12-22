import type { CoverageReader } from './routes/coverage.js';
import type { ConnectionRouteDeps } from './routes/connections.js';
import type {
  AdvisoryStore,
  AuditLog,
  Clock,
  EntitlementService,
  FindingRepository,
  Kms,
  Logger,
  PersonalRefStore,
  Region,
  SbomRepository,
  TargetRepository,
  TeamRepository,
  TenantContext,
  TenantId,
} from '@cvecatcher/contracts';
import type { CraManufacturer, CraProductInfo } from '@cvecatcher/comply';
import type { Authenticator } from './auth/principal.js';
import type { OwnershipDocumentStore } from './ownership-store.js';
import type { WorkflowSignaler } from './temporal.js';

/** Everything the API needs, injected (main.ts wires the real implementations, tests wire fakes). */
/**
 * Wave 13 (hosted product): connection and repo routes and triage routes are always registered and answer
 * 503 "not configured" until these are set. Auth, workspace and billing routes are added by createRouter's `extra`.
 */
export interface ApiDeps extends ConnectionRouteDeps {
  triage?: import('./routes/triage.js').TriageApiStore;
  /**
   * Who is in which team (ownership's PgTeamMemberStore). Widens a workspace member's finding scope
   * to their teams and backs the team-membership routes (501 team_members_not_configured without it).
   */
  teamMembers?: import('@cvecatcher/ownership').TeamMemberStore;
  /**
   * Names of the workspace's people by personal_refs id (hosted: the members of the workspace). Used for the
   * "Assigned to" column of the findings download; absent, people are shown by their pseudonymous id.
   */
  people?: { names(ctx: TenantContext): Promise<ReadonlyMap<string, string>> };
  /**
   * WP-106 product events: called once per request after the reply, with the route PATTERN only. Never throws, never
   * awaited (telemetry's createRouteEventHook). Unset in self-hosted mode.
   */
  routeEvents?: (input: { route: string; status: number; tenantId?: import('@cvecatcher/contracts').TenantId; userId?: string }) => void;
  /** Coverage statistics (detect's PgCoverageStatsStore); mounts /v1/coverage and /v1/admin/coverage-gaps. */
  coverageStats?: CoverageReader;
  /** Stored check history (platform-core's PgCheckHistoryRepository); makes the report timeline exact. */
  checks?: import('./routes/timeline.js').TimelineRouteOptions['checks'];
  /** Saved scan reports (platform-core's PgScanReportRepository); mounts /v1/reports/scans. */
  scanReports?: import('./routes/scan-reports.js').ScanReportReader;
  /**
   * Due dates per priority set by the workspace (platform-core's PgDuePolicyRepository). Backs
   * /v1/settings/due-policy and the reports' due dates; absent, the default policy applies and PUT answers 503.
   */
  duePolicies?: import('./routes/settings.js').DuePolicyStore;
  /** Usage counters (PgUsageRepository); mounts /v1/usage and /v1/admin/usage when set. */
  usage?: import('./routes/usage.js').UsageReader;
  /** CI uploads (SBOMs / dependency files); mounts POST /v1/targets/:targetId/uploads when set. */
  uploads?: import('./routes/uploads.js').UploadIngestor;
  uploadMaxBodyBytes?: number;
  tenantId: TenantId;
  region: Region;
  /** Display name used as the VEX author when `vexAuthor` is not set. */
  tenantName: string;
  logger: Logger;
  clock: Clock;
  authenticator: Authenticator;
  findings: FindingRepository;
  /** setDefaultTeamId is used when ownership.yaml declares a default team. */
  teams: TeamRepository & { setDefaultTeamId?(ctx: TenantContext, teamId: string): Promise<void>; remove?(ctx: TenantContext, teamId: string): Promise<boolean> };
  ownershipDocs: OwnershipDocumentStore;
  entitlements: EntitlementService;
  audit: AuditLog;
  personalRefs: PersonalRefStore;
  workflows: WorkflowSignaler;
  advisories?: Pick<AdvisoryStore, 'get'>;
  targets?: Pick<TargetRepository, 'get'>;
  sboms?: Pick<SbomRepository, 'get' | 'latest'>;
  /** Signs SBOM attestations and bundles (KMS-backed in hosted). Absent: attestation/signed requests answer 501. */
  sbomSigner?: import('@cvecatcher/comply').Signer;
  /** Defaults for CRA drafts (a functional PSIRT mailbox, never a person); query parameters override them. */
  craDefaults?: { manufacturer?: CraManufacturer; product?: CraProductInfo };
  vexAuthor?: string;
  /** Temporal codec server. Omit to disable /codec. */
  codec?: { namespace: string; kms: Kms; allowedOrigins?: string[] };
  /** Extra readiness checks for /readyz (database, Temporal, IdP). */
  readinessChecks?: Record<string, () => Promise<boolean>>;
  corsOrigins?: string[];
  maxBodyBytes?: number;
}
