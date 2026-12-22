/**
 * Where workspace data lives and what deletion does with each table. This is the single list the deletion run, the
 * data export and the guard test read: a table that holds tenant data and is missing here fails the test
 * (test/erasure/coverage.test.ts), so a new store cannot silently escape deletion.
 *
 * TODO(contract-change WP-109): each owning package should expose `eraseTenant(tenantId)` / `exportTenant(tenantId)` on
 * its repository interface. Until then the SQL lives here, keyed by table name, so the owner of a table can move it.
 */
import { TABLE_OWNERS } from '@cvecatcher/contracts';

export type TableAction =
  /** Every row of the workspace is deleted. */
  | 'delete'
  /** Kept after deletion, pseudonymous, for the stated legal reason and period. Listed in the receipt. */
  | 'retain'
  /** Holds no workspace data (public advisory data, global caches); nothing to delete. */
  | 'none';

export interface TableErasure {
  table: string;
  /** Owning package (from contracts TABLE_OWNERS when listed there). */
  owner: string;
  action: TableAction;
  /** What the table holds, in plain words (data inventory, export). */
  holds: string;
  /**
   * SQL predicate selecting the workspace's rows; `$1` is the tenant id. Default `tenant_id = $1`. Only for
   * action 'delete' and 'retain'.
   */
  where?: string;
  /** Why rows are retained, and for how long (receipt). */
  retainedBecause?: string;
  retainedFor?: string;
  /** Included in GET /v1/data/export (false for key material and secrets, which are never exported). */
  exported: boolean;
  /** Columns left out of the export (ciphertext, hashes of secrets). */
  exportOmit?: readonly string[];
}

const TENANT = 'tenant_id = $1';

/**
 * Deletion order matters: children before parents (foreign keys), Git credentials before the key that encrypts them,
 * and `tenant_keys` LAST of all (crypto-shredding: once the wrapped data key is gone, any ciphertext that survived
 * anywhere, including Temporal histories and backups, can no longer be decrypted).
 */
export const WORKSPACE_ERASURE_PLAN: readonly TableErasure[] = [
  // ---- WP-109 own stores
  { table: 'repo_access_log', owner: 'packages/platform-core', action: 'delete', holds: 'which repository files we read, when and why', exported: true },
  { table: 'disconnected_sources', owner: 'packages/platform-core', action: 'delete', holds: 'removed Git connections waiting for deletion of their data', exported: true },
  // ---- findings and triage
  { table: 'finding_assignments', owner: 'packages/platform-core', action: 'delete', holds: 'who a finding is assigned to (pseudonymous ids)', exported: true },
  { table: 'finding_suppressions', owner: 'packages/platform-core', action: 'delete', holds: 'triage decisions (snooze, accepted risk, not affected)', exported: true },
  { table: 'notification_refs', owner: 'packages/platform-core', action: 'delete', holds: 'ids of notifications sent about findings', exported: true },
  { table: 'check_history', owner: 'packages/platform-core', action: 'delete', holds: 'when each repository was checked and which findings were new, fixed or more urgent', exported: true },
  { table: 'scan_reports', owner: 'packages/platform-core', action: 'delete', holds: 'the saved report of each scan (findings found and their status then, what could not be checked)', exported: true },
  { table: 'findings', owner: 'packages/platform-core', action: 'delete', holds: 'vulnerability findings for your repositories', exported: true },
  { table: 'due_policies', owner: 'packages/platform-core', action: 'delete', holds: 'days until a finding is due, per priority (your due-date settings)', exported: true },
  // ---- coverage statistics (products/detect)
  { table: 'detect_coverage_gaps', owner: 'products/detect', action: 'delete', holds: 'files a scan could not read, per ecosystem', exported: true },
  { table: 'detect_coverage_ecosystems', owner: 'products/detect', action: 'delete', holds: 'scan coverage per ecosystem', exported: true },
  { table: 'detect_coverage_scans', owner: 'products/detect', action: 'delete', holds: 'scan coverage summaries', exported: true },
  // ---- Dependabot cross-check (products/detect, WP-129)
  { table: 'detect_crosscheck_rows', owner: 'products/detect', action: 'delete', holds: 'your findings compared with GitHub Dependabot alerts (package, version, advisory id, manifest path)', exported: true },
  { table: 'detect_crosscheck_runs', owner: 'products/detect', action: 'delete', holds: 'when each repository was compared with its Dependabot alerts', exported: true },
  { table: 'detect_crosscheck_settings', owner: 'products/detect', action: 'delete', holds: 'whether the Dependabot cross-check is switched on', exported: true },
  // ---- inventory
  { table: 'scan_progress', owner: 'packages/inventory', action: 'delete', holds: 'where each repository scan is (counts and our own failure messages)', exported: true },
  { table: 'repo_scan_settings', owner: 'packages/inventory', action: 'delete', holds: 'scan settings per repository (include test fixtures)', exported: true },
  { table: 'inventory_deltas', owner: 'packages/inventory', action: 'delete', holds: 'changes between SBOM versions', exported: true },
  { table: 'sboms', owner: 'packages/inventory', action: 'delete', holds: 'software bills of materials (package names and versions)', exported: true },
  { table: 'targets', owner: 'packages/inventory', action: 'delete', holds: 'repositories and images you connected', exported: true },
  // ---- AI (off at launch)
  { table: 'verdict_cache', owner: 'packages/ai', action: 'delete', holds: 'cached AI reachability verdicts', exported: true },
  { table: 'ai_calls', owner: 'packages/ai', action: 'delete', holds: 'AI call metering (tokens, no prompts)', exported: true },
  // ---- ownership
  { table: 'team_members', owner: 'packages/ownership', action: 'delete', holds: 'who is in which team (pseudonymous ids)', exported: true },
  { table: 'assignment_seen', owner: 'packages/ownership', action: 'delete', holds: 'when each person last opened "Assigned to me" (pseudonymous ids)', exported: true },
  { table: 'teams', owner: 'packages/ownership', action: 'delete', holds: 'teams and ownership rules', exported: true },
  // ---- usage and telemetry
  { table: 'usage_daily', owner: 'packages/platform-core', action: 'delete', holds: 'daily usage counters', exported: true },
  { table: 'product_events', owner: 'packages/telemetry', action: 'delete', holds: 'pseudonymous product-usage events', exported: true },
  { table: 'product_feedback', owner: 'packages/telemetry', action: 'delete', holds: 'feedback you sent us', exported: true },
  { table: 'feature_flags', owner: 'packages/platform-core', action: 'delete', holds: 'feature switches set for this workspace', exported: true },
  { table: 'feature_flag_changes', owner: 'packages/platform-core', action: 'delete', holds: 'history of feature switches set for this workspace', exported: true },
  { table: 'telemetry_settings', owner: 'packages/telemetry', action: 'delete', holds: 'your product-usage opt-out', exported: true },
  // ---- accounts (tenant-scoped parts; the person's account itself is deleted by account deletion)
  { table: 'invites', owner: 'packages/accounts', action: 'delete', holds: 'pending invitations (email until accepted)', exported: true, exportOmit: ['token_hash'] },
  { table: 'memberships', owner: 'packages/accounts', action: 'delete', holds: 'who belongs to the workspace and their role', exported: true },
  { table: 'sessions', owner: 'packages/accounts', action: 'delete', holds: 'sign-in sessions for this workspace', exported: false },
  // ---- email (global stores keyed by idempotency key; workspace keys embed the tenant id as ":<tenant>:")
  { table: 'scan_done_requests', owner: 'packages/notify', action: 'delete', holds: 'whose scan of which repository should end with a "scan done" e-mail (kept until that scan ends, at most 2 days)', exported: true },
  { table: 'email_sent', owner: 'packages/notify', action: 'delete', holds: 'which emails were sent (idempotency keys, no content)', where: `position(':' || $1 || ':' in idempotency_key) > 0`, exported: false },
  // ---- Git connections and their credentials (encrypted with the tenant key)
  { table: 'git_connections', owner: 'packages/platform-core', action: 'delete', holds: 'connected Git hosts and accounts', exported: true, exportOmit: ['secret_ref'] },
  { table: 'tenant_secrets', owner: 'packages/platform-core', action: 'delete', holds: 'encrypted credentials (Git tokens, app installations)', exported: false },
  // ---- personal references: the mapping from pseudonymous ids to people
  { table: 'personal_refs', owner: 'packages/platform-core', action: 'delete', holds: 'encrypted mapping from pseudonymous ids to people', exported: false },
  // ---- audit log: retained pseudonymous
  {
    table: 'audit_log', owner: 'packages/platform-core', action: 'retain', holds: 'security audit trail (actions, pseudonymous actor ids)',
    retainedBecause: 'security and legal obligations (proof of who changed what, including this deletion); actors are pseudonymous ids whose mapping to people is deleted',
    retainedFor: '1 year after deletion, then purged with the audit retention job',
    exported: true,
  },
  // ---- the workspace itself
  { table: 'entitlements', owner: 'packages/platform-core', action: 'delete', holds: 'products the workspace may use', exported: true },
  { table: 'tenants', owner: 'packages/platform-core', action: 'delete', holds: 'workspace name, region and settings', where: 'id = $1', exported: true },
  // ---- crypto-shredding: LAST
  { table: 'tenant_keys', owner: 'packages/platform-core', action: 'delete', holds: 'the workspace encryption key (wrapped)', exported: false },
  // ---- tables without workspace data
  { table: 'advisory.advisories', owner: 'packages/advisory-plane', action: 'none', holds: 'public vulnerability advisories', exported: false },
  { table: 'advisory.aliases', owner: 'packages/advisory-plane', action: 'none', holds: 'public advisory aliases', exported: false },
  { table: 'advisory.affected_index', owner: 'packages/advisory-plane', action: 'none', holds: 'public advisory index', exported: false },
  { table: 'advisory.feed_cursors', owner: 'packages/advisory-plane', action: 'none', holds: 'feed sync positions', exported: false },
  { table: 'advisory.match_cache', owner: 'products/detect', action: 'none', holds: 'hashed match cache (off)', exported: false },
  { table: 'registry.http_cache', owner: 'packages/platform-core', action: 'none', holds: 'cached public registry responses', exported: false },
  { table: 'users', owner: 'packages/accounts', action: 'none', holds: 'people (span workspaces; removed by account deletion)', exported: false },
  { table: 'identities', owner: 'packages/accounts', action: 'none', holds: 'sign-in methods of people (removed by account deletion)', exported: false },
  { table: 'email_unsubscribes', owner: 'packages/notify', action: 'none', holds: 'email opt-outs per person (removed by account deletion)', exported: false },
  { table: 'email_undeliverable', owner: 'packages/notify', action: 'none', holds: 'hashed bouncing addresses (removed by account deletion)', exported: false },
  // ---- WP-109 global stores (hashes only)
  { table: 'erasure_requests', owner: 'packages/platform-core', action: 'none', holds: 'deletion requests (ids cleared on completion)', exported: false },
  { table: 'erasure_receipts', owner: 'packages/platform-core', action: 'none', holds: 'signed deletion receipts (hashes and counts)', exported: false },
  { table: 'erasure_ledger', owner: 'packages/platform-core', action: 'none', holds: 'hash of each deleted workspace and when', exported: false },
  { table: 'schema_migrations', owner: 'packages/platform-core', action: 'none', holds: 'database migration bookkeeping', exported: false },
];

/** The predicate for one table (default `tenant_id = $1`). */
export function wherePredicate(t: TableErasure): string {
  return t.where ?? TENANT;
}

/** Tables listed in contracts TABLE_OWNERS that the plan does not classify (should be empty; guard test). */
export function unclassifiedOwnedTables(plan: readonly TableErasure[] = WORKSPACE_ERASURE_PLAN): string[] {
  const known = new Set(plan.map((t) => t.table));
  return Object.keys(TABLE_OWNERS).filter((t) => !known.has(t)).sort();
}

/** Retained tables, for the receipt. */
export function retainedTables(plan: readonly TableErasure[] = WORKSPACE_ERASURE_PLAN): TableErasure[] {
  return plan.filter((t) => t.action === 'retain');
}

/** Splits "schema.table" for to_regclass / information_schema lookups. */
export function splitTable(name: string): { schema: string; table: string } {
  const i = name.indexOf('.');
  return i < 0 ? { schema: 'public', table: name } : { schema: name.slice(0, i), table: name.slice(i + 1) };
}

/** Quoted identifier for a known table name from the plan (never user input). */
export function quoteTable(name: string): string {
  const { schema, table } = splitTable(name);
  if (!/^[a-z_][a-z0-9_]*$/.test(schema) || !/^[a-z_][a-z0-9_]*$/.test(table)) throw new Error(`invalid table name in plan: ${name}`);
  return `"${schema}"."${table}"`;
}
