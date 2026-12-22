/** Which package owns (migrates and writes) each table. Other packages access data only through the owner's repository interfaces. */
export const TABLE_OWNERS = {
  tenants: 'packages/platform-core',
  entitlements: 'packages/platform-core',
  findings: 'packages/platform-core',
  notification_refs: 'packages/platform-core',
  tenant_keys: 'packages/platform-core',
  tenant_secrets: 'packages/platform-core',
  audit_log: 'packages/platform-core',
  personal_refs: 'packages/platform-core',
  'advisory.advisories': 'packages/advisory-plane',
  'advisory.aliases': 'packages/advisory-plane',
  'advisory.affected_index': 'packages/advisory-plane',
  'advisory.feed_cursors': 'packages/advisory-plane',
  targets: 'packages/inventory',
  sboms: 'packages/inventory',
  /** contracts v0.11. */
  scan_progress: 'packages/inventory',
  repo_scan_settings: 'packages/inventory',
  verdict_cache: 'packages/ai',
  ai_calls: 'packages/ai',
  teams: 'packages/ownership',
  /** 2026-12-04: who is in which team (personal_refs ids). */
  team_members: 'packages/ownership',
  /** 2026-12-04: when a person last opened "Assigned to me". */
  assignment_seen: 'packages/ownership',
  // contracts v0.8 (Wave 13)
  users: 'packages/accounts',
  identities: 'packages/accounts',
  memberships: 'packages/accounts',
  invites: 'packages/accounts',
  sessions: 'packages/accounts',
  git_connections: 'packages/platform-core',
  finding_suppressions: 'packages/platform-core',
  finding_assignments: 'packages/platform-core',
  // contracts v0.10 (Wave 16)
  feature_flags: 'packages/platform-core',
  product_events: 'packages/telemetry',
  product_feedback: 'packages/telemetry',
} as const;

/** Migration file naming: <package_prefix>_<NNNN>_<desc>.sql, e.g. platform_core_0001_tenancy.sql */
export const MIGRATION_PREFIX = {
  'packages/platform-core': 'platform_core',
  'packages/advisory-plane': 'advisory_plane',
  'packages/inventory': 'inventory',
  'packages/ai': 'ai',
  'packages/ownership': 'ownership',
  /** contracts v0.7: coverage statistics. */
  'products/detect': 'detect',
  /** contracts v0.8 (Wave 13). */
  'packages/accounts': 'accounts',
  /** Wave 14: email idempotency, unsubscribe and deliverability stores. */
  'packages/notify': 'notify',
  /** Wave 16: product events and feedback. */
  'packages/telemetry': 'telemetry',
} as const;

/** Postgres GUC used by RLS policies. */
export const TENANT_GUC = 'app.tenant_id';
