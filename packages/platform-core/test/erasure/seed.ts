/** Seeds one workspace (tenant_keys excluded: create a real key with LocalKms) with at least one row in every table that can hold its data (raw SQL, as the owner). */
import { createHash } from 'node:crypto';
import type { Db } from '../../src/runtime/db.js';

export const AT = '2026-11-30T10:00:00.000Z';

export interface SeedOptions {
  tenantId: string;
  userId: string;
  email: string;
}

const H = (c: string) => c.repeat(64);

export async function seedWorkspace(db: Db, o: SeedOptions): Promise<void> {
  const t = o.tenantId;
  const u = o.userId;
  const target = `${t}-target-1`;
  const finding = `${t}-finding-1`;
  const stmts: [string, unknown[]][] = [
    [`INSERT INTO tenants (id, name, region, retention) VALUES ($1, 'Acme', 'eu', '{}'::jsonb)`, [t]],
    [`INSERT INTO entitlements (tenant_id, product) VALUES ($1, 'detect')`, [t]],
    [`INSERT INTO targets (tenant_id, id, kind, ref, environment, active) VALUES ($1, $2, 'repo', 'acme/api', 'prod', true)`, [t, target]],
    [`INSERT INTO sboms (tenant_id, id, target_id, format, generated_at, generator_name, generator_version, source_revision, component_hash, component_count, components)
      VALUES ($1, $2, $3, 'cyclonedx-1.6', $4, 'vc', '1', 'abc', 'h', 1, '[]'::jsonb)`, [t, `${t}-sbom-1`, target, AT]],
    [`INSERT INTO inventory_deltas (tenant_id, id, target_id, to_sbom_id, to_revision, created_at, added, removed, changed)
      VALUES ($1, $2, $3, $4, 'abc', $5, '[]'::jsonb, '[]'::jsonb, '[]'::jsonb)`, [t, `${t}-delta-1`, target, `${t}-sbom-1`, AT]],
    // WP-128 scan tracker progress and per-repository scan settings.
    [`INSERT INTO scan_progress (tenant_id, target_id, stage, packages, skipped_fixtures, updated_at) VALUES ($1, $2, 'done', 12, 3, $3)`, [t, target, AT]],
    [`INSERT INTO repo_scan_settings (tenant_id, target_id, include_test_fixtures, updated_at) VALUES ($1, $2, true, $3)`, [t, target, AT]],
    [`INSERT INTO findings (tenant_id, id, advisory_id, asset_id, target_id, team_id, state, priority_score, priority_tier, body, created_at, updated_at)
      VALUES ($1, $2, 'GHSA-1', 'a1', $3, 'payments', 'AFFECTED', 50, 'P2', '{}'::jsonb, $4, $4)`, [t, finding, target, AT]],
    [`INSERT INTO check_history (tenant_id, target_id, check_id, checked_at, kind, open_count, exploited_count, new_finding_ids, state)
      VALUES ($1, $2, 'check-1', $3, 'scan', 1, 0, $4::jsonb, '{}'::jsonb)`, [t, target, AT, JSON.stringify([finding])]],
    [`INSERT INTO scan_reports (tenant_id, id, target_id, check_id, scanned_at, found_count, open_count, body)
      VALUES ($1, 'rpt-1', $2, 'check-1', $3, 1, 1, '{}'::jsonb)`, [t, target, AT]],
    [`INSERT INTO due_policies (tenant_id, exploited_days, critical_days, high_days, medium_days, low_days) VALUES ($1, 3, 10, 30, NULL, NULL)`, [t]],
    [`INSERT INTO notification_refs (tenant_id, finding_id, provider, ref) VALUES ($1, $2, 'slack', '{}'::jsonb)`, [t, finding]],
    [`INSERT INTO finding_suppressions (tenant_id, id, finding_id, advisory_id, package_key, target_id, kind, until, reason, created_by, created_at)
      VALUES ($1, 's1', $2, 'GHSA-1', 'npm:x', $3, 'snooze', $4, 'later', 'pr_1', $4)`, [t, finding, target, AT]],
    [`INSERT INTO finding_assignments (tenant_id, id, finding_id, advisory_id, package_key, target_id, team_id, assigned_by, assigned_at)
      VALUES ($1, 'a1', $2, 'GHSA-1', 'npm:x', $3, 'payments', 'pr_1', $4)`, [t, finding, target, AT]],
    [`INSERT INTO detect_coverage_scans (tenant_id, target_id, scan_id, recorded_at, total, checked) VALUES ($1, $2, 'scan1', $3, 1, 1)`, [t, target, AT]],
    [`INSERT INTO detect_coverage_ecosystems (tenant_id, target_id, scan_id, ecosystem, total, checked) VALUES ($1, $2, 'scan1', 'npm', 1, 1)`, [t, target]],
    [`INSERT INTO detect_crosscheck_settings (tenant_id, enabled, updated_at) VALUES ($1, true, $2)`, [t, AT]],
    [`INSERT INTO detect_crosscheck_runs (tenant_id, target_id, run_id, recorded_at, status) VALUES ($1, $2, 'run1', $3, 'ok')`, [t, target, AT]],
    [`INSERT INTO detect_crosscheck_rows (tenant_id, target_id, run_id, ecosystem, package, version, advisory_id, manifest_path, verdict) VALUES ($1, $2, 'run1', 'npm', 'lodash', '4.17.20', 'GHSA-35JH-R3H4-6JHM', 'package-lock.json', 'both')`, [t, target]],
    [`INSERT INTO detect_coverage_gaps (tenant_id, target_id, scan_id, kind, ecosystem, basename, entries, components) VALUES ($1, $2, 'scan1', 'unreadable', 'npm', 'x.lock', 1, 1)`, [t, target]],
    [`INSERT INTO verdict_cache (tenant_id, cache_key, value) VALUES ($1, 'k', '{}'::jsonb)`, [t]],
    [`INSERT INTO ai_calls (tenant_id, purpose, provider, model_id, prompt_version, prompt_hash, input_hash, input_tokens, output_tokens, cache_hit, at)
      VALUES ($1, 'reachability', 'x', 'm', 'v1', 'h', 'h', 1, 1, false, $2)`, [t, AT]],
    [`INSERT INTO teams (tenant_id, id, name, notify_threshold) VALUES ($1, 'payments', 'Payments', 'high')`, [t]],
    [`INSERT INTO team_members (tenant_id, team_id, member_ref, added_by, added_at) VALUES ($1, 'payments', 'pr_1', 'pr_1', $2)`, [t, AT]],
    [`INSERT INTO assignment_seen (tenant_id, member_ref, seen_at) VALUES ($1, 'pr_1', $2)`, [t, AT]],
    [`INSERT INTO usage_daily (tenant_id, day, product, kind, label, amount) VALUES ($1, '2026-11-30', 'detect', 'temporal_action', 'x', 1)`, [t]],
    [`INSERT INTO users (id, email, email_hash, display_name, created_at) VALUES ($1, $2, $3, 'Ada', $4) ON CONFLICT DO NOTHING`, [u, o.email, emailHash(o.email), AT]],
    [`INSERT INTO identities (provider, host, subject, user_id, linked_at) VALUES ('github', '', $1, $2, $3) ON CONFLICT DO NOTHING`, [`gh-${u}`, u, AT]],
    [`INSERT INTO memberships (tenant_id, user_id, role, joined_at) VALUES ($1, $2, 'owner', $3)`, [t, u, AT]],
    [`INSERT INTO invites (id, tenant_id, email, email_hash, role, invited_by, created_at, expires_at) VALUES ($1, $2, 'bob@example.com', $3, 'member', $4, $5, $5)`, [`inv-${t}`, t, H('b'), u, AT]],
    [`INSERT INTO sessions (id, kind, user_id, tenant_id, secret_hash, issued_at, expires_at) VALUES ($1, 'session', $2, $3, 'x', $4, $4)`, [`sess-${t}`, u, t, AT]],
    [`INSERT INTO email_sent (idempotency_key, message_id, sent_at) VALUES ($1, 'm1', $2)`, [`finding-alert:${t}:${finding}:${u}`, AT]],
    [`INSERT INTO scan_done_requests (tenant_id, target_id, user_id, reason, requested_at) VALUES ($1, $2, $3, 'added', $4)`, [t, target, u, AT]],
    [`INSERT INTO git_connections (tenant_id, id, provider, host, auth, account, secret_ref, created_at, created_by) VALUES ($1, 'gc_conn00001', 'github', '', 'app', '42', 'git.c1', $2, $3)`, [t, AT, u]],
    [`INSERT INTO tenant_secrets (tenant_id, name, ciphertext) VALUES ($1, 'git.c1', '\\x00'::bytea)`, [t]],
    [`INSERT INTO personal_refs (tenant_id, id, provider, external_id_ciphertext, lookup_hash) VALUES ($1, 'pr_1', 'email', '\\x02'::bytea, $2)`, [t, `lk-${t}`]],
    [`INSERT INTO audit_log (tenant_id, seq, at, actor_type, actor_ref, action, subject_type, subject_id, data, prev_hash, hash)
      VALUES ($1, 1, $2, 'human', 'pr_1', 'repo.added', 'target', $3, '{}'::jsonb, $4, $5)`, [t, AT, target, H('0'), H('1')]],
    [`INSERT INTO repo_access_log (tenant_id, at, provider, repo, path, commit_ref, purpose, file_class, outcome) VALUES ($1, $2, 'github', 'acme/api', 'package-lock.json', 'abc', 'inventory', 'dependency', 'read')`, [t, AT]],
    [`INSERT INTO disconnected_sources (tenant_id, connection_id, provider, account, target_ids, disconnected_at, delete_after, status) VALUES ($1, 'c0', 'github', '41', '[]'::jsonb, $2, $2, 'pending')`, [t, AT]],
    [`INSERT INTO email_unsubscribes (recipient_key, category, unsubscribed_at) VALUES ($1, 'weekly-digest', $2) ON CONFLICT DO NOTHING`, [`user:${u}`, AT]],
    [`INSERT INTO email_undeliverable (address_hash, reason, marked_at) VALUES ($1, 'hard-bounce', $2) ON CONFLICT DO NOTHING`, [emailHash(o.email), AT]],
  ];
  await db.admin(async (sql) => {
    for (const [q, p] of stmts) {
      try {
        await sql.query(q, p);
      } catch (e) {
        throw new Error(`seed failed: ${q.slice(0, 60)}: ${(e as Error).message}`);
      }
    }
  });
}

export function emailHash(email: string): string {
  return createHash('sha256').update(email.trim().toLowerCase()).digest('hex');
}

/** Rows per table that mention the tenant, for every table with a tenant_id column (plus tenants.id). */
export async function rowsForTenant(db: Db, tenantId: string): Promise<Record<string, number>> {
  return db.admin(async (sql) => {
    const { rows: tables } = await sql.query<{ s: string; t: string }>(
      `SELECT table_schema s, table_name t FROM information_schema.columns WHERE column_name = 'tenant_id' AND table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY 1, 2`,
    );
    const out: Record<string, number> = {};
    for (const { s, t } of tables) {
      if (t === 'erasure_requests') continue; // the request row itself (its ids are cleared on completion)
      const { rows } = await sql.query<{ n: number | string }>(`SELECT count(*) n FROM "${s}"."${t}" WHERE tenant_id = $1`, [tenantId]);
      const n = Number(rows[0]?.n ?? 0);
      if (n > 0) out[s === 'public' ? t : `${s}.${t}`] = n;
    }
    const { rows } = await sql.query<{ n: number | string }>(`SELECT count(*) n FROM tenants WHERE id = $1`, [tenantId]);
    if (Number(rows[0]?.n) > 0) out['tenants'] = Number(rows[0]!.n);
    return out;
  });
}
