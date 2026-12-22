/**
 * One saved report per completed scan of a repository ("just show what we found").
 *
 * A report is a snapshot taken when the scan finished: the repository, the scan time, the scanned revision, the
 * coverage line, the counts, every finding the scan matched (one row per advisory + package version + repository, the
 * Findings list's grouping, contracts findingGroupKey) with its status at that moment, and what could not be checked
 * (coverage gaps grouped by kind). No ranking, no advice: it is a record.
 *
 * Storage: `scan_reports` (platform_core_1020_scan_reports.sql), tenant-scoped with RLS. The report body names
 * packages and the repository, so it is customer-confidential: it is sealed with the workspace's data key
 * (`body_enc`, WP-119 field encryption, AAD = tenant|scan_reports|body|id) whenever a KMS is configured, like finding
 * bodies; plaintext `body` only without a KMS (backfillPlatformCoreFields encrypts those rows later). The plain columns
 * hold counts, ids and times only.
 *
 * Retention: `prune(now)` deletes reports older than the workspace's history (the plan's history days, as the check
 * history; default DEFAULT_CHECK_HISTORY_DAYS).
 */
import { canonicalJson, findingGroupKey, sha256Hex, type Finding, type FindingWithSuppression, type PriorityTier, type TenantContext } from '@cvecatcher/contracts';
import type { Db } from '../runtime/db.js';
import { resolveFieldCipher, type FieldCipherOption, type TenantFieldCipher } from '../kms/field-cipher.js';
import { encSql, hasColumn, parseJsonColumn, toBytes, type FieldEncryptionTable } from '../kms/field-backfill.js';
import { KmsDecryptError } from '../kms/errors.js';
import { DEFAULT_CHECK_HISTORY_DAYS } from './check-history.js';

/** A finding's status when the report was saved (the Findings list's words). */
export type ScanReportStatus = 'open' | 'not-affected' | 'snoozed' | 'accepted' | 'fixed';
export const SCAN_REPORT_STATUSES: readonly ScanReportStatus[] = ['open', 'snoozed', 'accepted', 'not-affected', 'fixed'];
const TIERS: readonly PriorityTier[] = ['critical', 'high', 'medium', 'low'];
const TIER_RANK: Record<PriorityTier, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const STATUS_RANK: Record<ScanReportStatus, number> = { open: 0, snoozed: 1, accepted: 2, 'not-affected': 3, fixed: 4 };

/** One row of the report: an advisory in one package version of the repository, every file holding it. */
export interface ScanReportFinding {
  advisoryId: string;
  aliases: string[];
  packageName: string;
  version: string;
  ecosystem: string | null;
  /** Manifest paths, sorted, without duplicates. */
  files: string[];
  tier: PriorityTier;
  /** On CISA KEV (or a malicious package) when the scan ran. */
  exploited: boolean;
  /** The smallest fixed version, when one was known. */
  fixVersion: string | null;
  status: ScanReportStatus;
  /** Owning teams (team ids; no people). */
  teamIds: string[];
  findingIds: string[];
}

/** Coverage gaps of one kind (e.g. "unsupported-ecosystem"): how many entries and components, which files. */
export interface ScanReportGapGroup {
  kind: string;
  entries: number;
  components: number;
  /** File names (basenames), sorted, at most MAX_GAP_FILES. */
  files: string[];
  /** Ecosystem keys, sorted. */
  ecosystems: string[];
}

export interface ScanReportCounts {
  /** Rows found by the scan. */
  found: number;
  open: number;
  snoozed: number;
  accepted: number;
  notAffected: number;
  fixed: number;
  /** Open rows by priority. */
  openByTier: Record<PriorityTier, number>;
  /** Open rows on CISA KEV. */
  exploitedOpen: number;
  /** Components not checked (sum over the gaps). */
  notChecked: number;
}

export interface ScanReport {
  id: string;
  tenantId: string;
  targetId: string;
  /** owner/name as the Findings list shows it. */
  targetRef: string;
  checkId: string;
  scannedAt: string;
  revision: string | null;
  /** Components checked of all components found; null when the scan recorded no coverage. */
  coverage: { checked: number; total: number } | null;
  counts: ScanReportCounts;
  findings: ScanReportFinding[];
  gaps: ScanReportGapGroup[];
  /** Matched findings that were not readable yet when the report was saved (their rows are missing). */
  missing: number;
}


export interface ScanReportGapInput {
  kind: string;
  ecosystem: string | null;
  basename: string | null;
  entries: number;
  components: number;
}

export interface BuildScanReportInput {
  tenantId: string;
  targetId: string;
  targetRef: string;
  checkId: string;
  scannedAt: string;
  revision?: string | null;
  /** The findings the scan matched, with their active suppression (applySuppressions 'flag'). */
  findings: readonly FindingWithSuppression[];
  coverage?: { checked: number; total: number } | null;
  gaps?: readonly ScanReportGapInput[];
  missing?: number;
}

export const MAX_GAP_FILES = 20;
export const DEFAULT_SCAN_REPORT_LIST_LIMIT = 50;
export const MAX_SCAN_REPORT_LIST_LIMIT = 200;

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const nz = (n: number): number => (Number.isFinite(n) && n > 0 ? Math.trunc(n) : 0);

/** Stable report id per (target, check): a retried activity rewrites the same report. */
export function scanReportId(targetId: string, checkId: string): string {
  return `rpt_${sha256Hex(canonicalJson([targetId, checkId])).slice(0, 24)}`;
}

/** A finding's status: the triage decision when one is active, else its lifecycle state. */
export function scanReportStatusOf(f: FindingWithSuppression): ScanReportStatus {
  if (f.state === 'FIXED') return 'fixed';
  if (f.state === 'NOT_AFFECTED') return 'not-affected';
  switch (f.suppression?.kind) {
    case 'snooze':
      return 'snoozed';
    case 'accepted-risk':
      return 'accepted';
    case 'not-affected':
      return 'not-affected';
    default:
      return 'open';
  }
}

const isExploited = (f: Finding): boolean => f.priority.factors.kev === true || f.priority.factors.malicious === true;

/** Pure: the report of one scan. Identical input gives an identical report (rows and gaps sorted). */
export function buildScanReport(input: BuildScanReportInput): ScanReport {
  const groups = new Map<string, FindingWithSuppression[]>();
  for (const f of input.findings) {
    if (f.tenantId !== input.tenantId) continue;
    const k = findingGroupKey(f);
    const list = groups.get(k);
    if (list) list.push(f);
    else groups.set(k, [f]);
  }
  const rows: ScanReportFinding[] = [...groups.values()].map((list) => {
    // The row shows its most open status, its highest priority, and the lowest fix version known for it.
    const sorted = [...list].sort((a, b) => STATUS_RANK[scanReportStatusOf(a)] - STATUS_RANK[scanReportStatusOf(b)] || b.priority.score - a.priority.score || cmp(a.id, b.id));
    const lead = sorted[0]!;
    const fixes = [...new Set(list.flatMap((f) => (f.fix ? [f.fix.targetVersion] : [])))].sort();
    return {
      advisoryId: lead.advisoryId,
      aliases: [...new Set(list.flatMap((f) => f.aliases))].sort(),
      packageName: lead.asset.name,
      version: lead.asset.version,
      ecosystem: lead.asset.ecosystem ?? null,
      files: [...new Set(list.map((f) => f.asset.location.manifestPath ?? '').filter(Boolean))].sort(),
      tier: list.map((f) => f.priority.tier).sort((a, b) => TIER_RANK[a] - TIER_RANK[b])[0]!,
      exploited: list.some(isExploited),
      fixVersion: lead.fix?.targetVersion ?? fixes[0] ?? null,
      status: scanReportStatusOf(lead),
      teamIds: [...new Set(list.map((f) => f.owner.teamId))].sort(),
      findingIds: list.map((f) => f.id).sort(),
    };
  });
  // The Findings list's order: known-exploited first, then priority, then advisory and package.
  rows.sort((a, b) => Number(b.exploited) - Number(a.exploited) || TIER_RANK[a.tier] - TIER_RANK[b.tier] || cmp(a.advisoryId, b.advisoryId) || cmp(a.packageName, b.packageName) || cmp(a.version, b.version));
  const gaps = groupGaps(input.gaps ?? []);
  return {
    id: scanReportId(input.targetId, input.checkId),
    tenantId: input.tenantId,
    targetId: input.targetId,
    targetRef: input.targetRef,
    checkId: input.checkId,
    scannedAt: input.scannedAt,
    revision: input.revision ?? null,
    coverage: input.coverage ? { checked: nz(input.coverage.checked), total: nz(input.coverage.total) } : null,
    counts: countsOf(rows, gaps),
    findings: rows,
    gaps,
    missing: nz(input.missing ?? 0),
  };
}

/** Counts of report rows (also used for a team-scoped view of a report). */
export function countsOf(rows: readonly ScanReportFinding[], gaps: readonly ScanReportGapGroup[]): ScanReportCounts {
  const by = (s: ScanReportStatus) => rows.filter((r) => r.status === s).length;
  const open = rows.filter((r) => r.status === 'open');
  return {
    found: rows.length,
    open: open.length,
    snoozed: by('snoozed'),
    accepted: by('accepted'),
    notAffected: by('not-affected'),
    fixed: by('fixed'),
    openByTier: Object.fromEntries(TIERS.map((t) => [t, open.filter((r) => r.tier === t).length])) as Record<PriorityTier, number>,
    exploitedOpen: open.filter((r) => r.exploited).length,
    notChecked: gaps.reduce((n, g) => n + g.components, 0),
  };
}

/** Coverage gaps grouped by kind, most components first. */
export function groupGaps(gaps: readonly ScanReportGapInput[]): ScanReportGapGroup[] {
  const by = new Map<string, { entries: number; components: number; files: Set<string>; ecosystems: Set<string> }>();
  for (const g of gaps) {
    const x = by.get(g.kind) ?? { entries: 0, components: 0, files: new Set<string>(), ecosystems: new Set<string>() };
    x.entries += nz(g.entries);
    x.components += nz(g.components);
    if (g.basename) x.files.add(g.basename);
    if (g.ecosystem) x.ecosystems.add(g.ecosystem);
    by.set(g.kind, x);
  }
  return [...by]
    .map(([kind, x]) => ({ kind, entries: x.entries, components: x.components, files: [...x.files].sort().slice(0, MAX_GAP_FILES), ecosystems: [...x.ecosystems].sort() }))
    .sort((a, b) => b.components - a.components || b.entries - a.entries || cmp(a.kind, b.kind));
}

// ------------------------------------------------------------------------------------------ store

const BODY = { table: 'scan_reports', column: 'body' } as const;
/** The sealed body: everything a list does not need in plain columns. */
type Body = Pick<ScanReport, 'targetRef' | 'coverage' | 'counts' | 'findings' | 'gaps' | 'missing'>;

function bodyOf(r: ScanReport): Body {
  return { targetRef: r.targetRef, coverage: r.coverage, counts: r.counts, findings: r.findings, gaps: r.gaps, missing: r.missing };
}

/** Backfill / re-encryption spec of `scan_reports` (kms/field-backfill.ts). */
export const SCAN_REPORTS_FIELD_ENCRYPTION: FieldEncryptionTable = {
  table: 'scan_reports',
  plaintextColumn: 'body',
  select: ['id', 'body'],
  pending: 'body IS NOT NULL',
  encrypted: [{ column: 'body_enc', aadColumn: 'body' }],
  keyVersionColumn: 'enc_key_version',
  encrypt: (row, c) => ({ body: null, body_enc: c.sealJson({ ...BODY, rowId: String(row.id) }, parseJsonColumn<Body>(row.body)), enc_key_version: c.keyVersion }),
};

interface Row {
  tenant_id: string;
  id: string;
  target_id: string;
  check_id: string;
  scanned_at: string | Date;
  revision: string | null;
  body: unknown;
  body_enc: Uint8Array | string | null;
}

const iso = (v: string | Date): string => (v instanceof Date ? v : new Date(v)).toISOString();

export interface PgScanReportOptions {
  /** Days of reports to keep for a workspace (its plan). Default DEFAULT_CHECK_HISTORY_DAYS. */
  historyDays?: (tenantId: string) => number | Promise<number>;
  /** WP-119 field encryption: default the Db's KMS cipher; null = plaintext (tests and tools without a KMS). */
  fieldCipher?: FieldCipherOption;
}

export interface ScanReportListQuery {
  /** Only this repository (target id). */
  targetId?: string;
  limit?: number;
  /** A scannedAt to page backwards from (exclusive). */
  before?: string;
}

export class PgScanReportRepository {
  constructor(private readonly db: Db, private readonly opts: PgScanReportOptions = {}) {}

  private async run<T>(tenantId: string, write: boolean, fn: (c: TenantFieldCipher | null, legacy: boolean) => Promise<T>): Promise<T> {
    const legacy = await hasColumn(this.db, 'scan_reports', 'body');
    const cipher = resolveFieldCipher(this.db, this.opts.fieldCipher);
    if (!cipher) {
      if (!legacy) throw new KmsDecryptError('scan reports are stored encrypted only: configure a KMS');
      return fn(null, legacy);
    }
    return cipher.run(tenantId, write, (c) => fn(c, legacy));
  }

  private decode(c: TenantFieldCipher | null, r: Row): ScanReport {
    let body: Body;
    if (r.body_enc !== null && r.body_enc !== undefined) {
      if (!c) throw new KmsDecryptError('no usable data key for this tenant');
      body = c.openJson<Body>({ ...BODY, rowId: r.id }, toBytes(r.body_enc));
    } else body = parseJsonColumn<Body>(r.body);
    return { id: r.id, tenantId: r.tenant_id, targetId: r.target_id, checkId: r.check_id, scannedAt: iso(r.scanned_at), revision: r.revision, ...body };
  }

  private cols(legacy: boolean): string {
    return `tenant_id, id, target_id, check_id, scanned_at, revision, ${legacy ? 'body' : 'NULL::jsonb AS body'}, ${encSql('body_enc')}`;
  }

  /** Insert, or replace the same report (a retried activity writes it again). */
  async record(ctx: TenantContext, report: ScanReport): Promise<void> {
    if (report.tenantId !== ctx.tenantId) throw new Error('scan report belongs to a different tenant');
    if (!report.id || !report.targetId || !report.checkId) throw new RangeError('id, targetId and checkId required');
    if (Number.isNaN(Date.parse(report.scannedAt))) throw new RangeError('scannedAt must be an ISO date');
    await this.run(ctx.tenantId, true, (c, legacy) =>
      this.db.withTenant(ctx.tenantId, (sql) => {
        const body = bodyOf(report);
        const enc = c ? { body: null, body_enc: c.sealJson({ ...BODY, rowId: report.id }, body), enc_key_version: c.keyVersion } : { body: JSON.stringify(body), body_enc: null, enc_key_version: null };
        const bodyCol = legacy ? ', body' : '';
        const bodyVal = legacy ? ', $11::jsonb' : '';
        const params: unknown[] = [
          ctx.tenantId, report.id, report.targetId, report.checkId, report.scannedAt, report.revision,
          report.counts.found, report.counts.open, enc.body_enc, enc.enc_key_version,
        ];
        if (legacy) params.push(enc.body);
        else if (!c) throw new KmsDecryptError('scan reports are stored encrypted only: configure a KMS');
        return sql.query(
          `INSERT INTO scan_reports (tenant_id, id, target_id, check_id, scanned_at, revision, found_count, open_count, body_enc, enc_key_version${bodyCol})
           VALUES ($1, $2, $3, $4, $5::timestamptz, $6, $7, $8, $9, $10${bodyVal})
           ON CONFLICT (tenant_id, id) DO UPDATE SET
             target_id = EXCLUDED.target_id, check_id = EXCLUDED.check_id, scanned_at = EXCLUDED.scanned_at, revision = EXCLUDED.revision,
             found_count = EXCLUDED.found_count, open_count = EXCLUDED.open_count, body_enc = EXCLUDED.body_enc,
             enc_key_version = EXCLUDED.enc_key_version${legacy ? ', body = EXCLUDED.body' : ''}`,
          params,
        );
      }),
    );
  }

  /** Newest first, optionally one repository. */
  async list(ctx: TenantContext, q: ScanReportListQuery = {}): Promise<ScanReport[]> {
    const limit = Math.min(MAX_SCAN_REPORT_LIST_LIMIT, Math.max(1, Math.trunc(q.limit ?? DEFAULT_SCAN_REPORT_LIST_LIMIT) || DEFAULT_SCAN_REPORT_LIST_LIMIT));
    if (q.before !== undefined && Number.isNaN(Date.parse(q.before))) throw new RangeError('before must be an ISO date');
    return this.run(ctx.tenantId, false, async (c, legacy) => {
      const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query<Row>(
          `SELECT ${this.cols(legacy)} FROM scan_reports
           WHERE tenant_id = $1 AND ($2::text IS NULL OR target_id = $2) AND ($3::timestamptz IS NULL OR scanned_at < $3::timestamptz)
           ORDER BY scanned_at DESC, id DESC LIMIT $4`,
          [ctx.tenantId, q.targetId ?? null, q.before ?? null, limit],
        ),
      );
      return rows.map((r) => this.decode(c, r));
    });
  }

  /** The newest report of each repository, newest first. */
  async latestPerTarget(ctx: TenantContext): Promise<ScanReport[]> {
    return this.run(ctx.tenantId, false, async (c, legacy) => {
      const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query<Row>(
          `SELECT ${this.cols(legacy)} FROM (
             SELECT DISTINCT ON (target_id) * FROM scan_reports WHERE tenant_id = $1 ORDER BY target_id, scanned_at DESC, id DESC
           ) latest ORDER BY scanned_at DESC, id DESC LIMIT $2`,
          [ctx.tenantId, MAX_SCAN_REPORT_LIST_LIMIT],
        ),
      );
      return rows.map((r) => this.decode(c, r));
    });
  }

  async get(ctx: TenantContext, id: string): Promise<ScanReport | null> {
    return this.run(ctx.tenantId, false, async (c, legacy) => {
      const { rows } = await this.db.withTenant(ctx.tenantId, (sql) => sql.query<Row>(`SELECT ${this.cols(legacy)} FROM scan_reports WHERE tenant_id = $1 AND id = $2`, [ctx.tenantId, id]));
      return rows[0] ? this.decode(c, rows[0]) : null;
    });
  }

  /** Retention: deletes every workspace's reports older than its history days. Returns the number of rows deleted. */
  async prune(now: string): Promise<number> {
    const nowMs = Date.parse(now);
    if (Number.isNaN(nowMs)) throw new RangeError('now must be an ISO date');
    const { rows } = await this.db.admin((sql) => sql.query<{ tenant_id: string }>(`SELECT DISTINCT tenant_id FROM scan_reports ORDER BY tenant_id`));
    let deleted = 0;
    for (const { tenant_id: tenantId } of rows) {
      const d = this.opts.historyDays ? await this.opts.historyDays(tenantId) : DEFAULT_CHECK_HISTORY_DAYS;
      const days = Number.isFinite(d) && d >= 1 ? Math.trunc(d) : DEFAULT_CHECK_HISTORY_DAYS;
      const before = new Date(nowMs - days * 86_400_000).toISOString();
      const res = await this.db.withTenant(tenantId, (sql) =>
        sql.query<{ n: number }>(`WITH d AS (DELETE FROM scan_reports WHERE tenant_id = $1 AND scanned_at < $2::timestamptz RETURNING 1) SELECT count(*)::int AS n FROM d`, [tenantId, before]),
      );
      deleted += Number(res.rows[0]?.n ?? 0);
    }
    return deleted;
  }
}
