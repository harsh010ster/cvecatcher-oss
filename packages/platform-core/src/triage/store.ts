import { randomUUID } from 'node:crypto';
import {
  FindingNotFoundError,
  InvalidTransitionError,
  canTransition,
  canonicalJson,
  findingGroupParts,
  sha256Hex,
  type Finding,
  type FindingRepository,
  type FindingState,
  type Suppression,
  type TenantContext,
  type TriageStore,
  type Verdict,
} from '@cvecatcher/contracts';
import type { Db, Sql } from '../runtime/db.js';
import { FieldKeyVersionError, resolveFieldCipher, type FieldCipherOption, type TenantFieldCipher } from '../kms/field-cipher.js';
import { encSql, hasColumn, toBytes, type FieldEncryptionTable } from '../kms/field-backfill.js';
import { KmsDecryptError } from '../kms/errors.js';

export type SuppressionKind = Suppression['kind'];
export type SuppressionJustification = NonNullable<Suppression['justification']>;
export interface Assignee { teamId?: string; userId?: string }

export const SUPPRESSION_KINDS: readonly SuppressionKind[] = ['snooze', 'accepted-risk', 'not-affected'];
export const SUPPRESSION_JUSTIFICATIONS: readonly SuppressionJustification[] = [
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist',
];
export const MAX_REASON_CHARS = 2000;
export const MAX_ID_CHARS = 128;
/** Analyzer key of the verdict a not-affected suppression writes onto the finding. */
export const TRIAGE_ANALYZER = 'triage';

/** Input the store rejects (bad kind, missing justification, `until` in the past, ...). `code` is stable. */
export class TriageValidationError extends Error {
  constructor(readonly code: 'invalid_kind' | 'invalid_until' | 'invalid_justification' | 'invalid_reason' | 'invalid_actor' | 'invalid_assignee', message: string) {
    super(message);
    this.name = 'TriageValidationError';
  }
}

/**
 * What a decision is keyed on: the same advisory in the same package VERSION of the same target
 * (contracts findingGroupParts). Manifest path and owning team are deliberately not part of it, so the decision covers
 * every manifest and file of the repo holding that version, and a rescan that recreates the finding (re-routed team)
 * keeps it. A new version is a new question: a decision on yaml@1.0 does not hide the advisory on yaml@2.0.
 * Rows written before platform_core_1010 have no version yet; resolveLegacyVersions() fills it in on first use.
 */
export interface TriageKey { advisoryId: string; packageKey: string; version: string; targetId: string }

export function triageKey(f: Finding): TriageKey {
  return findingGroupParts(f);
}

const keyString = (k: TriageKey) => `${k.advisoryId}\u0000${k.packageKey}\u0000${k.version}\u0000${k.targetId}`;

/**
 * Assignments stay keyed on advisory, package and target (no version): who owns the work on an advisory in a package
 * does not change when the version moves.
 */
interface AssignmentKey { advisoryId: string; packageKey: string; targetId: string }
const assignmentKeyString = (k: AssignmentKey) => `${k.advisoryId}\u0000${k.packageKey}\u0000${k.targetId}`;

/** One entry of a finding's triage history (oldest first). `by` is a user / personal_refs id, never a name. */
export type TriageEvent =
  | { id: string; type: 'suppressed'; at: string; by: string; findingId: string; suppression: Suppression }
  | { id: string; type: 'unsuppressed'; at: string; by: string; kind: SuppressionKind }
  | { id: string; type: 'expired'; at: string; kind: SuppressionKind }
  | { id: string; type: 'assigned'; at: string; by: string; findingId: string; assignee: Assignee };

export interface Assignment { assignee: Assignee; by: string; at: string }

interface SuppressionRow {
  id: string;
  seq: number | string;
  finding_id: string;
  advisory_id: string;
  package_key: string;
  /** NULL only on rows written before platform_core_1010 and not resolved yet; '' = the version could not be derived. */
  package_version: string | null;
  target_id: string;
  kind: SuppressionKind;
  until: unknown;
  justification: SuppressionJustification | null;
  /** Plaintext reason (rows written without a KMS, before the backfill); NULL once encrypted. */
  reason: string | null;
  /** Reason encrypted with the workspace key (AAD finding_suppressions|reason|id). */
  reason_enc: Uint8Array | string | null;
  created_by: string;
  created_at: unknown;
  ended_at: unknown;
  ended_by: string | null;
  ended_reason: 'unsuppressed' | 'replaced' | null;
}

interface AssignmentRow {
  id: string;
  seq: number | string;
  finding_id: string;
  advisory_id: string;
  package_key: string;
  target_id: string;
  team_id: string | null;
  user_id: string | null;
  assigned_by: string;
  assigned_at: unknown;
}

function iso(v: unknown): string {
  return (v instanceof Date ? v : new Date(String(v))).toISOString();
}
function isoOrUndef(v: unknown): string | undefined {
  return v === null || v === undefined ? undefined : iso(v);
}

const REASON = { table: 'finding_suppressions', column: 'reason' } as const;

function reasonOf(r: SuppressionRow, c: TenantFieldCipher | null): string {
  if (r.reason_enc !== null && r.reason_enc !== undefined) {
    if (!c) throw new KmsDecryptError('no usable data key for this tenant');
    return c.openText({ ...REASON, rowId: r.id }, toBytes(r.reason_enc));
  }
  return r.reason ?? '';
}

/** Backfill / re-encryption spec of `finding_suppressions` (kms/field-backfill.ts). */
export const SUPPRESSIONS_FIELD_ENCRYPTION: FieldEncryptionTable = {
  table: 'finding_suppressions',
  plaintextColumn: 'reason',
  select: ['id', 'reason'],
  pending: 'reason IS NOT NULL',
  encrypted: [{ column: 'reason_enc', aadColumn: 'reason' }],
  keyVersionColumn: 'enc_key_version',
  encrypt: (row, c) => ({ reason: null, reason_enc: c.seal({ ...REASON, rowId: String(row.id) }, String(row.reason)), enc_key_version: c.keyVersion }),
};

function rowToSuppression(r: SuppressionRow, c: TenantFieldCipher | null): Suppression {
  const until = isoOrUndef(r.until);
  return {
    kind: r.kind,
    ...(until ? { until } : {}),
    ...(r.justification ? { justification: r.justification } : {}),
    reason: reasonOf(r, c),
    by: r.created_by,
    at: iso(r.created_at),
  };
}

/** A suppression counts at `now` unless it is time-boxed (snooze, accepted risk) and its date has passed. */
export function isActive(s: Pick<Suppression, 'kind' | 'until'>, now: string): boolean {
  if (s.kind === 'not-affected') return true;
  return s.until !== undefined && Date.parse(s.until) > Date.parse(now);
}

function validTimestamp(v: unknown): v is string {
  return typeof v === 'string' && !Number.isNaN(Date.parse(v));
}

/** Throws TriageValidationError unless `s` is a well-formed decision taken at `s.at`. */
export function validateSuppression(s: Suppression): void {
  if (!SUPPRESSION_KINDS.includes(s.kind)) throw new TriageValidationError('invalid_kind', `kind must be one of ${SUPPRESSION_KINDS.join(', ')}`);
  if (typeof s.reason !== 'string' || !s.reason.trim() || s.reason.length > MAX_REASON_CHARS) {
    throw new TriageValidationError('invalid_reason', `reason must be a non-empty string of at most ${MAX_REASON_CHARS} characters`);
  }
  if (typeof s.by !== 'string' || !s.by || s.by.length > MAX_ID_CHARS) throw new TriageValidationError('invalid_actor', 'by must be a user id');
  if (!validTimestamp(s.at)) throw new TriageValidationError('invalid_until', 'at must be an ISO-8601 timestamp');
  if (s.kind === 'not-affected') {
    if (!s.justification || !SUPPRESSION_JUSTIFICATIONS.includes(s.justification)) {
      throw new TriageValidationError('invalid_justification', `not-affected needs a justification: one of ${SUPPRESSION_JUSTIFICATIONS.join(', ')}`);
    }
    if (s.until !== undefined) throw new TriageValidationError('invalid_until', 'not-affected does not take until');
    return;
  }
  if (s.justification !== undefined) throw new TriageValidationError('invalid_justification', 'justification only applies to not-affected');
  if (!validTimestamp(s.until)) throw new TriageValidationError('invalid_until', `${s.kind} needs until (an ISO-8601 timestamp)`);
  if (Date.parse(s.until) <= Date.parse(s.at)) throw new TriageValidationError('invalid_until', 'until must be in the future');
}

function validateAssignee(a: Assignee): void {
  for (const [k, v] of Object.entries(a)) {
    if (k !== 'teamId' && k !== 'userId') throw new TriageValidationError('invalid_assignee', `unknown assignee field ${k}`);
    if (v !== undefined && (typeof v !== 'string' || !v || v.length > MAX_ID_CHARS)) throw new TriageValidationError('invalid_assignee', `${k} must be a non-empty id`);
  }
}

/** The human verdict a not-affected suppression writes, so the OpenVEX/CycloneDX builders carry the justification. */
export function notAffectedVerdict(f: Finding, s: Suppression): Verdict {
  return {
    verdict: 'not_affected',
    ...(s.justification ? { justification: s.justification } : {}),
    confidence: 1,
    // No evidence entry: the free-text reason must not end up in an impact_statement published to VEX consumers.
    evidence: [],
    source: 'human',
    analyzer: TRIAGE_ANALYZER,
    inputHash: sha256Hex(canonicalJson({ finding: f.id, kind: s.kind, justification: s.justification ?? null, at: s.at })),
    actorRef: s.by,
  };
}

function suppressionCols(legacy: boolean, prefix = ''): string {
  const p = (c: string) => `${prefix}${c}`;
  return [
    ...['id', 'seq', 'finding_id', 'advisory_id', 'package_key', 'package_version', 'target_id', 'kind', 'until', 'justification'].map(p),
    legacy ? p('reason') : 'NULL::text AS reason',
    encSql(p('reason_enc')),
    ...['created_by', 'created_at', 'ended_at', 'ended_by', 'ended_reason'].map(p),
  ].join(', ');
}

/**
 * Postgres TriageStore (contracts v0.8) plus history, assignments and rescan reconciliation.
 *
 * - Decisions live in finding_suppressions / finding_assignments (migrations platform_core_0700_triage.sql and
 *   platform_core_1010_triage_version.sql), keyed on triageKey(); every query runs in db.withTenant (RLS).
 * - State changes go through the injected FindingRepository's transition(), so TRANSITIONS applies:
 *   not-affected moves the finding to NOT_AFFECTED (with a human verdict carrying the VEX justification);
 *   ending a not-affected decision re-opens it (NOT_AFFECTED -> NEW).
 * - The store does not read the findings table directly, so it works with any FindingRepository.
 */
export class PgTriageStore implements TriageStore {
  /**
   * `fieldCipher`: default is the FieldCipher of the EnvelopeKms constructed on the same Db, so suppression
   * reasons are encrypted wherever a KMS is configured; `null` stores plaintext.
   */
  constructor(private readonly db: Db, private readonly findings: FindingRepository, private readonly opts: { fieldCipher?: FieldCipherOption } = {}) {}

  /** Tenants whose pre-1010 rows (package_version NULL) are all resolved; new rows always carry a version. */
  private readonly legacyResolved = new Set<string>();

  /**
   * platform_core_1010 filled package_version from plaintext finding bodies; rows whose finding is stored encrypted
   * are resolved here, once per tenant and process: the version of the finding the decision was made on (read through
   * the FindingRepository, which decrypts). A finding that no longer exists (pruned) gives '': the row stays as
   * history but covers no version, since nobody can say which version it was about.
   * An open legacy row that would clash with an open decision already taken on the same version is ended as replaced.
   */
  async resolveLegacyVersions(ctx: TenantContext): Promise<number> {
    if (this.legacyResolved.has(ctx.tenantId)) return 0;
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ id: string; finding_id: string; advisory_id: string; package_key: string; target_id: string; ended_at: unknown; created_by: string }>(
        `SELECT id, finding_id, advisory_id, package_key, target_id, ended_at, created_by FROM finding_suppressions
          WHERE tenant_id = $1 AND package_version IS NULL ORDER BY seq`,
        [ctx.tenantId],
      ),
    );
    if (rows.length) {
      const versions = new Map<string, string>();
      for (const fid of new Set(rows.map((r) => r.finding_id))) versions.set(fid, (await this.findings.get(ctx, fid))?.asset?.version ?? '');
      await this.db.withTenant(ctx.tenantId, async (sql) => {
        for (const r of rows) {
          const v = versions.get(r.finding_id) ?? '';
          if (r.ended_at === null || r.ended_at === undefined) {
            const clash = await sql.query<{ created_at: unknown }>(
              `SELECT created_at FROM finding_suppressions WHERE tenant_id = $1 AND advisory_id = $2 AND package_key = $3 AND target_id = $4
                 AND package_version = $5 AND ended_at IS NULL`,
              [ctx.tenantId, r.advisory_id, r.package_key, r.target_id, v],
            );
            if (clash.rows[0]) {
              await sql.query(
                `UPDATE finding_suppressions SET package_version = $3, ended_at = $4::timestamptz, ended_by = $5, ended_reason = 'replaced'
                  WHERE tenant_id = $1 AND id = $2 AND package_version IS NULL`,
                [ctx.tenantId, r.id, v, iso(clash.rows[0].created_at), r.created_by],
              );
              continue;
            }
          }
          await sql.query(`UPDATE finding_suppressions SET package_version = $3 WHERE tenant_id = $1 AND id = $2 AND package_version IS NULL`, [ctx.tenantId, r.id, v]);
        }
      });
      ctx.logger.info('triage.legacy_versions_resolved', { rows: rows.length, unknown: rows.filter((r) => !versions.get(r.finding_id)).length });
    }
    this.legacyResolved.add(ctx.tenantId);
    return rows.length;
  }

  /** Field cipher (resolved outside any transaction) and whether the plaintext `reason` column still exists. */
  private async cipher(tenantId: string, write: boolean): Promise<{ c: TenantFieldCipher | null; legacy: boolean }> {
    const legacy = await hasColumn(this.db, 'finding_suppressions', 'reason');
    const fc = resolveFieldCipher(this.db, this.opts.fieldCipher);
    if (!fc) {
      if (!legacy) throw new KmsDecryptError('suppression reasons are stored encrypted only: configure a KMS');
      return { c: null, legacy };
    }
    // Readers that meet a key version rotated in by another process reload once (decodeAll).
    return { c: await fc.forTenant(tenantId, { create: write }), legacy };
  }

  private async finding(ctx: TenantContext, findingId: string): Promise<Finding> {
    const f = await this.findings.get(ctx, findingId);
    if (!f) throw new FindingNotFoundError(findingId);
    return f;
  }

  private async openRow(sql: Sql, ctx: TenantContext, k: TriageKey, legacy: boolean): Promise<SuppressionRow | undefined> {
    const { rows } = await sql.query<SuppressionRow>(
      `SELECT ${suppressionCols(legacy)} FROM finding_suppressions
        WHERE tenant_id = $1 AND advisory_id = $2 AND package_key = $3 AND target_id = $4 AND package_version = $5 AND ended_at IS NULL FOR UPDATE`,
      [ctx.tenantId, k.advisoryId, k.packageKey, k.targetId, k.version],
    );
    return rows[0];
  }

  /**
   * Records `s` for the finding (replacing an open decision on the same key) and applies its state effect.
   * The same decision already open on the key (same kind, date, justification and reason: e.g. the second finding of a
   * Findings-list row, which groups the files of one package version) writes no new row; only its state effect applies.
   * Throws FindingNotFoundError, TriageValidationError, or InvalidTransitionError (not-affected from PR_OPEN,
   * AUTO_MERGED or FIXED) before anything is written.
   */
  async suppress(ctx: TenantContext, findingId: string, s: Suppression): Promise<void> {
    validateSuppression(s);
    const f = await this.finding(ctx, findingId);
    if (s.kind === 'not-affected' && f.state !== 'NOT_AFFECTED' && !canTransition(f.state, 'NOT_AFFECTED')) {
      throw new InvalidTransitionError(f.state, 'NOT_AFFECTED');
    }
    const k = triageKey(f);
    await this.resolveLegacyVersions(ctx);
    const id = randomUUID();
    const { c, legacy } = await this.cipher(ctx.tenantId, true);
    const current = await this.db.withTenant(ctx.tenantId, (sql) => this.openRow(sql, ctx, k, legacy));
    if (current && sameDecision((await this.decodeAll(ctx.tenantId, [current], c))[0]!, s)) {
      if (s.kind === 'not-affected') await this.markNotAffected(ctx, f, s);
      ctx.logger.info('triage.suppressed', { finding_id: f.id, kind: s.kind, replaced: null, shared: true });
      return;
    }
    const reason = c
      ? { plain: null, enc: c.seal({ ...REASON, rowId: id }, s.reason), version: c.keyVersion }
      : { plain: s.reason, enc: null, version: null };
    const prev = await this.db.withTenant(ctx.tenantId, async (sql) => {
      const open = await this.openRow(sql, ctx, k, legacy);
      if (open) {
        await sql.query(
          `UPDATE finding_suppressions SET ended_at = $3::timestamptz, ended_by = $4, ended_reason = 'replaced' WHERE tenant_id = $1 AND id = $2`,
          [ctx.tenantId, open.id, s.at, s.by],
        );
      }
      await sql.query(
        `INSERT INTO finding_suppressions (tenant_id, id, finding_id, advisory_id, package_key, package_version, target_id, kind, until, justification, created_by, created_at, reason_enc, enc_key_version${legacy ? ', reason' : ''})
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::timestamptz, $10, $11, $12::timestamptz, $13, $14${legacy ? ', $15' : ''})`,
        [ctx.tenantId, id, f.id, k.advisoryId, k.packageKey, k.version, k.targetId, s.kind, s.until ?? null, s.justification ?? null, s.by, s.at,
          reason.enc, reason.version, ...(legacy ? [reason.plain] : [])],
      );
      return open;
    });
    try {
      if (s.kind === 'not-affected') await this.markNotAffected(ctx, f, s);
      else if (prev?.kind === 'not-affected') await this.reopen(ctx, f);
    } catch (e) {
      // Undo the row so a failed state change never leaves a decision the finding does not reflect.
      await this.db.withTenant(ctx.tenantId, async (sql) => {
        await sql.query(`DELETE FROM finding_suppressions WHERE tenant_id = $1 AND id = $2`, [ctx.tenantId, id]);
        if (prev) {
          await sql.query(`UPDATE finding_suppressions SET ended_at = NULL, ended_by = NULL, ended_reason = NULL WHERE tenant_id = $1 AND id = $2`, [ctx.tenantId, prev.id]);
        }
      });
      throw e;
    }
    ctx.logger.info('triage.suppressed', { finding_id: f.id, kind: s.kind, replaced: prev?.kind ?? null });
  }

  /** Ends the open decision on the finding's key (no-op if there is none); a not-affected finding re-opens to NEW. */
  async unsuppress(ctx: TenantContext, findingId: string, by: string, at: string): Promise<void> {
    if (typeof by !== 'string' || !by || by.length > MAX_ID_CHARS) throw new TriageValidationError('invalid_actor', 'by must be a user id');
    const f = await this.finding(ctx, findingId);
    const k = triageKey(f);
    await this.resolveLegacyVersions(ctx);
    const { legacy } = await this.cipher(ctx.tenantId, false);
    const ended = await this.db.withTenant(ctx.tenantId, async (sql) => {
      const open = await this.openRow(sql, ctx, k, legacy);
      if (!open) return undefined;
      await sql.query(
        `UPDATE finding_suppressions SET ended_at = $3::timestamptz, ended_by = $4, ended_reason = 'unsuppressed' WHERE tenant_id = $1 AND id = $2`,
        [ctx.tenantId, open.id, at, by],
      );
      return open;
    });
    if (!ended) {
      // The key's decision was already ended through another finding of the same version (another file): a finding
      // still closed by it re-opens too.
      if (f.state === 'NOT_AFFECTED' && f.verdict?.analyzer === TRIAGE_ANALYZER) {
        await this.reopen(ctx, f);
        ctx.logger.info('triage.unsuppressed', { finding_id: f.id, kind: 'not-affected', shared: true });
      }
      return;
    }
    if (ended.kind === 'not-affected') await this.reopen(ctx, f);
    ctx.logger.info('triage.unsuppressed', { finding_id: f.id, kind: ended.kind });
  }

  async assign(ctx: TenantContext, findingId: string, assignee: Assignee, by: string, at: string): Promise<void> {
    validateAssignee(assignee);
    if (typeof by !== 'string' || !by || by.length > MAX_ID_CHARS) throw new TriageValidationError('invalid_actor', 'by must be a user id');
    const f = await this.finding(ctx, findingId);
    const k = triageKey(f);
    await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query(
        `INSERT INTO finding_assignments (tenant_id, id, finding_id, advisory_id, package_key, target_id, team_id, user_id, assigned_by, assigned_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::timestamptz)`,
        [ctx.tenantId, randomUUID(), f.id, k.advisoryId, k.packageKey, k.targetId, assignee.teamId ?? null, assignee.userId ?? null, by, at],
      ),
    );
    ctx.logger.info('triage.assigned', { finding_id: f.id, team: assignee.teamId ?? null, user: assignee.userId ? 'set' : null });
  }

  /** Contract read: active suppressions by finding id. Unknown ids are skipped. Prefer suppressionsFor() when you hold the findings. */
  async suppressions(ctx: TenantContext, findingIds: string[], now: string): Promise<Map<string, Suppression>> {
    const found: Finding[] = [];
    for (const id of new Set(findingIds)) {
      const f = await this.findings.get(ctx, id);
      if (f) found.push(f);
    }
    return this.suppressionsFor(ctx, found, now);
  }

  /** Active suppressions for findings already loaded (one query, no finding reads). Keyed by finding id. */
  async suppressionsFor(ctx: TenantContext, findings: readonly Finding[], now: string): Promise<Map<string, Suppression>> {
    if (findings.length) await this.resolveLegacyVersions(ctx);
    const { c, legacy } = await this.cipher(ctx.tenantId, false);
    const rows = await this.openRows(ctx, findings, legacy);
    const opened = await this.decodeAll(ctx.tenantId, rows, c);
    const byKey = new Map(rows.map((r, i) => [keyString({ advisoryId: r.advisory_id, packageKey: r.package_key, version: r.package_version ?? '', targetId: r.target_id }), opened[i]!]));
    const out = new Map<string, Suppression>();
    for (const f of findings) {
      const s = byKey.get(keyString(triageKey(f)));
      if (s && isActive(s, now)) out.set(f.id, s);
    }
    return out;
  }

  /** Current assignment per finding id (absent = never assigned or explicitly unassigned). */
  async assignmentsFor(ctx: TenantContext, findings: readonly Finding[]): Promise<Map<string, Assignment>> {
    const keys = uniqueAssignmentKeys(findings);
    if (keys.length === 0) return new Map();
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<AssignmentRow>(
        `SELECT DISTINCT ON (a.advisory_id, a.package_key, a.target_id) a.*
           FROM finding_assignments a
           JOIN unnest($2::text[], $3::text[], $4::text[]) AS k(advisory_id, package_key, target_id)
             ON a.advisory_id = k.advisory_id AND a.package_key = k.package_key AND a.target_id = k.target_id
          WHERE a.tenant_id = $1
          ORDER BY a.advisory_id, a.package_key, a.target_id, a.assigned_at DESC, a.seq DESC`,
        [ctx.tenantId, keys.map((k) => k.advisoryId), keys.map((k) => k.packageKey), keys.map((k) => k.targetId)],
      ),
    );
    const byKey = new Map(rows.map((r) => [assignmentKeyString({ advisoryId: r.advisory_id, packageKey: r.package_key, targetId: r.target_id }), r]));
    const out = new Map<string, Assignment>();
    for (const f of findings) {
      const r = byKey.get(assignmentKeyString(triageKey(f)));
      if (!r || (r.team_id === null && r.user_id === null)) continue;
      out.set(f.id, { assignee: assigneeOf(r), by: r.assigned_by, at: iso(r.assigned_at) });
    }
    return out;
  }

  /**
   * Triage history of the finding's key, oldest first: decisions made on any finding of the same package version in
   * the repo (another manifest, an earlier incarnation before a rescan recreated it) are included; assignments are
   * listed for every version (they are not version-bound). Time-boxed decisions whose date passed before `now` get a synthetic `expired` event.
   */
  async history(ctx: TenantContext, findingId: string, now: string): Promise<TriageEvent[]> {
    const k = triageKey(await this.finding(ctx, findingId));
    await this.resolveLegacyVersions(ctx);
    const params = [ctx.tenantId, k.advisoryId, k.packageKey, k.targetId];
    const where = `tenant_id = $1 AND advisory_id = $2 AND package_key = $3 AND target_id = $4`;
    const { c, legacy } = await this.cipher(ctx.tenantId, false);
    const [sup, asg] = await this.db.withTenant(ctx.tenantId, async (sql) => [
      (await sql.query<SuppressionRow>(`SELECT ${suppressionCols(legacy)} FROM finding_suppressions WHERE ${where} AND package_version = $5`, [...params, k.version])).rows,
      (await sql.query<AssignmentRow>(`SELECT * FROM finding_assignments WHERE ${where}`, params)).rows,
    ] as const);
    const events: TriageEvent[] = [];
    const seqOf = new Map<string, number>();
    const opened = await this.decodeAll(ctx.tenantId, sup, c);
    for (const [i, r] of sup.entries()) {
      for (const suffix of ['created', 'expired', 'ended']) seqOf.set(`${r.id}:${suffix}`, Number(r.seq));
      const s = opened[i]!;
      events.push({ id: `${r.id}:created`, type: 'suppressed', at: s.at, by: s.by, findingId: r.finding_id, suppression: s });
      const endedAt = isoOrUndef(r.ended_at);
      if (s.until && Date.parse(s.until) <= Date.parse(now) && (!endedAt || Date.parse(s.until) < Date.parse(endedAt))) {
        events.push({ id: `${r.id}:expired`, type: 'expired', at: s.until, kind: s.kind });
      }
      if (endedAt && r.ended_reason === 'unsuppressed') events.push({ id: `${r.id}:ended`, type: 'unsuppressed', at: endedAt, by: r.ended_by ?? '', kind: s.kind });
    }
    for (const r of asg) seqOf.set(r.id, Number(r.seq));
    for (const r of asg) events.push({ id: r.id, type: 'assigned', at: iso(r.assigned_at), by: r.assigned_by, findingId: r.finding_id, assignee: assigneeOf(r) });
    const order = { expired: 0, suppressed: 1, assigned: 2, unsuppressed: 3 } as const;
    return events.sort((a, b) =>
      Date.parse(a.at) - Date.parse(b.at) || order[a.type] - order[b.type] || (seqOf.get(a.id) ?? 0) - (seqOf.get(b.id) ?? 0) || a.id.localeCompare(b.id));
  }

  /**
   * Re-applies open not-affected decisions to findings a rescan recreated or re-opened (state is not NOT_AFFECTED but
   * the key carries a not-affected decision). Call it after ingest with the new/re-opened findings. Returns the ids moved.
   */
  async reconcile(ctx: TenantContext, findings: readonly Finding[], now: string): Promise<string[]> {
    const active = await this.suppressionsFor(ctx, findings, now);
    const moved: string[] = [];
    for (const f of findings) {
      const s = active.get(f.id);
      if (s?.kind !== 'not-affected') continue;
      // Re-read: the caller's copy may be stale (e.g. a list read before an earlier decision applied).
      const cur = await this.findings.get(ctx, f.id);
      if (!cur || cur.state === 'NOT_AFFECTED' || !canTransition(cur.state, 'NOT_AFFECTED')) continue;
      await this.findings.transition(ctx, f.id, 'NOT_AFFECTED', { verdict: notAffectedVerdict(cur, s), updatedAt: now });
      moved.push(f.id);
    }
    if (moved.length) ctx.logger.info('triage.reconciled', { findings: moved.length });
    return moved;
  }

  /** Decodes rows (outside any transaction); reloads the workspace keys once if a row names an unknown key version. */
  private async decodeAll(tenantId: string, rows: readonly SuppressionRow[], c: TenantFieldCipher | null): Promise<Suppression[]> {
    try {
      return rows.map((r) => rowToSuppression(r, c));
    } catch (e) {
      const fc = resolveFieldCipher(this.db, this.opts.fieldCipher);
      if (!fc || !(e instanceof FieldKeyVersionError)) throw e;
      await fc.refresh(tenantId);
      const fresh = await fc.forTenant(tenantId, { create: false });
      return rows.map((r) => rowToSuppression(r, fresh));
    }
  }

  private async openRows(ctx: TenantContext, findings: readonly Finding[], legacy: boolean): Promise<SuppressionRow[]> {
    const keys = uniqueKeys(findings);
    if (keys.length === 0) return [];
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<SuppressionRow>(
        `SELECT ${suppressionCols(legacy, 's.')}
           FROM finding_suppressions s
           JOIN unnest($2::text[], $3::text[], $4::text[], $5::text[]) AS k(advisory_id, package_key, target_id, package_version)
             ON s.advisory_id = k.advisory_id AND s.package_key = k.package_key AND s.target_id = k.target_id AND s.package_version = k.package_version
          WHERE s.tenant_id = $1 AND s.ended_at IS NULL`,
        [ctx.tenantId, keys.map((k) => k.advisoryId), keys.map((k) => k.packageKey), keys.map((k) => k.targetId), keys.map((k) => k.version)],
      ),
    );
    return rows;
  }

  private async markNotAffected(ctx: TenantContext, f: Finding, s: Suppression): Promise<void> {
    const verdict = notAffectedVerdict(f, s);
    if (f.state === 'NOT_AFFECTED') {
      // Already closed (e.g. an analyzer verdict): record the human decision and its justification on the finding.
      const cur = await this.finding(ctx, f.id);
      await this.findings.upsert(ctx, { ...cur, verdict, updatedAt: s.at });
      return;
    }
    await this.findings.transition(ctx, f.id, 'NOT_AFFECTED', { verdict, updatedAt: s.at });
  }

  /** NOT_AFFECTED -> NEW (per TRANSITIONS), dropping the triage verdict; other states are left alone. */
  private async reopen(ctx: TenantContext, f: Finding): Promise<void> {
    const cur = await this.finding(ctx, f.id);
    if (cur.state !== 'NOT_AFFECTED') return;
    const to: FindingState = 'NEW';
    const patch: Partial<Finding> = cur.verdict?.analyzer === TRIAGE_ANALYZER ? { verdict: undefined } : {};
    await this.findings.transition(ctx, f.id, to, patch);
  }
}

function assigneeOf(r: AssignmentRow): Assignee {
  return { ...(r.team_id ? { teamId: r.team_id } : {}), ...(r.user_id ? { userId: r.user_id } : {}) };
}

/** Same kind, date, justification and reason: re-applying it to another finding of the key changes nothing. */
function sameDecision(a: Suppression, b: Suppression): boolean {
  const day = (v: string | undefined) => (v === undefined ? null : Date.parse(v));
  return a.kind === b.kind && day(a.until) === day(b.until) && (a.justification ?? null) === (b.justification ?? null) && a.reason === b.reason;
}

function uniqueAssignmentKeys(findings: readonly Finding[]): AssignmentKey[] {
  const m = new Map<string, AssignmentKey>();
  for (const f of findings) {
    const { advisoryId, packageKey, targetId } = triageKey(f);
    const k = { advisoryId, packageKey, targetId };
    m.set(assignmentKeyString(k), k);
  }
  return [...m.values()];
}

function uniqueKeys(findings: readonly Finding[]): TriageKey[] {
  const m = new Map<string, TriageKey>();
  for (const f of findings) {
    const k = triageKey(f);
    m.set(keyString(k), k);
  }
  return [...m.values()];
}
