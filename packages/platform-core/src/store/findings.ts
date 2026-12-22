import {
  FindingNotFoundError,
  TenantIsolationError,
  assertTransition,
  type Clock,
  type Ecosystem,
  type Finding,
  type FindingRepository,
  type FindingState,
  type TenantContext,
} from '@cvecatcher/contracts';
import type { Db, Sql } from '../runtime/db.js';
import { FieldCipher, resolveFieldCipher, type FieldCipherOption, type TenantFieldCipher } from '../kms/field-cipher.js';
import { encSql, hasColumn, parseJsonColumn, toBytes, type FieldEncryptionTable } from '../kms/field-backfill.js';
import { KmsDecryptError } from '../kms/errors.js';

export const FINDING_STATES: readonly FindingState[] = [
  'NEW', 'NOT_AFFECTED', 'AFFECTED', 'NEEDS_HUMAN', 'FIX_AVAILABLE', 'PR_OPEN', 'AUTO_MERGED', 'AWAITING_REVIEW', 'FIXED',
];

export const DEFAULT_PAGE_SIZE = 100;

/**
 * Index for watchedPackages() and findWatching()/findWatchingPage() (tenant, state, ecosystem, package name).
 * The migrations directory is integrator-owned: this is the exact body of platform_core_0110_findings_watch_index.sql.
 */
export const FINDINGS_WATCH_INDEX_SQL =
  `CREATE INDEX IF NOT EXISTS findings_watch ON findings (tenant_id, state, (body->'asset'->>'ecosystem'), (body->'asset'->>'name'))`;
export const MAX_PAGE_SIZE = 1000;

/** upsert() was asked to change `state`; state changes must go through transition(). */
export class FindingStateChangeError extends Error {
  constructor(readonly findingId: string, readonly from: FindingState, readonly to: FindingState) {
    super(`upsert must not change state (${from} -> ${to}); use transition()`);
    this.name = 'FindingStateChangeError';
  }
}

// FindingNotFoundError now lives in contracts (v0.2); re-exported for existing imports.
export { FindingNotFoundError };

const systemClock: Clock = { now: () => new Date() };

function parseBody(v: unknown): Finding {
  return parseJsonColumn<Finding>(v);
}

function assertState(s: string): asserts s is FindingState {
  if (!(FINDING_STATES as readonly string[]).includes(s)) throw new RangeError(`unknown finding state: ${s}`);
}

// ------------------------------------------------------------------------------------------ field encryption

/** Blind-index purposes (HMAC domain separation). `target.ref` is shared with inventory's targets.ref_hmac. */
export const FINDING_INDEX = {
  package: 'finding.package',
  targetRef: 'target.ref',
  branch: 'finding.remediation-branch',
  prId: 'finding.remediation-id',
} as const;

const BODY = { table: 'findings', column: 'body' } as const;

/** Blind index of an (ecosystem, package name) pair. */
export function packageIndex(c: TenantFieldCipher, ecosystem: string, name: string): Buffer {
  return c.blindIndex(FINDING_INDEX.package, `${ecosystem}\u0000${name}`);
}

/** Columns derived from a finding when its body is stored encrypted. */
function encryptedColumns(c: TenantFieldCipher, f: Finding): Record<string, unknown> {
  return {
    body: null,
    body_enc: c.sealJson({ ...BODY, rowId: f.id }, f),
    enc_key_version: c.keyVersion,
    ecosystem: f.asset.ecosystem ?? null,
    package_hmac: f.asset.ecosystem ? packageIndex(c, f.asset.ecosystem, f.asset.name) : null,
    target_ref_hmac: c.blindIndex(FINDING_INDEX.targetRef, f.targetRef),
    remediation_branch_hmac: f.remediation?.branch !== undefined ? c.blindIndex(FINDING_INDEX.branch, f.remediation.branch) : null,
    remediation_id_hmac: f.remediation ? c.blindIndex(FINDING_INDEX.prId, f.remediation.id) : null,
  };
}

/** Plaintext form (no KMS configured, rollout only). */
function plaintextColumns(f: Finding): Record<string, unknown> {
  return {
    body: JSON.stringify(f), body_enc: null, enc_key_version: null, ecosystem: null, package_hmac: null,
    target_ref_hmac: null, remediation_branch_hmac: null, remediation_id_hmac: null,
  };
}

const ENC_COLUMNS = ['body', 'body_enc', 'enc_key_version', 'ecosystem', 'package_hmac', 'target_ref_hmac', 'remediation_branch_hmac', 'remediation_id_hmac'] as const;

/** Backfill / re-encryption spec of `findings` (kms/field-backfill.ts). */
export const FINDINGS_FIELD_ENCRYPTION: FieldEncryptionTable = {
  table: 'findings',
  plaintextColumn: 'body',
  select: ['id', 'body'],
  pending: 'body IS NOT NULL',
  encrypted: [{ column: 'body_enc', aadColumn: 'body' }],
  keyVersionColumn: 'enc_key_version',
  encrypt: (row, c) => encryptedColumns(c, parseBody(row.body)),
};

/** body_enc is read as base64 text (encSql). */
interface BodyRow { id: string; body: unknown; body_enc: Uint8Array | string | null }

function decode(c: TenantFieldCipher | null, r: BodyRow): Finding {
  if (r.body_enc !== null && r.body_enc !== undefined) {
    if (!c) throw new KmsDecryptError('no usable data key for this tenant');
    return c.openJson<Finding>({ ...BODY, rowId: r.id }, toBytes(r.body_enc));
  }
  return parseBody(r.body);
}

/** Writes the full row (indexed columns are derived from the body, so they can never drift). */
async function writeRow(sql: Sql, c: TenantFieldCipher | null, legacy: boolean, f: Finding, onConflict: string): Promise<{ rows: { state: string }[] }> {
  const enc = c ? encryptedColumns(c, f) : plaintextColumns(f);
  const cols = ENC_COLUMNS.filter((k) => legacy || k !== 'body');
  return sql.query<{ state: string }>(
    `INSERT INTO findings (tenant_id, id, advisory_id, asset_id, target_id, team_id, state, priority_score, priority_tier, created_at, updated_at, ${cols.join(', ')})
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::timestamptz, $11::timestamptz, ${cols.map((k, i) => (k === 'body' ? `$${i + 12}::jsonb` : `$${i + 12}`)).join(', ')})
     ${onConflict}
     RETURNING state`,
    [
      f.tenantId, f.id, f.advisoryId, f.asset.id, f.asset.location.targetId, f.owner.teamId, f.state,
      Math.round(f.priority.score), f.priority.tier, f.createdAt, f.updatedAt, ...cols.map((k) => enc[k]),
    ],
  );
}

/**
 * Postgres FindingRepository. The full Finding is stored in `body` (JSONB); the indexed columns
 * (state, team, priority, ...) are projections of it, written in the same statement.
 * All queries run through db.withTenant(ctx.tenantId) so RLS applies.
 */
export interface PgFindingRepositoryOptions {
  /**
   * WP-119 field encryption. Default: the FieldCipher of the EnvelopeKms constructed on the same Db (so every app that
   * configures a KMS encrypts finding bodies); `null` stores plaintext (rollout / tests without a KMS).
   */
  fieldCipher?: FieldCipherOption;
}

export class PgFindingRepository implements FindingRepository {
  private readonly fieldCipher: FieldCipherOption;

  /** `clock` stamps `updatedAt` on transition() unless the patch supplies one. */
  constructor(private readonly db: Db, private readonly clock: Clock = systemClock, opts: PgFindingRepositoryOptions = {}) {
    this.fieldCipher = opts.fieldCipher;
  }

  /**
   * Resolves the workspace's field cipher (outside any transaction) and whether the plaintext `body` column still
   * exists, then runs `fn`. `write`: create the workspace key if needed. Re-runs `fn` once after a key rotation by
   * another process.
   */
  private async run<T>(tenantId: string, write: boolean, fn: (c: TenantFieldCipher | null, legacy: boolean) => Promise<T>): Promise<T> {
    const legacy = await hasColumn(this.db, 'findings', 'body');
    const cipher: FieldCipher | null = resolveFieldCipher(this.db, this.fieldCipher);
    if (!cipher) {
      if (!legacy) throw new KmsDecryptError('findings are stored encrypted only: configure a KMS');
      return fn(null, legacy);
    }
    return cipher.run(tenantId, write, (c) => fn(c, legacy));
  }

  private bodyCols(legacy: boolean): string {
    return `id, ${legacy ? 'body' : 'NULL::jsonb AS body'}, ${encSql('body_enc')}`;
  }

  async get(ctx: TenantContext, findingId: string): Promise<Finding | null> {
    return this.run(ctx.tenantId, false, async (c, legacy) => {
      const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query<BodyRow>(`SELECT ${this.bodyCols(legacy)} FROM findings WHERE tenant_id = $1 AND id = $2`, [ctx.tenantId, findingId]),
      );
      return rows[0] ? decode(c, rows[0]) : null;
    });
  }

  async upsert(ctx: TenantContext, finding: Finding): Promise<void> {
    if (finding.tenantId !== ctx.tenantId) throw new TenantIsolationError('finding.tenantId does not match the tenant context');
    assertState(finding.state);
    await this.run(ctx.tenantId, true, (c, legacy) => this.db.withTenant(ctx.tenantId, async (sql) => {
      // Only replace when the stored state equals the incoming one; otherwise RETURNING is empty.
      const set = ENC_COLUMNS.filter((k) => legacy || k !== 'body').map((k) => `${k} = EXCLUDED.${k}`).join(', ');
      const { rows } = await writeRow(sql, c, legacy, finding, `ON CONFLICT (tenant_id, id) DO UPDATE SET
         advisory_id = EXCLUDED.advisory_id, asset_id = EXCLUDED.asset_id, target_id = EXCLUDED.target_id,
         team_id = EXCLUDED.team_id, priority_score = EXCLUDED.priority_score, priority_tier = EXCLUDED.priority_tier,
         ${set}, created_at = findings.created_at, updated_at = EXCLUDED.updated_at
         WHERE findings.state = EXCLUDED.state`);
      if (rows.length === 0) {
        const cur = await sql.query<{ state: FindingState }>(`SELECT state FROM findings WHERE tenant_id = $1 AND id = $2`, [ctx.tenantId, finding.id]);
        throw new FindingStateChangeError(finding.id, cur.rows[0]?.state ?? finding.state, finding.state);
      }
    }));
  }

  async transition(ctx: TenantContext, findingId: string, to: FindingState, patch: Partial<Finding> = {}): Promise<Finding> {
    assertState(to);
    const next = await this.run(ctx.tenantId, true, (c, legacy) => this.db.withTenant(ctx.tenantId, async (sql) => {
      const { rows } = await sql.query<BodyRow>(
        `SELECT ${this.bodyCols(legacy)} FROM findings WHERE tenant_id = $1 AND id = $2 FOR UPDATE`,
        [ctx.tenantId, findingId],
      );
      if (!rows[0]) throw new FindingNotFoundError(findingId);
      const cur = decode(c, rows[0]);
      assertTransition(cur.state, to);
      const updated: Finding = {
        ...cur,
        ...structuredClone(patch),
        id: cur.id,
        tenantId: cur.tenantId,
        createdAt: cur.createdAt,
        state: to,
        updatedAt: patch.updatedAt ?? this.clock.now().toISOString(),
      };
      if (to === 'FIXED' && !updated.fixedAt) updated.fixedAt = updated.updatedAt;
      const enc = c ? encryptedColumns(c, updated) : plaintextColumns(updated);
      const cols = ENC_COLUMNS.filter((k) => legacy || k !== 'body');
      await sql.query(
        `UPDATE findings SET advisory_id = $3, asset_id = $4, target_id = $5, team_id = $6, state = $7,
           priority_score = $8, priority_tier = $9, updated_at = $10::timestamptz,
           ${cols.map((k, i) => `${k} = $${i + 11}${k === 'body' ? '::jsonb' : ''}`).join(', ')}
         WHERE tenant_id = $1 AND id = $2`,
        [
          ctx.tenantId, findingId, updated.advisoryId, updated.asset.id, updated.asset.location.targetId, updated.owner.teamId, to,
          Math.round(updated.priority.score), updated.priority.tier, updated.updatedAt, ...cols.map((k) => enc[k]),
        ],
      );
      return updated;
    }));
    ctx.logger.debug('finding.transition', { finding_id: findingId, to });
    return next;
  }

  /**
   * Keyset pagination ordered by finding id. `cursor` is the id of the last item of the previous
   * page (opaque to callers); `cursor: null` in the result means there are no further pages.
   */
  async listByState(
    ctx: TenantContext,
    states: FindingState[],
    opts: { limit?: number; cursor?: string } = {},
  ): Promise<{ items: Finding[]; cursor: string | null }> {
    for (const s of states) assertState(s);
    const limit = Math.min(Math.max(Math.trunc(opts.limit ?? DEFAULT_PAGE_SIZE), 1), MAX_PAGE_SIZE);
    if (states.length === 0) return { items: [], cursor: null };
    return this.run(ctx.tenantId, false, async (c, legacy) => {
      const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query<BodyRow>(
          `SELECT ${this.bodyCols(legacy)} FROM findings
           WHERE tenant_id = $1 AND state = ANY($2::text[]) AND ($3::text IS NULL OR id COLLATE "C" > $3::text COLLATE "C")
           ORDER BY id COLLATE "C" LIMIT $4`,
          [ctx.tenantId, [...states], opts.cursor ?? null, limit + 1],
        ),
      );
      const more = rows.length > limit;
      const items = rows.slice(0, limit).map((r) => decode(c, r));
      return { items, cursor: more ? (items.at(-1)?.id ?? null) : null };
    });
  }

  async findByRemediation(ctx: TenantContext, q: { targetRef: string; branch?: string; prId?: string }): Promise<Finding | null> {
    if (q.branch === undefined && q.prId === undefined) return null;
    return this.run(ctx.tenantId, false, async (c, legacy) => {
      // Encrypted rows: blind indexes. Plaintext rows (rollout): the JSONB body, as before.
      const ref = c ? c.blindIndex(FINDING_INDEX.targetRef, q.targetRef) : null;
      const branch = c && q.branch !== undefined ? c.blindIndex(FINDING_INDEX.branch, q.branch) : null;
      const pr = c && q.prId !== undefined ? c.blindIndex(FINDING_INDEX.prId, q.prId) : null;
      const plain = legacy
        ? `OR (body IS NOT NULL AND body->>'targetRef' = $5 AND body ? 'remediation'
             AND (($6::text IS NOT NULL AND body->'remediation'->>'branch' = $6) OR ($7::text IS NOT NULL AND body->'remediation'->>'id' = $7)))`
        : '';
      const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query<BodyRow>(
          `SELECT ${this.bodyCols(legacy)} FROM findings
            WHERE tenant_id = $1 AND (
              (target_ref_hmac = $2::bytea AND (remediation_branch_hmac = $3::bytea OR remediation_id_hmac = $4::bytea))
              ${plain})
            ORDER BY id LIMIT 1`,
          [ctx.tenantId, ref, branch, pr, ...(legacy ? [q.targetRef, q.branch ?? null, q.prId ?? null] : [])],
        ),
      );
      return rows[0] ? decode(c, rows[0]) : null;
    });
  }

  async findWatching(ctx: TenantContext, q: { ecosystem: Ecosystem; packageName: string }): Promise<Finding[]> {
    return this.run(ctx.tenantId, false, async (c, legacy) => {
      const p = this.packagePredicate(c, legacy, q, 2);
      const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query<BodyRow>(
          `SELECT ${this.bodyCols(legacy)} FROM findings
            WHERE tenant_id = $1 AND state IN ('AFFECTED', 'FIX_AVAILABLE') AND ${p.sql}
            ORDER BY id`,
          [ctx.tenantId, ...p.params],
        ),
      );
      return rows.map((r) => decode(c, r));
    });
  }

  /** (ecosystem, package) match on the blind index (encrypted rows) or the JSONB body (plaintext rows). */
  private packagePredicate(c: TenantFieldCipher | null, legacy: boolean, q: { ecosystem: Ecosystem; packageName: string }, first: number): { sql: string; params: unknown[] } {
    const h = c ? packageIndex(c, q.ecosystem, q.packageName) : null;
    if (!legacy) return { sql: `(ecosystem = $${first} AND package_hmac = $${first + 1}::bytea)`, params: [q.ecosystem, h] };
    return {
      sql: `((ecosystem = $${first} AND package_hmac = $${first + 1}::bytea)
             OR (body IS NOT NULL AND body->'asset'->>'ecosystem' = $${first} AND body->'asset'->>'name' = $${first + 2}))`,
      params: [q.ecosystem, h, q.packageName],
    };
  }

  /**
   * contracts v0.7: distinct (ecosystem, packageName) of AFFECTED findings with their count, for the package-watch
   * daemon (one registry check per package instead of per finding). One grouped query, served by
   * FINDINGS_WATCH_INDEX_SQL; findings without an ecosystem (OS packages, files) are not watched.
   * Sorted like the contracts fake (ecosystem, then package name).
   */
  async watchedPackages(ctx: TenantContext): Promise<{ ecosystem: Ecosystem; packageName: string; findings: number }[]> {
    return this.run(ctx.tenantId, false, async (c, legacy) => {
      const counts = new Map<string, { ecosystem: Ecosystem; packageName: string; findings: number }>();
      const add = (ecosystem: string, packageName: string, n: number) => {
        const k = `${ecosystem}\u0000${packageName}`;
        const cur = counts.get(k);
        if (cur) cur.findings += n;
        else counts.set(k, { ecosystem: ecosystem as Ecosystem, packageName, findings: n });
      };
      await this.db.withTenant(ctx.tenantId, async (sql) => {
        if (legacy) {
          const { rows } = await sql.query<{ ecosystem: string; package_name: string; n: number | string }>(
            `SELECT body->'asset'->>'ecosystem' AS ecosystem, body->'asset'->>'name' AS package_name, count(*) AS n
               FROM findings
              WHERE tenant_id = $1 AND state = 'AFFECTED' AND body IS NOT NULL AND body->'asset'->>'ecosystem' IS NOT NULL
              GROUP BY 1, 2`,
            [ctx.tenantId],
          );
          for (const r of rows) add(r.ecosystem, r.package_name, Number(r.n));
        }
        // Encrypted rows: group on the blind index, then decrypt one body per group for the package name.
        const { rows: groups } = await sql.query<{ n: number | string; sample: string }>(
          `SELECT count(*) AS n, min(id COLLATE "C") AS sample
             FROM findings
            WHERE tenant_id = $1 AND state = 'AFFECTED' AND body_enc IS NOT NULL AND ecosystem IS NOT NULL
            GROUP BY ecosystem, package_hmac`,
          [ctx.tenantId],
        );
        if (!groups.length) return;
        const { rows: samples } = await sql.query<BodyRow>(
          `SELECT id, NULL::jsonb AS body, ${encSql('body_enc')} FROM findings WHERE tenant_id = $1 AND id = ANY($2::text[])`,
          [ctx.tenantId, groups.map((g) => g.sample)],
        );
        const byId = new Map(samples.map((r) => [r.id, decode(c, r)]));
        for (const g of groups) {
          const f = byId.get(g.sample);
          if (f?.asset.ecosystem) add(f.asset.ecosystem, f.asset.name, Number(g.n));
        }
      });
      return [...counts.values()].sort((a, b) => a.ecosystem.localeCompare(b.ecosystem) || a.packageName.localeCompare(b.packageName));
    });
  }

  /**
   * WP-77 (not in the contract yet): keyset-paged findWatching, so a package with thousands of findings is processed in
   * bounded memory. `states` defaults to the findWatching states (AFFECTED, FIX_AVAILABLE). Ordered by id (COLLATE "C");
   * `cursor` is the last id of the previous page, `cursor: null` in the result means no further pages.
   */
  async findWatchingPage(
    ctx: TenantContext,
    q: { ecosystem: Ecosystem; packageName: string; states?: FindingState[] },
    opts: { limit?: number; cursor?: string } = {},
  ): Promise<{ items: Finding[]; cursor: string | null }> {
    const states = q.states ?? ['AFFECTED', 'FIX_AVAILABLE'];
    for (const s of states) assertState(s);
    const limit = Math.min(Math.max(Math.trunc(opts.limit ?? DEFAULT_PAGE_SIZE), 1), MAX_PAGE_SIZE);
    if (states.length === 0) return { items: [], cursor: null };
    return this.run(ctx.tenantId, false, async (c, legacy) => {
      const p = this.packagePredicate(c, legacy, q, 5);
      const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
        sql.query<BodyRow>(
          `SELECT ${this.bodyCols(legacy)} FROM findings
            WHERE tenant_id = $1 AND state = ANY($2::text[])
              AND ($3::text IS NULL OR id COLLATE "C" > $3::text COLLATE "C")
              AND ${p.sql}
            ORDER BY id COLLATE "C" LIMIT $4`,
          [ctx.tenantId, [...states], opts.cursor ?? null, limit + 1, ...p.params],
        ),
      );
      const more = rows.length > limit;
      const items = rows.slice(0, limit).map((r) => decode(c, r));
      return { items, cursor: more ? (items.at(-1)?.id ?? null) : null };
    });
  }

  async countByState(ctx: TenantContext): Promise<Record<FindingState, number>> {
    const out = Object.fromEntries(FINDING_STATES.map((s) => [s, 0])) as Record<FindingState, number>;
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ state: string; n: number | string }>(`SELECT state, count(*) AS n FROM findings WHERE tenant_id = $1 GROUP BY state`, [ctx.tenantId]),
    );
    for (const r of rows) if ((FINDING_STATES as readonly string[]).includes(r.state)) out[r.state as FindingState] = Number(r.n);
    return out;
  }
}
