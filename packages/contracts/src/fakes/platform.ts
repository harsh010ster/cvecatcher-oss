import type {
  AuditEvent, AuditEventInput, Ecosystem, Entitlement, Finding, FindingState, MessageRef, NotifierKey,
  PersonalRef, PersonalRefProvider, Product, Tenant, TenantId,
} from '../domain.js';
import type {
  AuditLog, Clock, EntitlementService, FindingRepository, Kms, LogScrubber, Logger,
  NotificationRefRepository, PersonalRefStore, SecretStore, TenantContext, TenantRepository, Meter, UsageRecord,
} from '../interfaces.js';
import { assertTransition } from '../state.js';
import { sha256Hex } from '../ids.js';
import { FindingNotFoundError, TenantIsolationError } from '../errors.js';

export class RecordingLogger implements Logger {
  readonly lines: { level: string; msg: string; fields: Record<string, unknown> }[];
  constructor(private readonly base: Record<string, unknown> = {}, lines?: RecordingLogger['lines']) {
    this.lines = lines ?? [];
  }
  private log(level: string, msg: string, fields?: Record<string, unknown>) {
    this.lines.push({ level, msg, fields: { ...this.base, ...fields } });
  }
  debug(m: string, f?: Record<string, unknown>) { this.log('debug', m, f); }
  info(m: string, f?: Record<string, unknown>) { this.log('info', m, f); }
  warn(m: string, f?: Record<string, unknown>) { this.log('warn', m, f); }
  error(m: string, f?: Record<string, unknown>) { this.log('error', m, f); }
  child(fields: Record<string, unknown>): Logger { return new RecordingLogger({ ...this.base, ...fields }, this.lines); }
}

export function fixedClock(iso = '2026-01-01T00:00:00.000Z'): Clock & { set(iso: string): void } {
  let now = new Date(iso);
  return { now: () => new Date(now), set: (v: string) => { now = new Date(v); } };
}

export function tenantContext(tenantId: TenantId = 't-acme', region: 'eu' | 'us' = 'eu'): TenantContext {
  return { tenantId, region, logger: new RecordingLogger({ tenant_id: tenantId }) };
}

export class InMemoryTenantRepository implements TenantRepository {
  private readonly data = new Map<string, Tenant>();
  async get(id: TenantId) { return this.data.get(id) ?? null; }
  async upsert(t: Tenant) { this.data.set(t.id, structuredClone(t)); }
  async list() { return [...this.data.values()]; }
}

export class InMemoryEntitlementService implements EntitlementService {
  private readonly data = new Map<string, Entitlement[]>();
  async has(tenantId: TenantId, product: Product, at: string) {
    const e = (this.data.get(tenantId) ?? []).find((x) => x.product === product);
    return !!e && (!e.expiresAt || e.expiresAt > at);
  }
  async list(tenantId: TenantId) { return [...(this.data.get(tenantId) ?? [])]; }
  async grant(tenantId: TenantId, ent: Entitlement) {
    const list = (this.data.get(tenantId) ?? []).filter((x) => x.product !== ent.product);
    this.data.set(tenantId, [...list, ent]);
  }
  async revoke(tenantId: TenantId, product: Product) {
    this.data.set(tenantId, (this.data.get(tenantId) ?? []).filter((x) => x.product !== product));
  }
}

/** NOT cryptography. Encodes tenant + aad so conformance can check binding semantics. */
export class FakeKms implements Kms {
  async encrypt(tenantId: TenantId, plaintext: Uint8Array, aad: string) {
    const env = JSON.stringify({ t: tenantId, a: aad, p: Buffer.from(plaintext).toString('base64') });
    return new Uint8Array(Buffer.from(Buffer.from(env).toString('base64')));
  }
  async decrypt(tenantId: TenantId, ciphertext: Uint8Array, aad: string) {
    const env = JSON.parse(Buffer.from(Buffer.from(ciphertext).toString(), 'base64').toString()) as { t: string; a: string; p: string };
    if (env.t !== tenantId) throw new TenantIsolationError('ciphertext belongs to another tenant');
    if (env.a !== aad) throw new Error('aad mismatch');
    return new Uint8Array(Buffer.from(env.p, 'base64'));
  }
}

export class InMemorySecretStore implements SecretStore {
  private readonly data = new Map<string, string>();
  async get(t: TenantId, n: string) { return this.data.get(`${t}\0${n}`) ?? null; }
  async put(t: TenantId, n: string, v: string) { this.data.set(`${t}\0${n}`, v); }
}

/** Reference scrubbing rules; the real scrubber must be at least this strict. */
export class BasicLogScrubber implements LogScrubber {
  static readonly BLOCKED_KEYS = /^(password|secret|token|authorization|api[_-]?key|cookie|code|snippet|content|email)$/i;
  static readonly PATTERNS: [RegExp, string][] = [
    [/AKIA[0-9A-Z]{16}/g, '[REDACTED:aws-key]'],
    [/gh[pousr]_[A-Za-z0-9]{20,}/g, '[REDACTED:github-token]'],
    [/xox[abprs]-[A-Za-z0-9-]{10,}/g, '[REDACTED:slack-token]'],
    [/sk-ant-[A-Za-z0-9_-]{10,}/g, '[REDACTED:anthropic-key]'],
    [/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[REDACTED:email]'],
  ];
  scrub(fields: Record<string, unknown>): Record<string, unknown> {
    const walk = (v: unknown, key?: string): unknown => {
      if (key && BasicLogScrubber.BLOCKED_KEYS.test(key)) return '[REDACTED]';
      if (typeof v === 'string') return BasicLogScrubber.PATTERNS.reduce((s, [re, r]) => s.replace(re, r), v);
      if (Array.isArray(v)) return v.map((x) => walk(x));
      if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x, k)]));
      return v;
    };
    return walk(fields) as Record<string, unknown>;
  }
}

// Moved to the main entry in contracts v0.2; re-exported here for existing imports.
import { GENESIS_HASH, auditHash } from '../audit.js';
export { GENESIS_HASH, auditHash };

export class InMemoryAuditLog implements AuditLog {
  readonly events = new Map<string, AuditEvent[]>();
  constructor(private readonly clock: Clock = fixedClock()) {}
  async append(input: AuditEventInput) {
    const list = this.events.get(input.tenantId) ?? [];
    const prev = list.at(-1);
    const base = { ...structuredClone(input), seq: (prev?.seq ?? 0) + 1, at: this.clock.now().toISOString() };
    const prevHash = prev?.hash ?? GENESIS_HASH;
    const ev: AuditEvent = { ...base, prevHash, hash: auditHash(prevHash, base) };
    list.push(ev);
    this.events.set(input.tenantId, list);
    return ev;
  }
  async list(tenantId: TenantId, opts?: { afterSeq?: number; limit?: number }) {
    return (this.events.get(tenantId) ?? []).filter((e) => e.seq > (opts?.afterSeq ?? 0)).slice(0, opts?.limit ?? Infinity);
  }
  async verify(tenantId: TenantId): Promise<{ ok: true } | { ok: false; brokenAtSeq: number }> {
    let prevHash = GENESIS_HASH;
    for (const e of this.events.get(tenantId) ?? []) {
      const { hash, prevHash: p, ...rest } = e;
      if (p !== prevHash || auditHash(prevHash, rest) !== hash) return { ok: false, brokenAtSeq: e.seq };
      prevHash = hash;
    }
    return { ok: true };
  }
}

export class InMemoryPersonalRefStore implements PersonalRefStore {
  private readonly refs = new Map<string, PersonalRef & { externalId: string | null; lookup: string | null }>();
  private n = 0;
  constructor(private readonly clock: Clock = fixedClock()) {}
  private k(t: string, id: string) { return `${t}\0${id}`; }
  async ref(tenantId: TenantId, provider: PersonalRefProvider, externalId: string) {
    const lookup = sha256Hex(`${tenantId}|${provider}|${externalId}`);
    for (const r of this.refs.values()) if (r.tenantId === tenantId && r.lookup === lookup) return r.id;
    const id = `pr_${++this.n}`;
    this.refs.set(this.k(tenantId, id), { id, tenantId, provider, createdAt: this.clock.now().toISOString(), externalId, lookup });
    return id;
  }
  async resolve(tenantId: TenantId, refId: string) { return this.refs.get(this.k(tenantId, refId))?.externalId ?? null; }
  async get(tenantId: TenantId, refId: string) {
    const r = this.refs.get(this.k(tenantId, refId));
    if (!r) return null;
    const { externalId: _e, lookup: _l, ...pub } = r;
    return pub;
  }
  async erase(tenantId: TenantId, refId: string) {
    const r = this.refs.get(this.k(tenantId, refId));
    if (r) Object.assign(r, { externalId: null, lookup: null, erasedAt: this.clock.now().toISOString() });
  }
}

export class InMemoryFindingRepository implements FindingRepository {
  private readonly data = new Map<string, Finding>();
  constructor(private readonly clock: Clock = fixedClock()) {}
  private k(t: string, id: string) { return `${t}\0${id}`; }
  async get(ctx: TenantContext, id: string) { const f = this.data.get(this.k(ctx.tenantId, id)); return f ? structuredClone(f) : null; }
  async upsert(ctx: TenantContext, f: Finding) {
    if (f.tenantId !== ctx.tenantId) throw new TenantIsolationError();
    const existing = this.data.get(this.k(ctx.tenantId, f.id));
    if (existing && existing.state !== f.state) throw new Error('upsert must not change state; use transition()');
    this.data.set(this.k(ctx.tenantId, f.id), structuredClone(f));
  }
  async transition(ctx: TenantContext, id: string, to: FindingState, patch: Partial<Finding> = {}) {
    const f = this.data.get(this.k(ctx.tenantId, id));
    if (!f) throw new FindingNotFoundError(id);
    assertTransition(f.state, to);
    const updatedAt = patch.updatedAt ?? this.clock.now().toISOString();
    const next: Finding = { ...f, ...structuredClone(patch), id: f.id, tenantId: f.tenantId, state: to, updatedAt };
    if (to === 'FIXED' && !next.fixedAt) next.fixedAt = updatedAt;
    this.data.set(this.k(ctx.tenantId, id), next);
    return structuredClone(next);
  }
  async listByState(ctx: TenantContext, states: FindingState[], opts?: { limit?: number; cursor?: string }) {
    const all = [...this.data.values()].filter((f) => f.tenantId === ctx.tenantId && states.includes(f.state)).sort((a, b) => a.id.localeCompare(b.id));
    const start = opts?.cursor ? all.findIndex((f) => f.id > opts.cursor!) : 0;
    const items = start < 0 ? [] : all.slice(start, start + (opts?.limit ?? 100));
    const last = items.at(-1);
    const more = last && all.indexOf(last) < all.length - 1;
    return { items: structuredClone(items), cursor: more ? last.id : null };
  }
  async findByRemediation(ctx: TenantContext, q: { targetRef: string; branch?: string; prId?: string }) {
    const hit = [...this.data.values()].find((f) => f.tenantId === ctx.tenantId && f.targetRef === q.targetRef && !!f.remediation &&
      ((q.branch !== undefined && f.remediation.branch === q.branch) || (q.prId !== undefined && f.remediation.id === q.prId)));
    return hit ? structuredClone(hit) : null;
  }
  async findWatching(ctx: TenantContext, q: { ecosystem: Ecosystem; packageName: string }) {
    return [...this.data.values()]
      .filter((f) => f.tenantId === ctx.tenantId && (f.state === 'AFFECTED' || f.state === 'FIX_AVAILABLE') && f.asset.ecosystem === q.ecosystem && f.asset.name === q.packageName)
      .sort((a, b) => a.id.localeCompare(b.id)).map((f) => structuredClone(f));
  }
  async watchedPackages(ctx: TenantContext) {
    const counts = new Map<string, { ecosystem: Ecosystem; packageName: string; findings: number }>();
    for (const f of this.data.values()) {
      if (f.tenantId !== ctx.tenantId || f.state !== 'AFFECTED' || !f.asset.ecosystem) continue;
      const k = `${f.asset.ecosystem}\0${f.asset.name}`;
      const e = counts.get(k) ?? { ecosystem: f.asset.ecosystem, packageName: f.asset.name, findings: 0 };
      e.findings++;
      counts.set(k, e);
    }
    return [...counts.values()].sort((a, b) => a.ecosystem.localeCompare(b.ecosystem) || a.packageName.localeCompare(b.packageName));
  }
  async countByState(ctx: TenantContext) {
    const out = { NEW: 0, NOT_AFFECTED: 0, AFFECTED: 0, NEEDS_HUMAN: 0, FIX_AVAILABLE: 0, PR_OPEN: 0, AUTO_MERGED: 0, AWAITING_REVIEW: 0, FIXED: 0 } as Record<FindingState, number>;
    for (const f of this.data.values()) if (f.tenantId === ctx.tenantId) out[f.state]++;
    return out;
  }
}

export class InMemoryNotificationRefRepository implements NotificationRefRepository {
  private readonly data = new Map<string, MessageRef>();
  async get(ctx: TenantContext, findingId: string, provider: NotifierKey) { return this.data.get(`${ctx.tenantId}\0${findingId}\0${provider}`) ?? null; }
  async put(ctx: TenantContext, findingId: string, ref: MessageRef) { this.data.set(`${ctx.tenantId}\0${findingId}\0${ref.provider}`, ref); }
}

/** contracts v0.7: records usage in memory (tests). */
export class RecordingMeter implements Meter {
  readonly records: UsageRecord[] = [];
  record(rec: UsageRecord) { this.records.push({ ...rec }); }
  async flush() {}
  total(q: Partial<Pick<UsageRecord, 'tenantId' | 'product' | 'kind' | 'label'>>): number {
    return this.records.filter((r) => Object.entries(q).every(([k, v]) => r[k as keyof UsageRecord] === v)).reduce((n, r) => n + r.amount, 0);
  }
}

