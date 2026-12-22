import type {
  Advisory, AdvisoryEnrichment, AdvisoryFeedPage, AdvisorySourceKey, AffectedRange, Asset, AutoMergeDecision,
  AutoMergeInput, Ecosystem, Finding, FixCandidate, ManifestDeclaration, MatchCandidate, MessageRef,
  NotificationEvent, NotifierKey, OwnerMatch, OwnershipSourceKey, Priority, PriorityFactors, ReleaseRisk,
  RemediationRef, RemediatorKey, Sbom, Target, Team, TenantId, Verdict, InventoryDelta,
} from '../domain.js';
import type {
  AdvisoryFeed, AdvisoryStore, AiCallLog, AiProvider, DependencyTrackClient, EcosystemAdapter, GitHubClient,
  Matcher, Notifier, OpenVexDocument, OwnershipResolver, OwnershipSource, PackageVersion, ReachabilityAnalyzer,
  ReachabilityKey, ReachabilityRequest, RedactedBundle, RedactionResult, Redactor, ReleaseRiskClassifier,
  RemediationRequest, Remediator, SbomRepository, Scorer, SnippetBundle, StructuredAiRequest, StructuredAiResponse,
  TargetRepository, TeamRepository, TenantContext, VerdictCache, VersionScheme, VexBuilder, InventoryDeltaRepository,
} from '../interfaces.js';
import { cpePackageKey, packageKeyString } from '../ecosystems.js';
import type { AiCallRecord, AiProviderKey } from '../domain.js';
import { canonicalJson, decodeAdvisoryCursor, encodeAdvisoryCursor, sha256Hex } from '../ids.js';

// ---------------------------------------------------------------- versions (simplified semver; real impls in packages/matching)
/** Dotted-numeric versions only ("1.2.3", "2.25"). Good enough for fakes and fixtures, NOT for production. */
export class SimpleSemverScheme implements VersionScheme {
  constructor(readonly ecosystem: Ecosystem = 'npm') {}
  get key(): Ecosystem { return this.ecosystem; }
  private parts(v: string): number[] {
    if (!this.isValid(v)) throw new Error(`invalid version: ${v}`);
    return v.split('.').map(Number);
  }
  isValid(v: string) { return /^\d+(\.\d+){0,3}$/.test(v); }
  compare(a: string, b: string) {
    const pa = this.parts(a), pb = this.parts(b);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      const d = (pa[i] ?? 0) - (pb[i] ?? 0);
      if (d) return d;
    }
    return 0;
  }
  isAffected(version: string, affected: AffectedRange) {
    if (affected.versions?.includes(version)) return true;
    for (const r of affected.ranges) {
      if (r.type === 'GIT') continue;
      let lo: string | null = null;
      for (const ev of r.events) {
        if ('introduced' in ev) lo = ev.introduced;
        else if ('introduced_exclusive' in ev) lo = `>${ev.introduced_exclusive}`;
        else if (lo !== null && 'fixed' in ev) {
          if (this.above(version, lo) && this.compare(version, ev.fixed) < 0) return true;
          lo = null;
        } else if (lo !== null && 'last_affected' in ev) {
          if (this.above(version, lo) && this.compare(version, ev.last_affected) <= 0) return true;
          lo = null;
        }
      }
      if (lo !== null && this.above(version, lo)) return true;
    }
    return false;
  }
  /** Lower-bound check; ">x" marks an exclusive bound, "0" means unbounded. */
  private above(version: string, lo: string) {
    if (lo === '0') return true;
    return lo.startsWith('>') ? this.compare(version, lo.slice(1)) > 0 : this.compare(version, lo) >= 0;
  }
  satisfies(version: string, constraint: string) {
    const c = constraint.trim();
    if (c === '*' || c === '') return true;
    if (c.startsWith('^')) { const b = c.slice(1); const [maj] = this.parts(b); return this.compare(version, b) >= 0 && this.parts(version)[0] === maj; }
    if (c.startsWith('~')) { const b = c.slice(1); const [maj, min] = this.parts(b); const p = this.parts(version); return this.compare(version, b) >= 0 && p[0] === maj && (p[1] ?? 0) === (min ?? 0); }
    return c.split(',').every((part) => {
      const m = /^(>=|<=|>|<|==|=)?\s*(.+)$/.exec(part.trim());
      if (!m) return false;
      const cmp = this.compare(version, m[2]!);
      switch (m[1]) { case '>=': return cmp >= 0; case '<=': return cmp <= 0; case '>': return cmp > 0; case '<': return cmp < 0; default: return cmp === 0; }
    });
  }
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major' {
    const a = this.parts(from), b = this.parts(to);
    if ((a[0] ?? 0) !== (b[0] ?? 0)) return 'major';
    if ((a[1] ?? 0) !== (b[1] ?? 0)) return 'minor';
    return 'patch';
  }
}

// ---------------------------------------------------------------- advisory plane
export class StaticAdvisoryFeed implements AdvisoryFeed {
  /** Cursor = page index as string. */
  constructor(readonly key: AdvisorySourceKey, private readonly pages: { advisories: Advisory[]; enrichments?: AdvisoryEnrichment[] }[]) {}
  async fetchSince(cursor: string | null): Promise<AdvisoryFeedPage> {
    const i = cursor === null ? 0 : Number(cursor);
    const page = this.pages[i];
    if (!page) return { advisories: [], enrichments: [], nextCursor: cursor, hasMore: false };
    const hasMore = i + 1 < this.pages.length;
    return { advisories: structuredClone(page.advisories), enrichments: structuredClone(page.enrichments ?? []), nextCursor: String(i + 1), hasMore };
  }
}

/**
 * Reference merge rule (contracts v0.3): ranges are identified by (origin, package/product). An incoming record replaces
 * only ranges with the same identity, so re-published records update themselves while different records about the
 * same vulnerability are unioned. Ranges without an origin keep the old per-package replacement.
 */
export function mergeAffectedByOrigin(existing: AffectedRange[], incoming: AffectedRange[]): AffectedRange[] {
  if (!incoming.length) return existing;
  const key = (r: AffectedRange) => [r.origin ?? '', r.purl ?? '', r.cpe ?? '', r.ecosystem ?? '', r.packageName ?? ''].join('\u0000');
  const incomingKeys = new Set(incoming.map(key));
  return [...existing.filter((r) => !incomingKeys.has(key(r))), ...incoming];
}

export class InMemoryAdvisoryStore implements AdvisoryStore {
  private readonly byId = new Map<string, Advisory>();
  private readonly alias = new Map<string, string>();
  private readonly cursors = new Map<string, string | null>();
  private static canonicalRank(id: string) { return id.startsWith('CVE-') ? 0 : id.startsWith('GHSA-') ? 1 : 2; }
  async upsert(advisories: Advisory[]) {
    let inserted = 0, updated = 0;
    for (const a of advisories) {
      const ids = [a.id, ...a.aliases];
      // Fold EVERY existing record this one links (a record can join two previously separate groups).
      const linked = [...new Set(ids.map((x) => this.alias.get(x)).filter((x): x is string => !!x))]
        .sort((x, y) => InMemoryAdvisoryStore.canonicalRank(x) - InMemoryAdvisoryStore.canonicalRank(y) || x.localeCompare(y));
      let existing: Advisory | undefined;
      for (const id of linked) {
        const rec = this.byId.get(id);
        if (!rec) continue;
        existing = existing
          ? { ...existing, aliases: [...new Set([...existing.aliases, rec.id, ...rec.aliases])], sources: [...new Set([...existing.sources, ...rec.sources])], affected: mergeAffectedByOrigin(existing.affected, rec.affected), cvss: existing.cvss.length ? existing.cvss : rec.cvss, kev: existing.kev ?? rec.kev, epss: existing.epss ?? rec.epss }
          : rec;
        if (id !== linked[0]) this.byId.delete(id);
      }
      const existingId = linked[0];
      const merged: Advisory = existing
        ? {
            ...existing, ...a,
            aliases: [...new Set([...existing.aliases, existing.id, ...ids])],
            sources: [...new Set([...existing.sources, ...a.sources])],
            affected: mergeAffectedByOrigin(existing.affected, a.affected),
            cvss: a.cvss.length ? a.cvss : existing.cvss,
            kev: a.kev ?? existing.kev, epss: a.epss ?? existing.epss,
          }
        : structuredClone(a);
      const allIds = [...new Set([merged.id, ...merged.aliases])];
      const canonical = allIds.sort((x, y) => InMemoryAdvisoryStore.canonicalRank(x) - InMemoryAdvisoryStore.canonicalRank(y) || x.localeCompare(y))[0]!;
      merged.id = canonical;
      merged.aliases = allIds.filter((x) => x !== canonical);
      for (const id of linked) if (id !== canonical) this.byId.delete(id);
      this.byId.set(canonical, merged);
      for (const x of allIds) this.alias.set(x, canonical);
      existing ? updated++ : inserted++;
    }
    return { inserted, updated };
  }
  async applyEnrichments(enrichments: AdvisoryEnrichment[]) {
    let n = 0;
    for (const e of enrichments) {
      const id = this.alias.get(e.alias);
      const a = id ? this.byId.get(id) : undefined;
      if (!a) continue;
      if (e.kev) a.kev = e.kev;
      if (e.epss) a.epss = e.epss;
      n++;
    }
    return n;
  }
  async get(id: string) { const a = this.byId.get(id); return a ? structuredClone(a) : null; }
  async findByAlias(alias: string) { const id = this.alias.get(alias); return id ? this.get(id) : null; }
  async query(q: { ecosystem: Ecosystem; packageName: string } | { cpeVendor: string; cpeProduct: string }) {
    return [...this.byId.values()].filter((a) => a.affected.some((r) =>
      'ecosystem' in q ? r.ecosystem === q.ecosystem && r.packageName === q.packageName
        : !!r.cpe && r.cpe.split(':')[3] === q.cpeVendor && r.cpe.split(':')[4] === q.cpeProduct)).map((a) => structuredClone(a));
  }
  async listModifiedSince(since: string, limit: number) {
    const c = decodeAdvisoryCursor(since);
    const key = (a: Advisory) => [a.modified, a.id] as const;
    const after = (a: Advisory) => {
      const [m, id] = key(a);
      return c.id === null ? m > c.modified : m > c.modified || (m === c.modified && id > c.id);
    };
    return [...this.byId.values()].filter(after).sort((a, b) => a.modified.localeCompare(b.modified) || a.id.localeCompare(b.id)).slice(0, limit);
  }
  async headCursor() {
    let head: Advisory | undefined;
    for (const a of this.byId.values()) if (!head || a.modified > head.modified || (a.modified === head.modified && a.id > head.id)) head = a;
    return head ? encodeAdvisoryCursor(head.modified, head.id) : null;
  }
  async getCursor(s: AdvisorySourceKey) { return this.cursors.get(s) ?? null; }
  async setCursor(s: AdvisorySourceKey, c: string | null) { this.cursors.set(s, c); }
}

// ---------------------------------------------------------------- matching & scoring
export class FakeMatcher implements Matcher {
  constructor(private readonly scheme: VersionScheme = new SimpleSemverScheme()) {}
  match(sbom: Sbom, advisories: Advisory[]): MatchCandidate[] {
    const out: MatchCandidate[] = [];
    const sortedAdv = [...advisories].sort((a, b) => a.id.localeCompare(b.id));
    const sortedAssets = [...sbom.components].sort((a, b) => a.id.localeCompare(b.id));
    for (const asset of sortedAssets) for (const adv of sortedAdv) {
      if (asset.versionStatus && asset.versionStatus !== 'exact') continue;
      adv.affected.forEach((r, i) => {
        if (r.packageName === asset.name && r.ecosystem === asset.ecosystem && this.scheme.isValid(asset.version) && this.scheme.isAffected(asset.version, r)) {
          out.push({ tenantId: sbom.tenantId, advisoryId: adv.id, asset, matchedBy: 'name+ecosystem', affectedIndex: i });
        }
      });
    }
    return out;
  }
}

/** Reference weights; the real scorer may tune them but must stay deterministic and monotonic in each factor. */
export class FakeScorer implements Scorer {
  score(f: PriorityFactors): Priority {
    let s = (f.cvss ?? 5) * 5; // 0..50
    s += Math.round((f.epss ?? 0) * 20); // 0..20
    if (f.kev) s += 25;
    if (f.malicious) s += 40;
    if (f.internetFacing) s += 5;
    if (f.environment === 'prod') s += 5;
    if (!f.direct) s -= 5;
    const score = Math.max(0, Math.min(100, Math.round(s)));
    const tier = score >= 80 ? 'critical' : score >= 60 ? 'high' : score >= 35 ? 'medium' : 'low';
    return { score, tier, factors: f };
  }
}

// ---------------------------------------------------------------- inventory
export class InMemoryTargetRepository implements TargetRepository {
  private readonly data = new Map<string, Target>();
  async list(ctx: TenantContext) { return [...this.data.values()].filter((t) => t.tenantId === ctx.tenantId && t.active !== false); }
  async get(ctx: TenantContext, id: string) { const t = this.data.get(`${ctx.tenantId}\0${id}`); return t ?? null; }
  async upsert(ctx: TenantContext, t: Target) {
    const prev = this.data.get(`${ctx.tenantId}\0${t.id}`);
    let next = t.active === undefined && prev?.active === false ? { ...t, active: false } : t;
    // contracts v0.13: an upsert without `private` keeps the stored visibility.
    if (next.private === undefined && prev?.private !== undefined) next = { ...next, private: prev.private };
    this.data.set(`${ctx.tenantId}\0${t.id}`, next);
  }
  async deactivate(ctx: TenantContext, id: string) {
    const t = this.data.get(`${ctx.tenantId}\0${id}`);
    if (t) this.data.set(`${ctx.tenantId}\0${id}`, { ...t, active: false });
  }
}

export class InMemorySbomRepository implements SbomRepository {
  private readonly data: Sbom[] = [];
  async put(_ctx: TenantContext, s: Sbom) { this.data.push(structuredClone(s)); }
  async get(ctx: TenantContext, sbomId: string) {
    const s = this.data.find((x) => x.tenantId === ctx.tenantId && x.id === sbomId);
    return s ? structuredClone(s) : null;
  }
  async latest(ctx: TenantContext, targetId: string) {
    return this.data.filter((s) => s.tenantId === ctx.tenantId && s.targetId === targetId).sort((a, b) => b.generatedAt.localeCompare(a.generatedAt))[0] ?? null;
  }
  async prune(ctx: TenantContext, keep: number) {
    const byTarget = new Map<string, Sbom[]>();
    for (const s of this.data.filter((x) => x.tenantId === ctx.tenantId)) byTarget.set(s.targetId, [...(byTarget.get(s.targetId) ?? []), s]);
    let n = 0;
    for (const list of byTarget.values()) for (const s of list.sort((a, b) => b.generatedAt.localeCompare(a.generatedAt)).slice(keep)) { this.data.splice(this.data.indexOf(s), 1); n++; }
    return n;
  }
  async targetsUsing(ctx: TenantContext, keys: string[]) {
    const want = new Set(keys);
    const targets = new Set(this.data.filter((s) => s.tenantId === ctx.tenantId).map((s) => s.targetId));
    const out: string[] = [];
    for (const t of targets) {
      const latest = await this.latest(ctx, t);
      if (latest && sbomPackageKeys(latest).some((k) => want.has(k))) out.push(t);
    }
    return out.sort();
  }
}

/** contracts v0.6: package keys of an SBOM's components (packageKeyString / cpePackageKey). */
export function sbomPackageKeys(s: Sbom): string[] {
  const keys = new Set<string>();
  for (const a of s.components) {
    if (a.ecosystem && a.name) keys.add(packageKeyString(a.ecosystem, a.name));
    const cpe = /^cpe:2\.3:[aho]:([^:]+):([^:]+):/.exec(a.cpe ?? '');
    if (cpe) keys.add(cpePackageKey(cpe[1]!, cpe[2]!));
  }
  return [...keys].sort();
}

export class InMemoryInventoryDeltaRepository implements InventoryDeltaRepository {
  private readonly data: InventoryDelta[] = [];
  async put(_ctx: TenantContext, d: InventoryDelta) { this.data.push(structuredClone(d)); }
  async get(ctx: TenantContext, id: string) {
    const d = this.data.find((x) => x.tenantId === ctx.tenantId && x.id === id);
    return d ? structuredClone(d) : null;
  }
  async listForTarget(ctx: TenantContext, targetId: string, opts?: { limit?: number }) {
    return this.data.filter((d) => d.tenantId === ctx.tenantId && d.targetId === targetId)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt) || (a.id < b.id ? 1 : -1)).slice(0, opts?.limit ?? 50).map((d) => structuredClone(d));
  }
}

export class FakeDependencyTrackClient implements DependencyTrackClient {
  readonly uploads: { target: string; sbomId: string }[] = [];
  readonly vex: { target: string; json: string }[] = [];
  async uploadSbom(_c: TenantContext, t: Target, s: Sbom) { this.uploads.push({ target: t.id, sbomId: s.id }); return { projectUuid: `dt-${t.id}` }; }
  async pushVex(_c: TenantContext, t: Target, json: string) { this.vex.push({ target: t.id, json }); }
}

// ---------------------------------------------------------------- ecosystems
export class FakeEcosystemAdapter implements EcosystemAdapter {
  constructor(
    readonly key: Ecosystem,
    private readonly versions: Record<string, PackageVersion[]>,
    private readonly scheme: VersionScheme = new SimpleSemverScheme(key),
    private readonly notes: Record<string, string> = {},
  ) {}
  parseManifest(manifestPath: string, content: string): ManifestDeclaration[] {
    const json = JSON.parse(content) as { dependencies?: Record<string, string> };
    return Object.entries(json.dependencies ?? {}).map(([name, constraint]) => ({ name, constraint, direct: true, manifestPath }));
  }
  async listVersions(name: string) { return structuredClone(this.versions[name] ?? []); }
  async releaseNotes(name: string, from: string, to: string) { return this.notes[`${name}@${from}..${to}`] ?? ''; }
  async minimalSafeUpgrade(i: { packageName: string; currentVersion: string; constraint?: string; advisory: Advisory; otherAdvisories: Advisory[]; now: string }): Promise<FixCandidate | null> {
    const ranges = i.advisory.affected.filter((r) => r.packageName === i.packageName);
    const candidates = (this.versions[i.packageName] ?? [])
      .filter((v) => !v.yanked && this.scheme.isValid(v.version) && this.scheme.compare(v.version, i.currentVersion) > 0)
      .map((v) => v.version).sort((a, b) => this.scheme.compare(a, b));
    const fixed = candidates.filter((v) => !ranges.some((r) => this.scheme.isAffected(v, r)));
    if (!fixed.length) return null;
    const remainingFor = (v: string) => i.otherAdvisories.filter((a) => a.affected.some((r) => r.packageName === i.packageName && this.scheme.isAffected(v, r))).map((a) => a.id);
    const inConstraint = fixed.filter((v) => !i.constraint || this.scheme.satisfies(v, i.constraint));
    const clean = (list: string[]) => list.find((v) => remainingFor(v).length === 0);
    const target = clean(inConstraint) ?? clean(fixed) ?? fixed[0]!;
    return {
      currentVersion: i.currentVersion, targetVersion: target, bump: this.scheme.bumpType(i.currentVersion, target),
      fixedVersions: fixed, remainingAdvisories: remainingFor(target),
      withinConstraint: !i.constraint || this.scheme.satisfies(target, i.constraint), foundAt: i.now,
    };
  }
}

// ---------------------------------------------------------------- reachability
export class StubReachabilityAnalyzer implements ReachabilityAnalyzer {
  readonly calls: string[] = [];
  constructor(readonly key: ReachabilityKey, private readonly result: (req: ReachabilityRequest) => Verdict | null, private readonly supported = true) {}
  supports() { return this.supported; }
  async analyze(req: ReachabilityRequest) { this.calls.push(req.finding.id); return this.result(req); }
}

// ---------------------------------------------------------------- AI
export class FakeRedactor implements Redactor {
  async redact(bundle: SnippetBundle, limits: { maxFiles: number; maxBytes: number }): Promise<RedactionResult> {
    if (bundle.files.length > limits.maxFiles) return { ok: false, reason: 'too many files' };
    const size = bundle.files.reduce((n, f) => n + f.content.length, 0);
    if (size > limits.maxBytes) return { ok: false, reason: 'bundle too large' };
    const counts = { secret: 0, email: 0 };
    const files = bundle.files.map((f) => ({
      ...f,
      content: f.content
        .replace(/AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-ant-[A-Za-z0-9_-]{10,}|xox[abprs]-[A-Za-z0-9-]{10,}/g, () => { counts.secret++; return '[REDACTED:secret]'; })
        .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, () => { counts.email++; return '[REDACTED:email]'; }),
    }));
    const redactions = (Object.entries(counts) as ['secret' | 'email', number][]).filter(([, c]) => c > 0).map(([kind, count]) => ({ kind, count }));
    return { ok: true, bundle: { files, notes: bundle.notes, redactions, __redacted: true } as RedactedBundle };
  }
}

export class FakeAiProvider implements AiProvider {
  readonly requests: StructuredAiRequest[] = [];
  constructor(readonly key: AiProviderKey, private readonly respond: (req: StructuredAiRequest) => unknown, readonly modelId = 'fake-model-1') {}
  async complete<T>(req: StructuredAiRequest): Promise<StructuredAiResponse<T>> {
    if (this.key === 'disabled') throw new Error('AI provider disabled');
    if ((req.input as { __redacted?: unknown }).__redacted !== true) throw new Error('refusing unredacted input');
    this.requests.push(req);
    // Same formula as the real providers: system + promptVersion + canonical output schema.
    const promptHash = sha256Hex(req.system + req.promptVersion + canonicalJson(req.outputSchema));
    return { output: this.respond(req) as T, modelId: this.modelId, promptHash, inputTokens: 100, outputTokens: 20 };
  }
}

export class InMemoryVerdictCache implements VerdictCache {
  private readonly data = new Map<string, unknown>();
  async get<T>(t: TenantId, k: string) { return (this.data.has(`${t}\0${k}`) ? structuredClone(this.data.get(`${t}\0${k}`)) : null) as T | null; }
  async put<T>(t: TenantId, k: string, v: T) { this.data.set(`${t}\0${k}`, structuredClone(v)); }
}

export class InMemoryAiCallLog implements AiCallLog {
  readonly records: AiCallRecord[] = [];
  async record(r: AiCallRecord) { this.records.push(r); }
  async tokensUsedThisMonth(t: TenantId, at: string) {
    const month = at.slice(0, 7);
    return this.records.filter((r) => r.tenantId === t && r.at.startsWith(month)).reduce((n, r) => n + r.inputTokens + r.outputTokens, 0);
  }
}

export class StubReleaseRiskClassifier implements ReleaseRiskClassifier {
  constructor(private readonly risk: ReleaseRisk = { breaking: false, areas: [], confidence: 0.9, source: 'deterministic' }) {}
  async classify() { return structuredClone(this.risk); }
}

// ---------------------------------------------------------------- ownership
export class StaticOwnershipSource implements OwnershipSource {
  constructor(readonly key: OwnershipSourceKey, private readonly fn: (asset: Asset, target: Target) => OwnerMatch | null) {}
  async resolve(_ctx: TenantContext, asset: Asset, target: Target) { return this.fn(asset, target); }
}

export class OrderedOwnershipResolver implements OwnershipResolver {
  constructor(private readonly sources: OwnershipSource[], private readonly teams: TeamRepository) {}
  async resolve(ctx: TenantContext, asset: Asset, target: Target): Promise<OwnerMatch> {
    for (const s of this.sources) { const m = await s.resolve(ctx, asset, target); if (m) return m; }
    return { teamId: await this.teams.defaultTeamId(ctx), resolvedBy: 'default', matchedRule: 'default team' };
  }
}

export class InMemoryTeamRepository implements TeamRepository {
  private readonly data = new Map<string, Team>();
  private defaults = new Map<string, string>();
  constructor(private readonly defaultId = 'security-triage') {}
  async setDefaultTeamId(ctx: TenantContext, teamId: string) { this.defaults.set(ctx.tenantId, teamId); }
  async get(ctx: TenantContext, id: string) { return this.data.get(`${ctx.tenantId}\0${id}`) ?? null; }
  async list(ctx: TenantContext) { return [...this.data.values()].filter((t) => t.tenantId === ctx.tenantId); }
  async upsert(ctx: TenantContext, t: Team) { this.data.set(`${ctx.tenantId}\0${t.id}`, t); }
  async remove(ctx: TenantContext, id: string) { return this.data.delete(`${ctx.tenantId}\0${id}`); }
  async defaultTeamId(ctx: TenantContext) { return this.defaults.get(ctx.tenantId) ?? this.defaultId; }
}

// ---------------------------------------------------------------- notify
export class RecordingNotifier implements Notifier {
  readonly posts: { team: string; event: NotificationEvent; ref: MessageRef }[] = [];
  readonly updates: { ref: MessageRef; event: NotificationEvent }[] = [];
  private n = 0;
  constructor(readonly key: NotifierKey = 'slack') {}
  async notify(_c: TenantContext, team: Team, event: NotificationEvent) {
    const ref: MessageRef = { provider: this.key, channel: team.channels.slack ?? team.id, id: `msg-${++this.n}` };
    this.posts.push({ team: team.id, event, ref });
    return ref;
  }
  async update(_c: TenantContext, ref: MessageRef, event: NotificationEvent) { this.updates.push({ ref, event }); }
}

// ---------------------------------------------------------------- remediation
export class RecordingRemediator implements Remediator {
  readonly proposals: RemediationRequest[] = [];
  constructor(readonly key: RemediatorKey = 'renovate', private readonly aiAuthored = false) {}
  supports() { return true; }
  async propose(req: RemediationRequest): Promise<RemediationRef> {
    this.proposals.push(req);
    const n = this.proposals.length;
    return { kind: 'pr', provider: 'github', id: String(n), url: `https://github.example/${req.target.ref}/pull/${n}`, branch: `cvecatcher/${req.finding.asset.name}-${req.fix.targetVersion}`, aiAuthored: this.aiAuthored, remediator: this.key };
  }
}

/** Reference policy; the real one must pass the same conformance suite. */
export function referenceAutoMergePolicy(i: AutoMergeInput): AutoMergeDecision {
  const reasons: string[] = [];
  if (i.ci.status !== 'success') reasons.push(`ci ${i.ci.status}`);
  if (i.remediation.aiAuthored) reasons.push('ai-authored change requires review');
  if (!i.policy.allowedBumps.includes(i.fix.bump)) reasons.push(`${i.fix.bump} bump not allowed`);
  if (i.fix.remainingAdvisories.length) reasons.push('target version still has known advisories');
  if (i.policy.requireRiskAssessment && !i.fix.risk) reasons.push('no release-risk assessment');
  if (i.fix.risk?.breaking) reasons.push('release notes indicate breaking change');
  if (i.fix.risk && i.fix.risk.confidence < i.policy.minRiskConfidence) reasons.push('risk confidence below threshold');
  return { merge: reasons.length === 0, reasons: reasons.length ? reasons : ['all policy checks passed'] };
}

export class FakeGitHubClient implements GitHubClient {
  constructor(private readonly files: Record<string, string> = {}, private readonly teams: Record<string, { slug: string; permission: 'admin' | 'maintain' | 'push' | 'pull' }[]> = {}) {}
  readonly merges: { repo: string; pr: number }[] = [];
  /** Open PRs a test knows about ("owner/name#n" -> body and head branch); `addPullRequest` seeds one. */
  readonly pullRequests = new Map<string, { body: string; headRef: string }>();
  async readFile(_c: TenantContext, repo: string, path: string) { return this.files[`${repo}:${path}`] ?? null; }
  async listRepoTeams(_c: TenantContext, repo: string) { return this.teams[repo] ?? []; }
  async mergePullRequest(_c: TenantContext, repo: string, pr: number) { this.merges.push({ repo, pr }); }
  addPullRequest(repo: string, pr: number, details: { body?: string; headRef?: string } = {}): void {
    this.pullRequests.set(`${repo.toLowerCase()}#${pr}`, { body: details.body ?? '', headRef: details.headRef ?? '' });
  }
  async checkout() { return { path: '/tmp/fake-checkout', cleanup: async () => {} }; }
}

/**
 * WP-104 (PR #97 finding 1): FakeGitHubClient.getPullRequest, so Fix's "already merged" check runs in tests. A PR this
 * fake merged (or one seeded with addPullRequest) is known, `merged` once mergePullRequest ran for it; any other PR is
 * unknown (null), as for a PR the App cannot see. Callers reach it through GitHubClient (it is optional there).
 * TODO: it is set on the prototype instead of declared in the class because
 * products/fix/test/activities/fix-activities.test.ts subclasses the fake with its own getPullRequest and no `override`
 * (noImplicitOverride, TS4114). Once that test says `override`, move this into the class body.
 */
(FakeGitHubClient.prototype as GitHubClient).getPullRequest = async function getPullRequest(this: FakeGitHubClient, _c: TenantContext, repo: string, prNumber: number) {
  const merged = this.merges.some((m) => m.repo.toLowerCase() === repo.toLowerCase() && m.pr === prNumber);
  const seeded = this.pullRequests.get(`${repo.toLowerCase()}#${prNumber}`);
  if (!seeded && !merged) return null;
  return { number: prNumber, body: seeded?.body ?? '', headRef: seeded?.headRef ?? '', merged };
};

// ---------------------------------------------------------------- comply
export class ReferenceVexBuilder implements VexBuilder {
  build(findings: Finding[], meta: { author: string; timestamp: string; docId: string }): OpenVexDocument {
    const status = (f: Finding) => f.state === 'NOT_AFFECTED' ? 'not_affected' : f.state === 'FIXED' ? 'fixed' : f.state === 'NEW' || f.state === 'NEEDS_HUMAN' ? 'under_investigation' : 'affected';
    const statements = [...findings].sort((a, b) => a.id.localeCompare(b.id)).map((f) => ({
      vulnerability: { name: f.advisoryId, ...(f.aliases.length ? { aliases: [...f.aliases].sort() } : {}) },
      products: [{ '@id': f.asset.purl ?? f.asset.cpe ?? f.asset.name }],
      status: status(f) as 'not_affected' | 'affected' | 'fixed' | 'under_investigation',
      ...(status(f) === 'not_affected' && f.verdict?.justification ? { justification: f.verdict.justification } : {}),
      timestamp: f.updatedAt,
    }));
    return { '@context': 'https://openvex.dev/ns/v0.2.0', '@id': meta.docId, author: meta.author, timestamp: meta.timestamp, version: 1, statements };
  }
  static serialize(doc: OpenVexDocument) { return canonicalJson(doc); }
}
