import type { EmailConsent, InvitePreview } from './types.js';
import type { FeedbackBody } from '../client/components/feedback.js';
/**
 * Browser client for apps/api. The SPA calls same-origin `/v1/...`; the web server (server.ts) forwards those
 * requests to VC_API_URL, which is a cluster-internal address the browser cannot reach.
 *
 * Cookie sessions (hosted sign-in) must send the CSRF token from GET /v1/me as `x-csrf-token` on every mutation;
 * the client remembers it from getSession / switchWorkspace.
 */
import type { Team } from '@cvecatcher/contracts';
import {
  parseAddRepos,
  parseBulk,
  parseConnection,
  parseConnectStart,
  parseCounts,
  parseCoverage,
  parseCreatedInvite,
  parseFinding,
  parseFindingsPage,
  parseFlagAdmin,
  parseHistory,
  parseInvites,
  parseMe,
  parseMembers,
  parsePage,
  parseProviders,
  parseRemoteRepo,
  parseRepo,
  parseTeam,
  parseTeams,
  parseUpload,
  parseAuditExport,
  parseRepoTimeline,
  parseScanReport,
  parseScanReportPage,
  parseReportSummary,
  parseReportTrend,
  parseDuePolicySettings,
} from './parse.js';
import {
  ACCOUNT_CONFIRMATION,
  ApiError,
  PRODUCT_KEYS,
  type AccountDeletion,
  type Environment,
  type RepoPage,
  type FirstScan,
  type AddByUrlInput,
  type AddReposItem,
  type AddReposResult,
  type ApiClient,
  type AuthProvider,
  type BulkResult,
  type Connection,
  type ConnectCallbackInput,
  type ConnectStart,
  type ConnectStartInput,
  type Coverage,
  type AuditExport,
  type DownloadedFile,
  type ExportRequest,
  type RepoTimeline,
  type ScanReport,
  type ScanReportHead,
  type ScanReportPage,
  type ReportSummary,
  type ReportTrend,
  type DueDays,
  type DuePolicySettings,
  type ScanProgress,
  type Suggestion,
  type CreatedInvite,
  type FindingCounts,
  type FindingItem,
  type FindingQuery,
  type FindingsDownloadFilter,
  type Assignee,
  type FindingsPage,
  type FeatureFlagKey,
  type FeatureFlags,
  type FlagAdmin,
  type HistoryPage,
  type Invite,
  type Member,
  type Page,
  type Product,
  type RemoteRepo,
  type Repo,
  type Session,
  type TriageAction,
  type UploadFile,
  type UploadResult,
  type WorkspaceRole,
} from './types.js';

export interface FetchInit {
  method: string;
  headers: Record<string, string>;
  credentials: 'same-origin';
  body?: string;
}

export type FetchLike = (url: string, init: FetchInit) => Promise<{
  status: number;
  ok: boolean;
  json(): Promise<unknown>;
  /** Present on real fetch responses; used by file downloads. */
  arrayBuffer?(): Promise<ArrayBuffer>;
  headers?: { get(name: string): string | null };
}>;

export interface HttpApiClientOptions {
  /** Origin + path prefix in front of `/v1`. Default '' (same origin). */
  baseUrl?: string;
  fetch: FetchLike;
  /** Optional bearer token source (OIDC). Without it, auth relies on the session cookie. */
  getAccessToken?: () => string | undefined;
  /** Clock for entitlement expiry. */
  now?: () => Date;
}

export const CSRF_HEADER = 'x-csrf-token';

/** Query string with keys in a fixed order, so identical queries produce identical URLs. */
export function findingsQueryString(q: FindingQuery): string {
  const params: [string, string][] = [];
  if (q.team) params.push(['team', q.team]);
  if (q.state) params.push(['state', q.state]);
  if (q.priority) params.push(['priority', q.priority]);
  if (q.repo) params.push(['repo', q.repo]);
  if (q.fix) params.push(['fix', q.fix]);
  if (q.suppressed && q.suppressed !== 'hide') params.push(['suppressed', q.suppressed]);
  if (q.ownership) params.push(['ownership', q.ownership]);
  if (q.limit !== undefined) params.push(['limit', String(q.limit)]);
  if (q.cursor) params.push(['cursor', q.cursor]);
  return qs(params);
}

/** The Findings page's Download: grouped rows (view=groups) for exactly the page's filters, keys in a fixed order. */
export function findingsDownloadQuery(f: FindingsDownloadFilter): string {
  const params: [string, string][] = [['view', 'groups'], ['format', 'csv']];
  if (f.priority) params.push(['priority', f.priority]);
  if (f.ref) params.push(['ref', f.ref]);
  if (f.team) params.push(['team', f.team]);
  if (f.fix) params.push(['fix', f.fix]);
  if (f.suppressed && f.suppressed !== 'hide') params.push(['suppressed', f.suppressed]);
  if (f.assigned) params.push(['assigned', f.assigned]);
  return qs(params);
}

function qs(params: [string, string][]): string {
  return params.length ? '?' + params.map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join('&') : '';
}

const enc = encodeURIComponent;

/** Where the browser goes to sign in with a provider: a full-page navigation through the web server's /v1 proxy. */
export function signInUrl(provider: string, opts: { host?: string; returnTo?: string } = {}): string {
  const p: [string, string][] = [];
  if (opts.returnTo) p.push(['returnTo', opts.returnTo]);
  if (opts.host) p.push(['host', opts.host]);
  return `/v1/auth/${enc(provider)}/start${qs(p)}`;
}

/**
 * The filters the api does not serve yet (repo, fix, suppressed) are applied here too, so the UI is correct
 * against both the Wave 13 api and a later one that filters server-side.
 */
export function matchesClientFilters(f: FindingItem, q: FindingQuery): boolean {
  if (q.repo && f.targetRef !== q.repo) return false;
  if (q.fix === 'yes' && !f.fix) return false;
  if (q.fix === 'no' && f.fix) return false;
  const suppressed = !!f.suppression;
  const mode = q.suppressed ?? 'hide';
  if (mode === 'hide' && suppressed) return false;
  if (mode === 'only' && !suppressed) return false;
  return true;
}

function parseEmailConsent(raw: unknown): EmailConsent {
  const r = (raw ?? {}) as { optedIn?: unknown; optedInAt?: unknown; optedOutAt?: unknown; asked?: unknown };
  if (typeof r.optedIn !== 'boolean') throw new ApiError(502, 'Unexpected API response: optedIn', 'bad_response');
  return {
    optedIn: r.optedIn, asked: r.asked === true,
    ...(typeof r.optedInAt === 'string' ? { optedInAt: r.optedInAt } : {}),
    ...(typeof r.optedOutAt === 'string' ? { optedOutAt: r.optedOutAt } : {}),
  };
}

export class HttpApiClient implements ApiClient {
  private readonly base: string;
  private csrf: string | undefined;
  constructor(private readonly opts: HttpApiClientOptions) {
    this.base = (opts.baseUrl ?? '').replace(/\/+$/, '');
  }

  private async call(method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body?: unknown): Promise<unknown> {
    const headers: Record<string, string> = { accept: 'application/json' };
    const token = this.opts.getAccessToken?.();
    if (token) headers['authorization'] = `Bearer ${token}`;
    if (method !== 'GET' && this.csrf) headers[CSRF_HEADER] = this.csrf;
    const init: FetchInit = { method, headers, credentials: 'same-origin' };
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    let res: Awaited<ReturnType<FetchLike>>;
    try {
      res = await this.opts.fetch(`${this.base}/v1${path}`, init);
    } catch {
      throw new ApiError(0, 'The API could not be reached.', 'network');
    }
    let json: unknown;
    try {
      json = await res.json();
    } catch {
      if (res.ok) throw new ApiError(502, 'Unexpected API response: body is not JSON', 'bad_response');
      json = undefined;
    }
    if (!res.ok) throw errorFrom(res.status, json);
    return json;
  }

  private get = (path: string) => this.call('GET', path);
  private post = (path: string, body: unknown = {}) => this.call('POST', path, body);

  async getSession(): Promise<Session> {
    const me = parseMe(await this.get('/me'));
    if (me.csrfToken) this.csrf = me.csrfToken;
    const base = { ...me, workspaces: me.workspaces };
    if (me.products) return { ...base, products: me.products, entitlementsKnown: true };
    const products = await this.products().catch((e: unknown) => {
      if (e instanceof ApiError && e.status === 401) throw e;
      return undefined;
    });
    return products ? { ...base, products, entitlementsKnown: true } : { ...base, products: ['detect'], entitlementsKnown: false };
  }

  /** Entitlements (tenant admins); undefined when they cannot be read. */
  private async products(): Promise<Product[] | undefined> {
    const now = (this.opts.now ?? (() => new Date()))().toISOString();
    try {
      const body = await this.get('/entitlements');
      const list = (body as { entitlements?: unknown }).entitlements;
      if (Array.isArray(list)) {
        const set = new Set<Product>(['detect']);
        for (const e of list) {
          const ent = e as { product?: unknown; expiresAt?: unknown };
          if (!PRODUCT_KEYS.includes(ent.product as Product)) continue;
          if (typeof ent.expiresAt === 'string' && ent.expiresAt <= now) continue;
          set.add(ent.product as Product);
        }
        return PRODUCT_KEYS.filter((p) => set.has(p));
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) throw e;
    }
    return undefined;
  }

  async listProviders(): Promise<AuthProvider[]> {
    return parseProviders(await this.get('/auth/providers'));
  }

  async startEmailSignIn(email: string, returnTo?: string): Promise<{ expiresAt: string }> {
    const r = (await this.post('/auth/email/start', { email, ...(returnTo ? { returnTo } : {}) })) as { expiresAt?: unknown };
    return { expiresAt: typeof r?.expiresAt === 'string' ? r.expiresAt : '' };
  }

  async signOut(): Promise<void> {
    await this.post('/auth/logout');
    this.csrf = undefined;
  }

  private rememberCsrf(v: unknown): void {
    const t = (v as { csrfToken?: unknown } | undefined)?.csrfToken;
    if (typeof t === 'string') this.csrf = t;
  }

  async createWorkspace(name: string): Promise<{ tenantId: string }> {
    const r = (await this.post('/workspaces', { name })) as { tenantId?: unknown };
    this.rememberCsrf(r);
    if (typeof r?.tenantId !== 'string') throw new ApiError(502, 'Unexpected API response: tenantId', 'bad_response');
    return { tenantId: r.tenantId };
  }

  // ---- WP-106 feedback
  async sendFeedback(body: FeedbackBody): Promise<void> {
    await this.call('POST', '/feedback', body);
  }

  // ---- WP-105 operator flags
  async getFlagAdmin(): Promise<FlagAdmin> {
    return parseFlagAdmin(await this.get('/admin/flags'));
  }

  async setGlobalFlags(flags: Partial<FeatureFlags>): Promise<void> {
    await this.call('PUT', '/admin/flags', { flags });
  }

  async setWorkspaceFlag(flag: FeatureFlagKey, tenantId: string, enabled: boolean | null): Promise<void> {
    await this.call('PUT', `/admin/flags/${enc(flag)}/workspaces/${enc(tenantId)}`, { enabled });
  }

  async switchWorkspace(tenantId: string): Promise<void> {
    this.rememberCsrf(await this.post(`/workspaces/${enc(tenantId)}/switch`));
  }

  async previewInvite(inviteId: string, token: string): Promise<InvitePreview | null> {
    try {
      const r = (await this.get(`/invites/${enc(inviteId)}?token=${encodeURIComponent(token)}`)) as { invite?: { email?: unknown; role?: unknown; expiresAt?: unknown } };
      const i = r?.invite;
      if (typeof i?.email !== 'string' || typeof i.role !== 'string' || typeof i.expiresAt !== 'string') return null;
      return { email: i.email, role: i.role as WorkspaceRole, expiresAt: i.expiresAt };
    } catch (e) {
      if (e instanceof ApiError && (e.status === 410 || e.status === 404)) return null;
      throw e;
    }
  }

  async getEmailConsent(): Promise<EmailConsent> {
    return parseEmailConsent(await this.get('/email-consent'));
  }

  async setEmailConsent(optedIn: boolean): Promise<EmailConsent> {
    return parseEmailConsent(await this.call('PUT', '/email-consent', { optedIn }));
  }

  async getDuePolicy(): Promise<DuePolicySettings> {
    return parseDuePolicySettings(await this.get('/settings/due-policy'));
  }

  async setDuePolicy(policy: DueDays): Promise<DuePolicySettings> {
    return parseDuePolicySettings(await this.call('PUT', '/settings/due-policy', policy));
  }

  async acceptInvite(inviteId: string, token?: string): Promise<{ tenantId: string; role: WorkspaceRole }> {
    const r = (await this.post(`/invites/${enc(inviteId)}/accept`, token ? { token } : {})) as { membership?: { tenantId?: unknown; role?: unknown } };
    const m = r?.membership;
    if (typeof m?.tenantId !== 'string') throw new ApiError(502, 'Unexpected API response: membership', 'bad_response');
    return { tenantId: m.tenantId, role: (m.role as WorkspaceRole) ?? 'member' };
  }

  async getCounts(): Promise<FindingCounts> {
    return parseCounts(await this.get('/findings/counts'));
  }

  async listFindings(query: FindingQuery): Promise<FindingsPage> {
    const page = parseFindingsPage(await this.get(`/findings${findingsQueryString(query)}`));
    return { ...page, items: page.items.filter((f) => matchesClientFilters(f, query)) };
  }

  async getFinding(id: string): Promise<FindingItem> {
    return parseFinding(await this.get(`/findings/${enc(id)}`));
  }

  async getHistory(id: string, cursor?: string): Promise<HistoryPage> {
    return parseHistory(await this.get(`/findings/${enc(id)}/history${cursor ? `?cursor=${enc(cursor)}` : ''}`));
  }

  async suppress(ids: readonly string[], action: TriageAction): Promise<BulkResult> {
    return parseBulk(await this.post('/triage/suppress', { ids, ...action }));
  }

  async unsuppress(ids: readonly string[]): Promise<BulkResult> {
    return parseBulk(await this.post('/triage/unsuppress', { ids }));
  }

  async assign(ids: readonly string[], to: Assignee | null): Promise<BulkResult> {
    return parseBulk(await this.post('/triage/assign', { ids, teamId: to?.teamId ?? null, userId: to?.userId ?? null }));
  }

  async getNewAssignments(): Promise<number> {
    const body = await this.get('/assignments/new');
    const n = (body as { count?: unknown } | null)?.count;
    return typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : 0;
  }

  async markAssignmentsSeen(): Promise<void> {
    await this.post('/assignments/seen');
  }

  async getCoverage(): Promise<Coverage> {
    return parseCoverage(await this.get('/coverage?limit=1'));
  }

  // ---- WP-115 reports
  async getReportSummary(repo?: string): Promise<ReportSummary> {
    return parseReportSummary(await this.get(`/reports/summary${repo ? `?repo=${enc(repo)}` : ''}`));
  }

  async getReportTrend(repo?: string, weeks = 12): Promise<ReportTrend> {
    return parseReportTrend(await this.get(`/reports/trend?weeks=${weeks}${repo ? `&repo=${enc(repo)}` : ''}`));
  }

  async getAuditExport(repo?: string): Promise<AuditExport> {
    return parseAuditExport(await this.get(`/reports/export?format=json${repo ? `&repo=${enc(repo)}` : ''}`));
  }

  /** A file download (not JSON). Errors come back as the usual ApiError so the page can explain them. */
  async downloadExport(req: ExportRequest): Promise<DownloadedFile> {
    const q = (o: Record<string, string>) => '?' + Object.entries(o).map(([k, v]) => `${k}=${enc(v)}`).join('&');
    const day = (this.opts.now ?? (() => new Date()))().toISOString().slice(0, 10);
    let path: string;
    let fallback: string;
    switch (req.kind) {
      case 'audit-log': path = '/comply/audit-export'; fallback = `cvecatcher-audit-log-${day}.jsonl`; break;
      case 'findings': path = req.filter ? `/reports/export${findingsDownloadQuery(req.filter)}` : '/reports/export?format=csv'; fallback = `cvecatcher-findings-${day}.csv`; break;
      case 'vex': path = '/comply/vex?format=openvex'; fallback = `cvecatcher-vex-${day}.json`; break;
      case 'sbom': path = `/sbom/repos/${enc(req.repo)}${q({ format: req.format })}`; fallback = `cvecatcher-sbom-${req.format}-${day}.json`; break;
      case 'sbom-zip': path = `/sbom/bundle${q({ format: req.format })}`; fallback = `cvecatcher-sbom-${day}.zip`; break;
      case 'cra':
        path = `/sbom/repos/${enc(req.repo)}/cra${q({ manufacturerName: req.manufacturerName, mainEstablishment: req.mainEstablishment, contactPoint: req.contactPoint, productName: req.productName })}`;
        fallback = `cvecatcher-cra-draft-${day}.json`;
        break;
    }
    const headers: Record<string, string> = { accept: '*/*' };
    const token = this.opts.getAccessToken?.();
    if (token) headers['authorization'] = `Bearer ${token}`;
    let res: Awaited<ReturnType<FetchLike>>;
    try {
      res = await this.opts.fetch(`${this.base}/v1${path}`, { method: 'GET', headers, credentials: 'same-origin' });
    } catch {
      throw new ApiError(0, 'The API could not be reached.', 'network');
    }
    if (!res.ok) throw errorFrom(res.status, await res.json().catch(() => undefined));
    const type = res.headers?.get('content-type') ?? 'application/octet-stream';
    const name = /filename="([^"]+)"/.exec(res.headers?.get('content-disposition') ?? '')?.[1] ?? fallback;
    if (req.kind === 'sbom-zip') {
      if (!res.arrayBuffer) throw new ApiError(502, 'This browser cannot download files.', 'bad_response');
      return { name, type, data: new Uint8Array(await res.arrayBuffer()) };
    }
    // JSON bodies are read as text again: the same bytes the api sent, pretty enough for an auditor.
    const body = res.arrayBuffer ? new TextDecoder().decode(await res.arrayBuffer()) : JSON.stringify(await res.json());
    return { name, type, data: body };
  }

  // ---- WP-123 repository timeline
  async getRepoTimeline(repo: string, limit = 30): Promise<RepoTimeline> {
    return parseRepoTimeline(await this.get(`/repos/${enc(repo)}/timeline?limit=${limit}`));
  }

  // ---- saved scan reports
  async listScanReports(q: { repo?: string; before?: string; limit?: number } = {}): Promise<ScanReportPage> {
    const p = [q.repo ? `repo=${enc(q.repo)}` : '', q.before ? `before=${enc(q.before)}` : '', q.limit ? `limit=${q.limit}` : ''].filter(Boolean).join('&');
    return parseScanReportPage(await this.get(`/reports/scans${p ? `?${p}` : ''}`));
  }

  async latestScanReports(): Promise<ScanReportHead[]> {
    return parseScanReportPage(await this.get('/reports/scans?view=latest')).items;
  }

  async getScanReport(id: string): Promise<ScanReport> {
    return parseScanReport(await this.get(`/reports/scans/${enc(id)}`));
  }

  /**
   * GET /v1/scan-progress?targets=… (WP-128, at most 100 ids per request): stage, the current step's line, a stopped
   * scan's reason and the skipped test fixtures. A target without recorded progress (`unknown`) is "done" once coverage
   * has a scan for it; an api without the route (404) falls back to that coverage inference for every target.
   */
  async getScanProgress(targetIds: readonly string[]): Promise<ScanProgress[]> {
    const ids = [...new Set(targetIds)];
    if (!ids.length) return [];
    const byId = new Map<string, ScanProgress>();
    try {
      for (let i = 0; i < ids.length; i += 100) {
        const body = await this.get(`/scan-progress?targets=${ids.slice(i, i + 100).map(enc).join(',')}`);
        for (const p of parseScanProgressList(body)) byId.set(p.targetId, p);
      }
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 404) throw e;
      byId.clear();
    }
    // A stopped scan's cause code (derived from its stored reason) comes from GET /v1/scans. An api without
    // the route (404) keeps the plain reason; the app then words it itself.
    const failed = [...byId.values()].filter((p) => p.stage === 'failed' && !p.cause).map((p) => p.targetId);
    if (failed.length) {
      try {
        const body = (await this.get(`/scans?targets=${failed.slice(0, 100).map(enc).join(',')}`)) as { items?: unknown } | null;
        for (const raw of Array.isArray(body?.items) ? body.items : []) {
          const r = raw as Record<string, unknown> | null;
          const p = r && typeof r['targetId'] === 'string' ? byId.get(r['targetId']) : undefined;
          if (p && typeof r!['cause'] === 'string' && /^[a-z][a-z0-9_]{0,40}$/.test(r!['cause'])) p.cause = r!['cause'];
        }
      } catch (e) {
        if (!(e instanceof ApiError) || e.status !== 404) throw e;
      }
    }
    let covered: Set<string> | undefined;
    const out: ScanProgress[] = [];
    for (const targetId of targetIds) {
      const p = byId.get(targetId);
      if (p && p.stage !== 'unknown') { out.push(p); continue; }
      covered ??= new Set((await this.getCoverage()).targets.map((t) => t.targetId));
      out.push({ ...(p ?? { targetId }), targetId, stage: covered.has(targetId) ? 'done' : 'unknown' });
    }
    return out;
  }

  /**
   * POST /v1/feedback kind "suggestion": the api's topics are feature | problem and its surfaces finding,
   * report, onboarding, settings. A 400 (an older api) falls back to a tagged comment.
   */
  async sendSuggestion(sg: Suggestion): Promise<void> {
    try {
      await this.call('POST', '/feedback', { kind: 'suggestion', topic: sg.topic === 'problem' ? 'problem' : 'feature', text: sg.text, surface: 'report' });
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 400) throw e;
      await this.call('POST', '/feedback', { kind: 'comment', text: `[${sg.topic}] ${sg.text}`, surface: 'report' });
    }
  }

  async listTeams(): Promise<Team[]> {
    return parseTeams(await this.get('/teams'));
  }

  async updateTeam(team: Team): Promise<Team> {
    const body: Record<string, unknown> = { name: team.name, channels: team.channels, notifyThreshold: team.notifyThreshold };
    if (team.onCallSlackGroup) body['onCallSlackGroup'] = team.onCallSlackGroup;
    if (team.department) body['department'] = team.department;
    return parseTeam(await this.call('PUT', `/teams/${enc(team.id)}`, body));
  }

  async listTeamMembers(): Promise<Record<string, string[]> | null> {
    const m = (await this.get('/teams') as { members?: unknown } | null)?.members;
    if (!m || typeof m !== 'object' || Array.isArray(m)) return null;
    const out: Record<string, string[]> = {};
    for (const [team, refs] of Object.entries(m as Record<string, unknown>)) out[team] = Array.isArray(refs) ? refs.filter((r): r is string => typeof r === 'string') : [];
    return out;
  }

  async createTeam(id: string, name: string): Promise<Team> {
    return parseTeam(await this.call('PUT', `/teams/${enc(id)}`, { name, channels: { email: 'members' }, notifyThreshold: 'high' }));
  }

  async deleteTeam(id: string): Promise<void> {
    await this.call('DELETE', `/teams/${enc(id)}`);
  }

  async addTeamMember(teamId: string, personRef: string): Promise<void> {
    await this.call('PUT', `/teams/${enc(teamId)}/members/${enc(personRef)}`);
  }

  async removeTeamMember(teamId: string, personRef: string): Promise<void> {
    await this.call('DELETE', `/teams/${enc(teamId)}/members/${enc(personRef)}`);
  }

  async listConnections(): Promise<Connection[]> {
    return (await this.allPages((c) => this.get(`/connections?limit=100${c ? `&cursor=${enc(c)}` : ''}`), parseConnection, 'connections')).items;
  }

  async startConnection(input: ConnectStartInput): Promise<ConnectStart> {
    return parseConnectStart(await this.post('/connections', input));
  }

  async finishConnection(input: ConnectCallbackInput): Promise<Connection> {
    return parseConnection((await this.post('/connections/callback', input) as { connection?: unknown })?.connection);
  }

  async deleteConnection(id: string): Promise<{ deactivatedTargets: string[] }> {
    const r = (await this.call('DELETE', `/connections/${enc(id)}`)) as { deactivatedTargets?: unknown };
    return { deactivatedTargets: Array.isArray(r?.deactivatedTargets) ? r.deactivatedTargets.filter((x): x is string => typeof x === 'string') : [] };
  }

  async listRemoteRepos(connectionId: string, q?: string, cursor?: string): Promise<Page<RemoteRepo>> {
    const p: [string, string][] = [['limit', '100']];
    if (q) p.push(['q', q]);
    if (cursor) p.push(['cursor', cursor]);
    return parsePage(await this.get(`/connections/${enc(connectionId)}/repos${qs(p)}`), parseRemoteRepo, 'remote repos');
  }

  async listRepos(cursor?: string): Promise<RepoPage> {
    return parsePage(await this.get(`/repos?limit=100${cursor ? `&cursor=${enc(cursor)}` : ''}`), parseRepo, 'repos');
  }

  async addRepos(items: readonly AddReposItem[]): Promise<AddReposResult> {
    return parseAddRepos(await this.post('/repos', { repos: items }));
  }

  async addRepoByUrl(input: AddByUrlInput): Promise<AddReposResult> {
    return parseAddRepos(await this.post('/repos/url', input));
  }

  async uploadFiles(name: string, files: readonly UploadFile[]): Promise<UploadResult> {
    return parseUpload(await this.post(`/repos/upload?name=${enc(name)}`, { files }));
  }

  async removeRepo(id: string): Promise<void> {
    await this.call('DELETE', `/repos/${enc(id)}`);
  }

  async updateRepo(id: string, patch: { environment?: Environment; internetFacing?: boolean; includeTestFixtures?: boolean }): Promise<Repo> {
    const body = await this.call('PUT', `/repos/${enc(id)}`, patch);
    return parseRepo((body as { repo?: unknown } | null)?.repo);
  }

  /** WP-141 "retry now": POST /v1/scans/:targetId/retry (409 scan_running, 429 retry_too_soon, 503 busy_today). */
  async rescanRepo(id: string): Promise<FirstScan> {
    const body = (await this.post(`/scans/${enc(id)}/retry`)) as { targetId?: unknown; status?: unknown } | null;
    if (!body || body.status !== 'started') throw new ApiError(502, 'Unexpected API response: scan retry', 'bad_response');
    return { status: 'started', targetIds: [typeof body.targetId === 'string' ? body.targetId : id] };
  }

  async downloadMyData(): Promise<DownloadedFile> {
    return this.downloadFile('/v1/data/export', 'application/json', 'cvecatcher-my-data', 'json');
  }

  async downloadAccessLog(): Promise<DownloadedFile> {
    return this.downloadFile('/v1/data/access-log?format=csv&limit=1000', 'text/csv', 'cvecatcher-access-log', 'csv');
  }

  /** A GET that answers with a file; the name comes from Content-Disposition, else `<fallback>-<day>.<ext>`. */
  private async downloadFile(path: string, type: string, fallback: string, ext: string): Promise<DownloadedFile> {
    const headers: Record<string, string> = { accept: type };
    const token = this.opts.getAccessToken?.();
    if (token) headers['authorization'] = `Bearer ${token}`;
    let res: Awaited<ReturnType<FetchLike>>;
    try {
      res = await this.opts.fetch(`${this.base}${path}`, { method: 'GET', headers, credentials: 'same-origin' });
    } catch {
      throw new ApiError(0, 'The API could not be reached.', 'network');
    }
    if (!res.ok) throw errorFrom(res.status, await res.json().catch(() => undefined));
    const day = (this.opts.now ?? (() => new Date()))().toISOString().slice(0, 10);
    const name = /filename="([^"]+)"/.exec(res.headers?.get('content-disposition') ?? '')?.[1] ?? `${fallback}-${day}.${ext}`;
    const data = res.arrayBuffer ? new TextDecoder().decode(await res.arrayBuffer()) : type === 'application/json' ? JSON.stringify(await res.json()) : '';
    return { name, type, data };
  }

  async getAccountDeletion(): Promise<AccountDeletion | null> {
    return parseAccountDeletion(await this.get('/data/account-deletion'));
  }

  async requestAccountDeletion(): Promise<AccountDeletion> {
    const d = parseAccountDeletion(await this.post('/data/account-deletion', { confirm: ACCOUNT_CONFIRMATION }));
    if (!d) throw new ApiError(502, 'Unexpected API response: account deletion', 'bad_response');
    return d;
  }

  async cancelAccountDeletion(): Promise<AccountDeletion> {
    const d = parseAccountDeletion(await this.call('DELETE', '/data/account-deletion'));
    if (!d) throw new ApiError(502, 'Unexpected API response: account deletion', 'bad_response');
    return d;
  }

  async setIncludeTestFixtures(id: string, include: boolean): Promise<Repo> {
    const body = await this.call('PUT', `/repos/${enc(id)}`, { includeTestFixtures: include });
    return parseRepo((body as { repo?: unknown } | null)?.repo);
  }

  async listMembers(tenantId: string): Promise<Member[]> {
    const out: Member[] = [];
    let cursor: string | null = null;
    for (let i = 0; i < 20; i++) {
      const body = await this.get(`/workspaces/${enc(tenantId)}/members?limit=200${cursor ? `&cursor=${enc(cursor)}` : ''}`);
      out.push(...parseMembers(body));
      cursor = (body as { nextCursor?: unknown }).nextCursor as string | null;
      if (typeof cursor !== 'string') break;
    }
    return out;
  }

  async setMemberRole(tenantId: string, userId: string, role: WorkspaceRole): Promise<void> {
    await this.call('PUT', `/workspaces/${enc(tenantId)}/members/${enc(userId)}`, { role });
  }

  async removeMember(tenantId: string, userId: string): Promise<void> {
    await this.call('DELETE', `/workspaces/${enc(tenantId)}/members/${enc(userId)}`);
  }

  async listInvites(tenantId: string): Promise<Invite[]> {
    return parseInvites(await this.get(`/workspaces/${enc(tenantId)}/invites`));
  }

  async createInvite(tenantId: string, email: string, role: WorkspaceRole): Promise<CreatedInvite> {
    return parseCreatedInvite(await this.post(`/workspaces/${enc(tenantId)}/invites`, { email, role }));
  }

  private async allPages<T>(fetchPage: (cursor: string | null) => Promise<unknown>, item: (x: unknown) => T, what: string): Promise<Page<T>> {
    const items: T[] = [];
    let cursor: string | null = null;
    for (let i = 0; i < 20; i++) {
      const page: Page<T> = parsePage(await fetchPage(cursor), item, what);
      items.push(...page.items);
      cursor = page.nextCursor;
      if (!cursor) break;
    }
    return { items, nextCursor: cursor };
  }
}

/** `{ error, details: { code, ... } }` (Wave 13 routes) or `{ error, code }` into an ApiError. */
export function errorFrom(status: number, body: unknown): ApiError {
  const b = (typeof body === 'object' && body !== null ? body : {}) as Record<string, unknown>;
  const details = (typeof b['details'] === 'object' && b['details'] !== null ? b['details'] : {}) as Record<string, unknown>;
  const code = typeof details['code'] === 'string' ? details['code'] : typeof b['code'] === 'string' ? b['code'] : undefined;
  const message = typeof b['error'] === 'string' ? b['error'] : `The API answered with status ${status}.`;
  return new ApiError(status, message, code, details);
}

const SCAN_STAGES: readonly ScanProgress['stage'][] = ['queued', 'fetching', 'matching', 'writing', 'done', 'failed', 'unknown'];

/** GET /v1/scan-progress: `{ items: [...] }`; unknown stages read as `unknown`, extra fields are passed through only when well-typed. */
/** An account-deletion view; null when there is none (the api answers an empty or null request). */
export function parseAccountDeletion(body: unknown): AccountDeletion | null {
  const outer = body as Record<string, unknown> | null;
  if (!outer || typeof outer !== 'object') return null;
  // The api answers `{ deletion: { id, status, ... } | null, undoWindowDays }` (apps/api routes/data-rights.ts).
  // The request's own fields at the top level are read too (older answers, the in-process mock).
  const o = ('deletion' in outer ? outer['deletion'] : outer) as Record<string, unknown> | null;
  if (!o || typeof o !== 'object' || typeof o['id'] !== 'string') return null;
  const statuses: AccountDeletion['status'][] = ['pending', 'cancelled', 'running', 'completed', 'failed'];
  if (!statuses.includes(o['status'] as AccountDeletion['status'])) return null;
  const days = typeof outer['undoWindowDays'] === 'number' ? outer['undoWindowDays'] : o['undoWindowDays'];
  return {
    id: o['id'],
    status: o['status'] as AccountDeletion['status'],
    requestedAt: typeof o['requestedAt'] === 'string' ? o['requestedAt'] : '',
    executeAfter: typeof o['executeAfter'] === 'string' ? o['executeAfter'] : '',
    undoable: o['undoable'] === true || o['status'] === 'pending',
    ...(typeof days === 'number' ? { undoWindowDays: days } : {}),
  };
}

export function parseScanProgressList(body: unknown): ScanProgress[] {
  const items = (body as { items?: unknown } | null)?.items;
  if (!Array.isArray(items)) throw new ApiError(502, 'Unexpected API response: scan progress', 'bad_response');
  return items.flatMap((raw): ScanProgress[] => {
    const r = raw as Record<string, unknown> | null;
    if (!r || typeof r['targetId'] !== 'string') return [];
    const stage = SCAN_STAGES.includes(r['stage'] as ScanProgress['stage']) ? (r['stage'] as ScanProgress['stage']) : 'unknown';
    const p: ScanProgress = { targetId: r['targetId'], stage };
    if (typeof r['detail'] === 'string') p.detail = r['detail'];
    if (typeof r['reason'] === 'string') p.reason = r['reason'];
    if (typeof r['skippedFixtures'] === 'number') p.skippedFixtures = r['skippedFixtures'];
    for (const k of ['done', 'total', 'packages'] as const) if (typeof r[k] === 'number' && Number.isFinite(r[k]) && (r[k] as number) >= 0) p[k] = r[k] as number;
    if (typeof r['cause'] === 'string' && /^[a-z][a-z0-9_]{0,40}$/.test(r['cause'])) p.cause = r['cause'];
    if (typeof r['updatedAt'] === 'string' && !Number.isNaN(Date.parse(r['updatedAt']))) p.updatedAt = r['updatedAt'];
    return [p];
  });
}
