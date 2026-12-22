/**
 * Runtime validation of /v1 responses. Strict on the fields the UI renders, tolerant of extra fields (which are
 * dropped where they could carry locked data, e.g. previews).
 */
import { GIT_PROVIDERS, type GitProviderKey } from '@cvecatcher/contracts';
import { parseFlags } from '../client/flags.js';
import type { Finding, FindingState, PriorityTier, Product, Team } from '@cvecatcher/contracts';
import {
  ApiError,
  FINDING_STATES,
  PRIORITY_TIERS,
  PRODUCT_KEYS,
  WORKSPACE_ROLES,
  type AddReposResult,
  type AuthProvider,
  type Connection,
  type ConnectStart,
  type Coverage,
  type CreatedInvite,
  type FindingCounts,
  type FindingItem,
  type FindingsPage,
  type HistoryPage,
  type Invite,
  type Member,
  type Page,
  type RemoteRepo,
  type Repo,
  type BulkResult,
  type Session,
  type SuppressionView,
  type UploadResult,
  type WorkspaceRole,
  type WorkspaceSummary,
  FEATURE_FLAG_KEYS,
  type FeatureFlagKey,
  type FlagAdmin,
  type FlagAdminRow,
  type FlagChange,
  EXPORT_COLUMNS,
  type AuditExport,
  type CheckEntry,
  type RepoTimeline,
  type AuditRow,
  type ReportScope,
  type ReportSummary,
  type DueDays,
  type DuePolicySettings,
  type ReportTrend,
  type ReportUrgency,
  SCAN_REPORT_STATUSES,
  type ScanReport,
  type ScanReportCounts,
  type ScanReportHead,
  type ScanReportPage,
  type ScanReportStatus,
} from './types.js';

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0;

function fail(what: string): never {
  throw new ApiError(502, `Unexpected API response: ${what}`, 'bad_response');
}

function obj(v: unknown, what: string): Obj {
  if (!isObj(v)) fail(`${what} is not an object`);
  return v;
}

function str(o: Obj, k: string, what: string): string {
  const v = o[k];
  if (typeof v !== 'string') fail(`${what}.${k} is not a string`);
  return v;
}

const optStr = (o: Obj, k: string): string | undefined => (typeof o[k] === 'string' ? (o[k] as string) : undefined);
const nullStr = (o: Obj, k: string): string | null => (typeof o[k] === 'string' ? (o[k] as string) : null);

function arr(o: Obj, k: string, what: string): unknown[] {
  const v = o[k];
  if (!Array.isArray(v)) fail(`${what}.${k} is not a list`);
  return v;
}

function role(v: unknown, what: string): WorkspaceRole {
  if (!WORKSPACE_ROLES.includes(v as WorkspaceRole)) fail(`${what} role`);
  return v as WorkspaceRole;
}

function countMap<K extends string>(v: unknown, keys: readonly K[], what: string): Partial<Record<K, number>> {
  if (v === undefined) return {};
  const o = obj(v, what);
  const out: Partial<Record<K, number>> = {};
  for (const k of keys) {
    const n = o[k];
    if (n === undefined) continue;
    if (!isCount(n)) fail(`${what}.${k} is not a count`);
    out[k] = n;
  }
  return out;
}

function nextCursor(o: Obj, what: string): string | null {
  const next = o['nextCursor'] ?? null;
  if (next !== null && typeof next !== 'string') fail(`${what}.nextCursor`);
  return next;
}

export function parseSuppression(v: unknown): SuppressionView | null {
  if (v === null || v === undefined) return null;
  const s = obj(v, 'suppression');
  const kind = str(s, 'kind', 'suppression');
  if (kind !== 'snooze' && kind !== 'accepted-risk' && kind !== 'not-affected') fail('suppression.kind');
  const out: SuppressionView = { kind, reason: optStr(s, 'reason') ?? '', at: optStr(s, 'at') ?? '' };
  const until = optStr(s, 'until');
  if (until) out.until = until;
  const j = optStr(s, 'justification');
  if (j) out.justification = j as NonNullable<SuppressionView['justification']>;
  return out;
}

export function parseFinding(v: unknown): FindingItem {
  const f = obj(v, 'finding');
  str(f, 'id', 'finding');
  str(f, 'advisoryId', 'finding');
  const state = str(f, 'state', 'finding');
  if (!FINDING_STATES.includes(state as FindingState)) fail(`finding.state "${state}"`);
  const asset = obj(f['asset'], 'finding.asset');
  str(asset, 'name', 'finding.asset');
  str(asset, 'version', 'finding.asset');
  const owner = obj(f['owner'], 'finding.owner');
  str(owner, 'teamId', 'finding.owner');
  str(owner, 'resolvedBy', 'finding.owner');
  const priority = obj(f['priority'], 'finding.priority');
  if (!PRIORITY_TIERS.includes(priority['tier'] as PriorityTier)) fail('finding.priority.tier');
  if (typeof priority['score'] !== 'number') fail('finding.priority.score');
  obj(priority['factors'], 'finding.priority.factors');
  if (!Array.isArray(f['aliases'])) fail('finding.aliases');
  const out = { ...(f as unknown as Finding) } as FindingItem;
  if ('suppression' in f) out.suppression = parseSuppression(f['suppression']);
  // The files of the finding's row (detail route only); malformed entries are dropped.
  if (Array.isArray(f['files'])) {
    out.files = (f['files'] as unknown[]).flatMap((x) => {
      const o = (x ?? {}) as Record<string, unknown>;
      if (typeof o['findingId'] !== 'string' || !FINDING_STATES.includes(o['state'] as FindingState)) return [];
      return [{ findingId: o['findingId'], manifestPath: typeof o['manifestPath'] === 'string' ? o['manifestPath'] : null, state: o['state'] as FindingState }];
    });
  } else delete out.files;
  return out;
}

export function parseFindingsPage(v: unknown): FindingsPage {
  const o = obj(v, 'findings page');
  return { items: arr(o, 'items', 'findings page').map(parseFinding), nextCursor: nextCursor(o, 'findings page') };
}

export function parseCounts(v: unknown): FindingCounts {
  const o = obj(v, 'counts');
  if (!isCount(o['total'])) fail('counts.total');
  if (!isCount(o['kev'])) fail('counts.kev');
  const out: FindingCounts = {
    total: o['total'],
    kev: o['kev'],
    byState: countMap(o['byState'], FINDING_STATES, 'counts.byState'),
    byPriority: countMap(o['byPriority'], PRIORITY_TIERS, 'counts.byPriority'),
  };
  if (o['byTeam'] !== undefined) {
    const bt = obj(o['byTeam'], 'counts.byTeam');
    out.byTeam = countMap(bt, Object.keys(bt).sort(), 'counts.byTeam') as Record<string, number>;
  }
  return out;
}

export function parseHistory(v: unknown): HistoryPage {
  const o = obj(v, 'history');
  const state = str(o, 'state', 'history');
  if (!FINDING_STATES.includes(state as FindingState)) fail('history.state');
  const cur = isObj(o['current']) ? o['current'] : {};
  const assignment = isObj(cur['assignment']) && isObj(cur['assignment']['assignee']) ? { assignee: cur['assignment']['assignee'] as { teamId?: string; userId?: string } } : null;
  return {
    findingId: str(o, 'findingId', 'history'),
    state: state as FindingState,
    current: { suppression: parseSuppression(cur['suppression']), assignment },
    items: arr(o, 'items', 'history').map((e) => {
      const ev = obj(e, 'history event');
      // The api nests an assignment's target under `assignee`; the page reads teamId / userId.
      if (isObj(ev['assignee'])) {
        const a = ev['assignee'];
        if (typeof a['teamId'] === 'string') ev['teamId'] = a['teamId'];
        if (typeof a['userId'] === 'string') ev['userId'] = a['userId'];
      }
      // The api nests a decision under `suppression` (kind, until, justification, reason); the page
      // reads them flat. Without this an earlier decision showed as "suppressed it" with its reason lost.
      if (isObj(ev['suppression'])) {
        const s = ev['suppression'];
        for (const k of ['kind', 'until', 'justification', 'reason'] as const) if (typeof s[k] === 'string' && ev[k] === undefined) ev[k] = s[k];
      }
      return { ...ev, id: str(ev, 'id', 'history event'), type: str(ev, 'type', 'history event'), at: str(ev, 'at', 'history event') };
    }),
    nextCursor: nextCursor(o, 'history'),
  };
}

export function parseBulk(v: unknown): BulkResult {
  const o = obj(v, 'bulk result');
  const results = arr(o, 'results', 'bulk result').map((r) => {
    const x = obj(r, 'bulk item');
    const id = str(x, 'id', 'bulk item');
    if (x['ok'] === true) return { id, ok: true as const };
    return { id, ok: false as const, status: typeof x['status'] === 'number' ? x['status'] : 500, code: optStr(x, 'code') ?? 'internal', error: optStr(x, 'error') ?? 'failed' };
  });
  const succeeded = results.filter((r) => r.ok).length;
  return { results, succeeded, failed: results.length - succeeded };
}

export function parseTeams(v: unknown): Team[] {
  const o = obj(v, 'teams');
  return arr(o, 'teams', 'teams').map(parseTeam);
}

export function parseTeam(t: unknown): Team {
  const team = obj(t, 'team');
  str(team, 'id', 'team');
  str(team, 'name', 'team');
  if (!isObj(team['channels'])) fail('team.channels');
  return team as unknown as Team;
}

/**
 * GET /v1/me. The hosted route answers user/workspaces/session/csrfToken; older deployments answered
 * {tenantName, products, roles}. Products are optional here: the client resolves them separately when absent.
 */
export function parseMe(v: unknown): Omit<Session, 'products' | 'entitlementsKnown'> & { products?: Product[] } {
  const o = obj(v, 'session');
  const roles = Array.isArray(o['roles']) ? o['roles'].filter((r): r is string => typeof r === 'string') : [];
  const workspaces: WorkspaceSummary[] = Array.isArray(o['workspaces'])
    ? o['workspaces'].map((w) => {
        const x = obj(w, 'workspace');
        return { tenantId: str(x, 'tenantId', 'workspace'), name: nullStr(x, 'name'), role: role(x['role'], 'workspace'), joinedAt: optStr(x, 'joinedAt') ?? '', current: x['current'] === true };
      })
    : [];
  const current = workspaces.find((w) => w.current);
  const session = isObj(o['session']) ? o['session'] : undefined;
  const out: ReturnType<typeof parseMe> = {
    tenantId: optStr(o, 'tenantId') ?? (session ? optStr(session, 'tenantId') : undefined) ?? '',
    tenantName: optStr(o, 'tenantName') ?? current?.name ?? '',
    roles,
    workspaces,
    flags: parseFlags(o['flags']),
  };
  if (Array.isArray(o['products'])) out.products = o['products'].filter((p): p is Product => PRODUCT_KEYS.includes(p as Product));
  if (isObj(o['user'])) {
    const u = o['user'];
    out.user = { id: str(u, 'id', 'user'), email: optStr(u, 'email') ?? '', displayName: optStr(u, 'displayName') ?? '', emailVerified: u['emailVerified'] === true };
  }
  if (session && session['role'] !== undefined) out.role = role(session['role'], 'session');
  else if (current) out.role = current.role;
  const csrf = optStr(o, 'csrfToken');
  if (csrf) out.csrfToken = csrf;
  const personRef = optStr(o, 'personRef');
  if (personRef) out.personRef = personRef;
  if (isObj(o['gitHosts'])) {
    const g = o['gitHosts'];
    const hosts: Partial<Record<GitProviderKey, boolean>> = {};
    for (const k of GIT_PROVIDERS) if (typeof g[k] === 'boolean') hosts[k] = g[k];
    out.gitHosts = hosts;
  }
  return out;
}

export function parseProviders(v: unknown): AuthProvider[] {
  const o = obj(v, 'providers');
  return arr(o, 'providers', 'providers').map((p) => {
    const x = obj(p, 'provider');
    const host = optStr(x, 'host');
    return { key: str(x, 'key', 'provider'), ...(host ? { host } : {}) };
  });
}

export function parseMembers(v: unknown): Member[] {
  const o = obj(v, 'members');
  return arr(o, 'members', 'members').map((m) => {
    const x = obj(m, 'member');
    const out: Member = { userId: str(x, 'userId', 'member'), role: role(x['role'], 'member'), joinedAt: optStr(x, 'joinedAt') ?? '', displayName: nullStr(x, 'displayName') };
    if ('email' in x) out.email = nullStr(x, 'email');
    const personRef = optStr(x, 'personRef');
    if (personRef) out.personRef = personRef;
    return out;
  });
}

export function parseInvite(v: unknown): Invite {
  const x = obj(v, 'invite');
  return { id: str(x, 'id', 'invite'), email: nullStr(x, 'email'), role: role(x['role'], 'invite'), createdAt: optStr(x, 'createdAt') ?? '', expiresAt: str(x, 'expiresAt', 'invite') };
}

export function parseInvites(v: unknown): Invite[] {
  return arr(obj(v, 'invites'), 'invites', 'invites').map(parseInvite);
}

export function parseCreatedInvite(v: unknown): CreatedInvite {
  const o = obj(v, 'created invite');
  return { invite: parseInvite(o['invite']), inviteUrl: str(o, 'inviteUrl', 'created invite'), emailed: o['emailed'] === true };
}

export function parseConnection(v: unknown): Connection {
  const c = obj(v, 'connection');
  return {
    id: str(c, 'id', 'connection'),
    provider: str(c, 'provider', 'connection') as Connection['provider'],
    host: nullStr(c, 'host'),
    auth: str(c, 'auth', 'connection') as Connection['auth'],
    account: str(c, 'account', 'connection'),
    createdAt: optStr(c, 'createdAt') ?? '',
  };
}

export function parsePage<T>(v: unknown, item: (x: unknown) => T, what: string): Page<T> {
  const o = obj(v, what);
  return { items: arr(o, 'items', what).map(item), nextCursor: nextCursor(o, what) };
}

export function parseConnectStart(v: unknown): ConnectStart {
  const o = obj(v, 'connect start');
  const flow = str(o, 'flow', 'connect start');
  if (flow === 'redirect') return { flow, provider: str(o, 'provider', 'connect start') as Connection['provider'], url: str(o, 'url', 'connect start'), expiresAt: optStr(o, 'expiresAt') ?? '' };
  if (flow === 'form') {
    return {
      flow,
      provider: str(o, 'provider', 'connect start') as Connection['provider'],
      fields: arr(o, 'fields', 'connect start').map((f) => {
        const x = obj(f, 'field');
        const name = str(x, 'name', 'field');
        if (name !== 'token' && name !== 'host') fail('field.name');
        return { name, label: str(x, 'label', 'field'), required: x['required'] === true, secret: x['secret'] === true };
      }),
    };
  }
  if (flow === 'created') {
    const out: ConnectStart = { flow, connection: parseConnection(o['connection']) };
    if (isObj(o['deployKey'])) out.deployKey = { publicKey: str(o['deployKey'], 'publicKey', 'deployKey'), fingerprint: str(o['deployKey'], 'fingerprint', 'deployKey') };
    return out;
  }
  return fail(`connect start flow "${flow}"`);
}

export function parseRemoteRepo(v: unknown): RemoteRepo {
  const r = obj(v, 'remote repo');
  return {
    provider: str(r, 'provider', 'remote repo') as RemoteRepo['provider'],
    fullName: str(r, 'fullName', 'remote repo'),
    defaultBranch: optStr(r, 'defaultBranch') ?? '',
    private: r['private'] === true,
    archived: r['archived'] === true,
    webUrl: optStr(r, 'webUrl') ?? '',
    alreadyAdded: r['alreadyAdded'] === true,
    targetId: nullStr(r, 'targetId'),
  };
}

export function parseRepo(v: unknown): Repo {
  const r = obj(v, 'repo');
  return {
    id: str(r, 'id', 'repo'),
    kind: r['kind'] === 'upload' ? 'upload' : 'repo',
    provider: (optStr(r, 'provider') ?? 'github') as Repo['provider'],
    host: nullStr(r, 'host'),
    ref: str(r, 'ref', 'repo'),
    defaultBranch: nullStr(r, 'defaultBranch'),
    environment: (optStr(r, 'environment') ?? 'prod') as Repo['environment'],
    internetFacing: r['internetFacing'] === true,
    connectionId: nullStr(r, 'connectionId'),
    vendoredScan: r['vendoredScan'] === true,
    // Present only when the api has repository scan settings / progress.
    ...(typeof r['includeTestFixtures'] === 'boolean' ? { includeTestFixtures: r['includeTestFixtures'] } : {}),
    ...(typeof r['private'] === 'boolean' || r['private'] === null ? { private: r['private'] as boolean | null } : {}),
    ...(typeof r['skippedTestFixtures'] === 'number' ? { skippedTestFixtures: r['skippedTestFixtures'] } : {}),
  };
}

export function parseAddRepos(v: unknown): AddReposResult {
  const o = obj(v, 'add repos');
  const fs = isObj(o['firstScan']) ? o['firstScan'] : {};
  const status = fs['status'];
  return {
    added: arr(o, 'added', 'add repos').map(parseRepo),
    skipped: (Array.isArray(o['skipped']) ? o['skipped'] : []).map((s) => {
      const x = obj(s, 'skipped repo');
      const targetId = optStr(x, 'targetId');
      const connectionId = optStr(x, 'connectionId');
      return { fullName: optStr(x, 'fullName') ?? '', reason: optStr(x, 'reason') ?? 'skipped', ...(targetId ? { targetId } : {}), ...(connectionId ? { connectionId } : {}) };
    }),
    firstScan: {
      status: status === 'started' || status === 'already_started' || status === 'not_configured' || status === 'failed' ? status : 'failed',
      targetIds: Array.isArray(fs['targetIds']) ? fs['targetIds'].filter((t): t is string => typeof t === 'string') : [],
    },
  };
}

export function parseUpload(v: unknown): UploadResult {
  const o = obj(v, 'upload result');
  const u = obj(o['upload'], 'upload result.upload');
  return {
    target: parseRepo(o['target']),
    created: o['created'] === true,
    upload: {
      outcome: optStr(u, 'outcome') ?? 'stored',
      components: isCount(u['components']) ? u['components'] : 0,
      coverageGaps: Array.isArray(u['coverageGaps']) ? u['coverageGaps'].filter((g): g is string => typeof g === 'string') : [],
      detectRequested: u['detectRequested'] === true,
    },
  };
}

const num = (v: unknown, what: string): number => (typeof v === 'number' && Number.isFinite(v) ? v : fail(what));

export function parseCoverage(v: unknown): Coverage {
  const o = obj(v, 'coverage');
  const s = obj(o['summary'], 'coverage.summary');
  return {
    summary: { targets: num(s['targets'], 'coverage.summary.targets'), total: num(s['total'], 'coverage.summary.total'), checked: num(s['checked'], 'coverage.summary.checked'), ratio: num(s['ratio'], 'coverage.summary.ratio') },
    targets: arr(o, 'targets', 'coverage').map((t) => {
      const x = obj(t, 'coverage target');
      return {
        targetId: str(x, 'targetId', 'coverage target'),
        scanId: optStr(x, 'scanId') ?? '',
        recordedAt: str(x, 'recordedAt', 'coverage target'),
        total: num(x['total'], 'coverage target.total'),
        checked: num(x['checked'], 'coverage target.checked'),
        ratio: num(x['ratio'], 'coverage target.ratio'),
        byEcosystem: (Array.isArray(x['byEcosystem']) ? x['byEcosystem'] : []).map((e) => {
          const y = obj(e, 'ecosystem coverage');
          return { key: str(y, 'key', 'ecosystem coverage'), total: num(y['total'], 'eco.total'), checked: num(y['checked'], 'eco.checked'), ratio: num(y['ratio'], 'eco.ratio') };
        }),
        gaps: (Array.isArray(x['gaps']) ? x['gaps'] : []).map((g) => {
          const y = obj(g, 'coverage gap');
          return { kind: str(y, 'kind', 'coverage gap'), ecosystem: nullStr(y, 'ecosystem'), basename: nullStr(y, 'basename'), entries: isCount(y['entries']) ? y['entries'] : 0, components: isCount(y['components']) ? y['components'] : 0 };
        }),
      };
    }),
  };
}

export function parseUrl(v: unknown, what: string): { url: string } {
  return { url: str(obj(v, what), 'url', what) };
}

/** GET /v1/admin/flags. Unknown flags (a newer API) are dropped. */
export function parseFlagAdmin(v: unknown): FlagAdmin {
  const o = obj(v, 'flags');
  const known = (f: unknown): f is FeatureFlagKey => typeof f === 'string' && (FEATURE_FLAG_KEYS as readonly string[]).includes(f);
  const tri = (x: unknown): boolean | null => (x === true ? true : x === false ? false : null);
  const flags: FlagAdminRow[] = arr(o, 'flags', 'flags').flatMap((r) => {
    const x = obj(r, 'flag');
    if (!known(x['flag'])) return [];
    const overrides = Array.isArray(x['overrides'])
      ? x['overrides'].map((ov) => {
          const y = obj(ov, 'override');
          return { tenantId: str(y, 'tenantId', 'override'), enabled: y['enabled'] === true, by: optStr(y, 'by') ?? '', at: optStr(y, 'at') ?? '' };
        })
      : [];
    const updatedAt = optStr(x, 'updatedAt');
    return [{ flag: x['flag'], default: x['default'] === true, global: tri(x['global']), effective: x['effective'] === true, overrides, ...(updatedAt ? { updatedAt } : {}) }];
  });
  const changes: FlagChange[] = (Array.isArray(o['changes']) ? o['changes'] : []).flatMap((c) => {
    const x = obj(c, 'change');
    if (!known(x['flag'])) return [];
    const tenantId = optStr(x, 'tenantId');
    return [{ flag: x['flag'], ...(tenantId ? { tenantId } : {}), from: tri(x['from']), to: tri(x['to']), by: optStr(x, 'by') ?? '', at: optStr(x, 'at') ?? '' }];
  });
  return { flags, changes };
}

// ---------------------------------------------------------------- WP-115 reports

const optNum = (v: unknown, what: string): number | null => (v === null || v === undefined ? null : num(v, what));
const bool = (v: unknown, what: string): boolean => (typeof v === 'boolean' ? v : fail(what));
const tier = (v: unknown, what: string): PriorityTier => (PRIORITY_TIERS.includes(v as PriorityTier) ? (v as PriorityTier) : fail(what));
const list = (v: unknown, what: string): unknown[] => (Array.isArray(v) ? v : fail(`${what} is not a list`));

function parseScope(v: unknown): ReportScope {
  const o = obj(v, 'report scope');
  if (o['kind'] === 'workspace') return { kind: 'workspace' };
  if (o['kind'] === 'repo') return { kind: 'repo', targetId: str(o, 'targetId', 'report scope'), ref: str(o, 'ref', 'report scope') };
  return fail('report scope.kind');
}

function parseUrgency(v: unknown): ReportUrgency {
  const o = obj(v, 'urgency');
  return {
    score: num(o['score'], 'urgency.score'),
    exploited: bool(o['exploited'], 'urgency.exploited'),
    epss: optNum(o['epss'], 'urgency.epss'),
    since: str(o, 'since', 'urgency'),
    dueAt: nullStr(o, 'dueAt'),
    overdueDays: num(o['overdueDays'], 'urgency.overdueDays'),
    daysLeft: optNum(o['daysLeft'], 'urgency.daysLeft'),
  };
}

export function parseReportSummary(v: unknown): ReportSummary {
  const o = obj(v, 'report summary');
  const t = obj(o['tiles'], 'report tiles');
  const bp = obj(o['byPriority'], 'report byPriority');
  const cov = o['coverage'] === null || o['coverage'] === undefined ? null : obj(o['coverage'], 'report coverage');
  const ch = obj(o['changes'], 'report changes');
  const g = obj(o['goals'], 'report goals');
  const dp = obj(o['duePolicy'] ?? {}, 'report duePolicy');
  const exploitation: ReportSummary['exploitation'] = {};
  for (const [id, x] of Object.entries(obj(o['exploitation'] ?? {}, 'report exploitation'))) {
    const e = obj(x, 'exploitation');
    exploitation[id] = { kev: bool(e['kev'], 'exploitation.kev'), ...(typeof e['kevSince'] === 'string' ? { kevSince: e['kevSince'] } : {}), ...(typeof e['epss'] === 'number' ? { epss: e['epss'] } : {}) };
  }
  return {
    generatedAt: str(o, 'generatedAt', 'report summary'),
    scope: parseScope(o['scope']),
    tiles: { open: num(t['open'], 'tiles.open'), exploited: num(t['exploited'], 'tiles.exploited'), withFix: optNum(t['withFix'], 'tiles.withFix'), coverage: optNum(t['coverage'], 'tiles.coverage'), notChecked: num(t['notChecked'], 'tiles.notChecked') },
    byPriority: Object.fromEntries(PRIORITY_TIERS.map((k) => [k, num(bp[k] ?? 0, `byPriority.${k}`)])) as Record<PriorityTier, number>,
    suppressed: isCount(o['suppressed']) ? o['suppressed'] : 0,
    coverage: cov
      ? {
          total: num(cov['total'], 'coverage.total'),
          checked: num(cov['checked'], 'coverage.checked'),
          ratio: num(cov['ratio'], 'coverage.ratio'),
          byEcosystem: list(cov['byEcosystem'], 'coverage.byEcosystem').map((e) => {
            const y = obj(e, 'ecosystem');
            return { key: str(y, 'key', 'ecosystem'), total: num(y['total'], 'eco.total'), checked: num(y['checked'], 'eco.checked'), ratio: num(y['ratio'], 'eco.ratio') };
          }),
        }
      : null,
    gaps: list(o['gaps'], 'report gaps').map((x) => {
      const y = obj(x, 'gap');
      return { targetId: str(y, 'targetId', 'gap'), ref: str(y, 'ref', 'gap'), kind: str(y, 'kind', 'gap'), ecosystem: nullStr(y, 'ecosystem'), basename: nullStr(y, 'basename'), entries: isCount(y['entries']) ? y['entries'] : 0, components: isCount(y['components']) ? y['components'] : 0 };
    }),
    freshness: list(o['freshness'] ?? [], 'report freshness').map((x) => {
      const y = obj(x, 'freshness');
      return { source: str(y, 'source', 'freshness'), fetchedAt: str(y, 'fetchedAt', 'freshness'), ageHours: num(y['ageHours'], 'freshness.ageHours'), stale: bool(y['stale'], 'freshness.stale') };
    }),
    staleAfterHours: typeof o['staleAfterHours'] === 'number' ? o['staleAfterHours'] : 48,
    topUpgrades: list(o['topUpgrades'], 'report topUpgrades').map((x) => {
      const y = obj(x, 'upgrade');
      const bump = y['bump'];
      if (bump !== 'patch' && bump !== 'minor' && bump !== 'major') fail('upgrade.bump');
      const pr = optStr(y, 'prUrl');
      return {
        packageName: str(y, 'packageName', 'upgrade'),
        ecosystem: optStr(y, 'ecosystem') ?? '',
        from: list(y['from'], 'upgrade.from').filter((s): s is string => typeof s === 'string'),
        to: str(y, 'to', 'upgrade'),
        bump,
        withinConstraint: y['withinConstraint'] === true,
        fixes: num(y['fixes'], 'upgrade.fixes'),
        kev: y['kev'] === true,
        findingIds: list(y['findingIds'], 'upgrade.findingIds').filter((s): s is string => typeof s === 'string'),
        repos: list(y['repos'] ?? [], 'upgrade.repos').filter((s): s is string => typeof s === 'string'),
        ...(pr ? { prUrl: pr } : {}),
      };
    }),
    locked: list(o['locked'] ?? [], 'report locked').filter((p): p is Product => PRODUCT_KEYS.includes(p as Product)),
    repos: list(o['repos'], 'report repos').map((x) => {
      const y = obj(x, 'report repo');
      return { targetId: str(y, 'targetId', 'report repo'), ref: str(y, 'ref', 'report repo'), lastScanAt: nullStr(y, 'lastScanAt'), previousScanAt: nullStr(y, 'previousScanAt') };
    }),
    changes: {
      newSinceLastScan: num(ch['newSinceLastScan'], 'changes.newSinceLastScan'),
      fixedSinceLastScan: num(ch['fixedSinceLastScan'], 'changes.fixedSinceLastScan'),
      fixed: list(ch['fixed'], 'changes.fixed').map((x) => {
        const y = obj(x, 'fixed finding');
        return { findingId: str(y, 'findingId', 'fixed'), advisoryId: str(y, 'advisoryId', 'fixed'), packageName: str(y, 'packageName', 'fixed'), version: str(y, 'version', 'fixed'), targetRef: str(y, 'targetRef', 'fixed'), tier: tier(y['tier'], 'fixed.tier'), fixedAt: str(y, 'fixedAt', 'fixed') };
      }),
    },
    fixFirst: list(o['fixFirst'], 'report fixFirst').map((x) => {
      const y = obj(x, 'fix first');
      const fv = optStr(y, 'fixVersion');
      return {
        findingId: str(y, 'findingId', 'fix first'),
        advisoryId: str(y, 'advisoryId', 'fix first'),
        packageName: str(y, 'packageName', 'fix first'),
        version: str(y, 'version', 'fix first'),
        targetRef: str(y, 'targetRef', 'fix first'),
        tier: tier(y['tier'], 'fixFirst.tier'),
        firstSeenAt: str(y, 'firstSeenAt', 'fix first'),
        isNew: y['isNew'] === true,
        ...(fv ? { fixVersion: fv } : {}),
        urgency: parseUrgency(y['urgency']),
      };
    }),
    exploitation,
    goals: { exploitedOpen: num(g['exploitedOpen'], 'goals.exploitedOpen'), exploitedTotal: num(g['exploitedTotal'], 'goals.exploitedTotal'), fixedThisWeek: num(g['fixedThisWeek'], 'goals.fixedThisWeek'), overdue: num(g['overdue'], 'goals.overdue') },
    duePolicy: {
      exploited: typeof dp['exploited'] === 'number' ? dp['exploited'] : 2,
      critical: optNum(dp['critical'], 'due.critical'),
      high: optNum(dp['high'], 'due.high'),
      medium: optNum(dp['medium'], 'due.medium'),
      low: optNum(dp['low'], 'due.low'),
    },
  };
}

function parseDueDays(v: unknown, what: string): DueDays {
  const o = obj(v, what);
  return { exploited: num(o['exploited'], `${what}.exploited`), critical: optNum(o['critical'], `${what}.critical`), high: optNum(o['high'], `${what}.high`), medium: optNum(o['medium'], `${what}.medium`), low: optNum(o['low'], `${what}.low`) };
}

/** GET/PUT /v1/settings/due-policy */
export function parseDuePolicySettings(v: unknown): DuePolicySettings {
  const o = obj(v, 'due policy');
  return { policy: parseDueDays(o['policy'], 'due policy'), isDefault: o['isDefault'] === true, defaultPolicy: parseDueDays(o['defaultPolicy'], 'default due policy') };
}

export function parseReportTrend(v: unknown): ReportTrend {
  const o = obj(v, 'report trend');
  return {
    generatedAt: str(o, 'generatedAt', 'report trend'),
    scope: parseScope(o['scope']),
    weeks: list(o['weeks'], 'trend weeks').map((x) => {
      const y = obj(x, 'trend week');
      return { weekStart: str(y, 'weekStart', 'trend week'), opened: num(y['opened'], 'week.opened'), fixed: num(y['fixed'], 'week.fixed') };
    }),
    streakWeeks: num(o['streakWeeks'], 'trend.streakWeeks'),
  };
}

export function parseCheckEntry(v: unknown): CheckEntry {
  const o = obj(v, 'check');
  const counts = obj(o['counts'], 'check.counts');
  const ids = (k: string) => arr(o, k, 'check').map((x) => (typeof x === 'string' ? x : fail(`check.${k}`)));
  return {
    checkId: str(o, 'checkId', 'check'),
    checkedAt: str(o, 'checkedAt', 'check'),
    revision: nullStr(o, 'revision'),
    first: o['first'] === true,
    counts: { open: num(counts['open'], 'check.counts.open'), exploited: num(counts['exploited'], 'check.counts.exploited') },
    newCount: num(o['newCount'], 'check.newCount'),
    fixedCount: num(o['fixedCount'], 'check.fixedCount'),
    newFindingIds: ids('newFindingIds'),
    fixedFindingIds: ids('fixedFindingIds'),
    quiet: o['quiet'] === true,
  };
}

/** GET /v1/repos/:repo/timeline */
export function parseRepoTimeline(v: unknown): RepoTimeline {
  const o = obj(v, 'timeline');
  const repo = obj(o['repo'], 'timeline.repo');
  return {
    generatedAt: str(o, 'generatedAt', 'timeline'),
    repo: { targetId: str(repo, 'targetId', 'timeline.repo'), ref: str(repo, 'ref', 'timeline.repo') },
    entries: arr(o, 'entries', 'timeline').map(parseCheckEntry),
    nextCheckAt: nullStr(o, 'nextCheckAt'),
    exact: o['exact'] === true,
  };
}

export function parseAuditExport(v: unknown): AuditExport {
  const o = obj(v, 'audit export');
  return {
    generatedAt: str(o, 'generatedAt', 'audit export'),
    scope: parseScope(o['scope']),
    rows: list(o['rows'], 'audit rows').map((x) => {
      const y = obj(x, 'audit row');
      str(y, 'findingId', 'audit row');
      const row = {} as AuditRow;
      for (const c of EXPORT_COLUMNS) {
        const cell = y[c];
        row[c] = typeof cell === 'string' || typeof cell === 'number' || typeof cell === 'boolean' ? cell : null;
      }
      return row;
    }),
  };
}

// ---------------------------------------------------------------- saved scan reports

function count(o: Obj, k: string, what: string): number {
  const v = o[k];
  if (!isCount(v)) fail(`${what}.${k} is not a count`);
  return v;
}

const strList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);

function parseScanReportCounts(v: unknown): ScanReportCounts {
  const o = obj(v, 'report.counts');
  const w = 'report.counts';
  const byTier = countMap(o['openByTier'], PRIORITY_TIERS, 'report.counts.openByTier');
  return {
    found: count(o, 'found', w), open: count(o, 'open', w), snoozed: count(o, 'snoozed', w), accepted: count(o, 'accepted', w),
    notAffected: count(o, 'notAffected', w), fixed: count(o, 'fixed', w), exploitedOpen: count(o, 'exploitedOpen', w), notChecked: count(o, 'notChecked', w),
    openByTier: { critical: byTier.critical ?? 0, high: byTier.high ?? 0, medium: byTier.medium ?? 0, low: byTier.low ?? 0 },
  };
}

export function parseScanReportHead(v: unknown): ScanReportHead {
  const o = obj(v, 'report');
  const cov = o['coverage'] === null || o['coverage'] === undefined ? null : obj(o['coverage'], 'report.coverage');
  return {
    id: str(o, 'id', 'report'),
    targetId: str(o, 'targetId', 'report'),
    targetRef: str(o, 'targetRef', 'report'),
    scannedAt: str(o, 'scannedAt', 'report'),
    revision: nullStr(o, 'revision'),
    coverage: cov ? { checked: count(cov, 'checked', 'report.coverage'), total: count(cov, 'total', 'report.coverage') } : null,
    counts: parseScanReportCounts(o['counts']),
    missing: isCount(o['missing']) ? o['missing'] : 0,
  };
}

export function parseScanReportPage(v: unknown): ScanReportPage {
  const o = obj(v, 'reports');
  return { items: arr(o, 'items', 'reports').map(parseScanReportHead), nextBefore: nullStr(o, 'nextBefore') };
}

export function parseScanReport(v: unknown): ScanReport {
  const o = obj(v, 'report');
  return {
    ...parseScanReportHead(o),
    findings: arr(o, 'findings', 'report').map((x) => {
      const f = obj(x, 'report finding');
      const tier = str(f, 'tier', 'report finding');
      if (!PRIORITY_TIERS.includes(tier as PriorityTier)) fail('report finding.tier');
      const status = str(f, 'status', 'report finding');
      if (!SCAN_REPORT_STATUSES.includes(status as ScanReportStatus)) fail('report finding.status');
      return {
        advisoryId: str(f, 'advisoryId', 'report finding'),
        aliases: strList(f['aliases']),
        packageName: str(f, 'packageName', 'report finding'),
        version: str(f, 'version', 'report finding'),
        ecosystem: nullStr(f, 'ecosystem'),
        files: strList(f['files']),
        tier: tier as PriorityTier,
        exploited: f['exploited'] === true,
        fixVersion: nullStr(f, 'fixVersion'),
        status: status as ScanReportStatus,
        teamIds: strList(f['teamIds']),
        findingIds: strList(f['findingIds']),
      };
    }),
    gaps: arr(o, 'gaps', 'report').map((x) => {
      const g = obj(x, 'report gap');
      return { kind: str(g, 'kind', 'report gap'), entries: count(g, 'entries', 'report gap'), components: count(g, 'components', 'report gap'), files: strList(g['files']), ecosystems: strList(g['ecosystems']) };
    }),
  };
}
