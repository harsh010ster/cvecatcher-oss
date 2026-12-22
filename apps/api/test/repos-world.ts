/**
 * WP-91 test world: the shared API world (helpers.ts) plus the connection and repo routes mounted on their own server,
 * with contract fakes for connections, hosts, plans and an in-memory RepoTargetStore. Hermetic: no network, no DNS.
 */
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import type { RemoteRepo, Target, TenantContext, TenantId } from '@cvecatcher/contracts';
import { FakeGitConnectionStore, FakeGitHostClient, FakeGitHostRegistry, FakeLimitGuard, InMemorySecretStore, tenantContext, T } from '@cvecatcher/contracts/fakes';
import type { ApiDeps } from '../src/deps.js';
import { Router, type Route } from '../src/router.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { connectionRoutes, type ConnectExchanger, type ConnectionRouteDeps } from '../src/routes/connections.js';
import { repoRoutes, type GitUrlProbe, type RepoTargetStore, type ScanStarter } from '../src/routes/repos.js';
import type { UploadIngestor } from '../src/routes/uploads.js';
import { startWorld, tokenFor, type World } from './helpers.js';

export const OTHER = 't-other' as TenantId;
export const STATE_SECRET = 'state-secret-0123456789abcdef0123456789';

export class InMemoryRepoTargets implements RepoTargetStore {
  readonly rows = new Map<string, Target>();
  readonly inactive = new Set<string>();
  private k(ctx: TenantContext, id: string) { return `${ctx.tenantId}\0${id}`; }
  async list(ctx: TenantContext) { return [...this.rows.entries()].filter(([k, t]) => t.tenantId === ctx.tenantId && !this.inactive.has(k)).map(([, t]) => t); }
  async get(ctx: TenantContext, id: string) { const k = this.k(ctx, id); return this.inactive.has(k) ? null : (this.rows.get(k) ?? null); }
  async upsert(ctx: TenantContext, t: Target) { const k = this.k(ctx, t.id); this.rows.set(k, structuredClone(t)); this.inactive.delete(k); }
  async deactivate(ctx: TenantContext, id: string) { if (this.rows.has(this.k(ctx, id))) this.inactive.add(this.k(ctx, id)); }
}

export class DeletableSecretStore extends InMemorySecretStore {
  readonly deleted: string[] = [];
  async delete(t: TenantId, n: string) { this.deleted.push(`${t}/${n}`); return true; }
}

export class RecordingScans implements ScanStarter {
  readonly started: string[][] = [];
  fail = false;
  async startScan(_ctx: TenantContext, ids: string[]) {
    if (this.fail) throw new Error('temporal down');
    this.started.push([...ids]);
    return 'started' as const;
  }
}

export const remote = (provider: RemoteRepo['provider'], fullName: string, over: Partial<RemoteRepo> = {}): RemoteRepo => ({
  provider, fullName, defaultBranch: 'main', private: true, archived: false, webUrl: `https://example.invalid/${fullName}`, ...over,
});

export interface RepoWorld extends World {
  connections: FakeGitConnectionStore;
  github: FakeGitHostClient;
  gitlab: FakeGitHostClient;
  plans: FakeLimitGuard;
  repoTargets: InMemoryRepoTargets;
  secrets: DeletableSecretStore;
  scans: RecordingScans;
  exchanged: Parameters<ConnectExchanger['complete']>[0][];
  dns: Map<string, string[]>;
  probeAnswers: Map<string, boolean>;
  uploadsSeen: { targetId: string; kind: string }[];
  api(method: string, path: string, o?: Parameters<World['call']>[2]): ReturnType<World['call']>;
}

export const ADMIN = () => tokenFor({ roles: ['tenant-admin'], email: 'admin@acme.example' });
export const VIEWER = () => tokenFor({ roles: ['viewer'], email: 'viewer@acme.example' });

export async function startRepoWorld(opts: { deps?: Partial<ApiDeps & ConnectionRouteDeps>; ingest?: UploadIngestor['ingest']; extraRoutes?: readonly Route[] } = {}): Promise<RepoWorld> {
  const connections = new FakeGitConnectionStore();
  const github = new FakeGitHostClient('github');
  const gitlab = new FakeGitHostClient('gitlab');
  github.repos.push(remote('github', 'acme/payments'), remote('github', 'acme/web', { private: false }), remote('github', 'acme/old', { archived: true }));
  gitlab.repos.push(remote('gitlab', 'acme-group/backend/api'));
  const plans = new FakeLimitGuard();
  const repoTargets = new InMemoryRepoTargets();
  const secrets = new DeletableSecretStore();
  const scans = new RecordingScans();
  const exchanged: RepoWorld['exchanged'] = [];
  const dns = new Map<string, string[]>([['git.example.com', ['93.184.216.34']], ['gitlab.example.com', ['93.184.216.35']]]);
  const probeAnswers = new Map<string, boolean>();
  const uploadsSeen: RepoWorld['uploadsSeen'] = [];
  const probe: GitUrlProbe = { isGitRepository: async ({ cloneUrl }) => probeAnswers.get(cloneUrl) ?? true };
  const exchanger: ConnectExchanger = {
    async complete(input) {
      exchanged.push(input);
      if (input.code === 'bad') throw new Error('exchange refused');
      if (input.provider === 'github') return { account: input.code === 'other-user' ? '999' : input.installationId!, auth: 'app' };
      return { account: 'acme-group', auth: 'oauth', credential: 'oauth-access-token-SECRET' };
    },
    async inspectToken({ token }) {
      if (token === 'rejected-token') throw new Error('401');
      return { account: 'acme-group' };
    },
  };
  const ingest: UploadIngestor['ingest'] = opts.ingest ?? (async (_ctx, target, payload) => {
    uploadsSeen.push({ targetId: target.id, kind: payload.kind });
    return { outcome: 'stored', sbomId: `sbom-${target.id}`, uploadId: 'up-1', sourceRevision: 'up-1', contentHash: 'h', format: null, components: 3, coverageGaps: [], detectRequested: true };
  });
  const extra: Partial<ApiDeps & ConnectionRouteDeps> = {
    gitConnections: connections,
    gitHosts: new FakeGitHostRegistry({ github, gitlab }),
    connectFlows: { redirectUri: 'https://app.cvecatcher.example/connect/callback', githubAppSlug: 'cvecatcher', oauth: { gitlab: { clientId: 'gl-client' }, gitea: { clientId: 'gt-client' }, bitbucket: { clientId: 'bb-client' }, 'azure-devops': { clientId: 'ado-client' } }, stateSecret: STATE_SECRET },
    connectExchanger: exchanger,
    connectionSecrets: secrets,
    repoTargets,
    limitGuard: plans,
    scans,
    gitUrlProbe: probe,
    resolveHost: async (h) => {
      const a = dns.get(h);
      if (!a) throw new Error('ENOTFOUND');
      return a;
    },
    uploads: { ingest },
    ...opts.deps,
  };
  const w = await startWorld({ deps: extra as Partial<ApiDeps> });
  // ROUTES includes connectionRoutes, repoRoutes and (wave 22) scanProgressRoutes; extraRoutes adds any others.
  const router = new Router([...ROUTES, ...(opts.extraRoutes ?? []).filter((r) => !ROUTES.some((x) => x.method === r.method && x.path === r.path))]);
  const server: Server = createApiServer(w.deps, router);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const api: RepoWorld['api'] = async (method, path, o = {}) => {
    const headers: Record<string, string> = { ...o.headers };
    if (o.token !== null) headers['authorization'] ??= `Bearer ${o.token ?? ADMIN()}`;
    let body: string | undefined;
    if (o.raw !== undefined) body = o.raw;
    else if (o.body !== undefined) {
      body = JSON.stringify(o.body);
      headers['content-type'] ??= 'application/json';
    }
    const res = await fetch(base + path, { method, headers, ...(body !== undefined ? { body } : {}) });
    const text = await res.text();
    let json: unknown = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = null; }
    return { status: res.status, json, text, headers: res.headers };
  };
  const close = w.close;
  return {
    ...w,
    connections, github, gitlab, plans, repoTargets, secrets, scans, exchanged, dns, probeAnswers, uploadsSeen, api,
    close: async () => { await new Promise<void>((r) => server.close(() => r())); await close(); },
  };
}

export const ctxA = () => tenantContext(T);
export const ctxOther = () => tenantContext(OTHER);
