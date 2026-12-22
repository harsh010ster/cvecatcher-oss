/**
 * WP-109 data rights: self-service deletion, proof of access, data export, deletion receipts.
 *
 *   GET    /v1/data/workspace-deletion   status of the current workspace's deletion (any member: the web app shows a banner)
 *   POST   /v1/data/workspace-deletion   { confirm: "<workspace name>" } owners only -> 202, runs after the 7-day undo window
 *   DELETE /v1/data/workspace-deletion   undo, owners only, while the window is open
 *   GET    /v1/data/account-deletion     status of your own account's deletion
 *   POST   /v1/data/account-deletion     { confirm: "delete my account" } -> 202; 409 while you are the only owner of a workspace
 *   DELETE /v1/data/account-deletion     undo while the window is open
 *   GET    /v1/data/access-log           ?limit=100&before=<cursor>&format=json|csv  "what we read" (owners/admins: privacy.read)
 *   GET    /v1/data/export               JSON of everything we hold for the workspace (owners/admins: privacy.read)
 *   GET    /v1/data/receipts/:id         ?token=  signed deletion receipt (public: the token from the email is the credential)
 *
 * Deletion routes need a signed-in person (session principal). The access log and export also serve self-hosted
 * OIDC tenant-admins (privacy.read). Everything acts on ctx.tenant.tenantId (the principal's workspace).
 *
 * The service ports are structural (DataRightsPort etc.) so this file does not import packages/platform-core/src/erasure
 * directly: the platform-core barrel does not export it yet (contract-change request in the PR).
 */
import type { AccountsStore, EmailConsentStore } from '@cvecatcher/contracts';
import type { SessionInfo } from '../auth/principal.js';
import { requireSession } from '../auth/hosted.js';
import type { PublicRoute } from '../auth/session-auth.js';
import { HttpError, intParam, readJson, requireRecord } from '../http.js';
import type { RequestContext, Route } from '../router.js';

// ---------------------------------------------------------------- ports (implemented by platform-core erasure)

export type DeletionScope = 'workspace' | 'account';

export interface DeletionRequestView {
  id: string;
  scope: DeletionScope;
  status: 'pending' | 'cancelled' | 'running' | 'completed' | 'failed';
  requestedAt: string;
  executeAfter: string;
  cancelledAt?: string;
  completedAt?: string;
  receiptId?: string;
}

/** platform-core DataRightsService. */
export interface DataRightsPort {
  requestWorkspaceDeletion(input: { tenantId: string; requestedBy: string; notifyUserId: string | null }): Promise<DeletionRequestView>;
  requestAccountDeletion(input: { userId: string; requestedBy: string }): Promise<DeletionRequestView>;
  status(scope: DeletionScope, id: string): Promise<DeletionRequestView | null>;
  cancel(scope: DeletionScope, id: string): Promise<DeletionRequestView>;
}

/** platform-core ErasureEngine.exportWorkspace. */
export interface WorkspaceExporter {
  exportWorkspace(tenantId: string): Promise<{ tables: Record<string, Record<string, unknown>[]>; omitted: string[] }>;
}

export interface AccessLogItem {
  id: string; at: string; provider: string; repo: string; path: string; commit: string | null;
  purpose: 'inventory' | 'fix' | 'ownership'; fileClass: 'dependency' | 'ownership' | 'checkout' | 'other'; outcome: 'read' | 'denied' | 'missing';
}

/** platform-core PgAccessLog. */
export interface AccessLogReader {
  list(tenantId: string, opts?: { limit?: number; before?: string }): Promise<{ items: AccessLogItem[]; cursor: string | null }>;
}

/** platform-core PgReceiptStore. */
export interface ReceiptReader {
  get(id: string, token: string, now: string): Promise<{ receipt: unknown; createdAt: string; expiresAt: string } | null>;
}

export interface DataRightsRouteOptions {
  service: DataRightsPort;
  exporter: WorkspaceExporter;
  accessLog: AccessLogReader;
  receipts: ReceiptReader;
  /** The workspace's display name (what the owner types to confirm), null if unknown. */
  workspaceName(tenantId: string): Promise<string | null>;
  /** Workspaces where the person is the only owner (account deletion is refused until they are resolved). */
  soleOwnerOf(userId: string): Promise<string[]>;
  /**
   * Workspaces where the person is the only member. They go with the account (same undo window, undone with
   * it) instead of blocking it: in the free beta every person owns their own workspace. Absent: none.
   */
  onlyMemberOf?(userId: string): Promise<string[]>;
  /** Published Ed25519 key id and URL, so a receipt download says how to verify it. */
  receiptKey?: { keyId: string; publicKeyUrl: string };
  /** Undo window shown in responses (days). */
  undoWindowDays?: number;
}

export const ACCOUNT_CONFIRMATION = 'delete my account';

/**
 * DataRightsRouteOptions.soleOwnerOf over the contracts AccountsStore: workspaces where nobody else is owner but others
 * are members (a workspace the person is alone in is not blocking, see onlyMemberWorkspaces).
 */
export function soleOwnerWorkspaces(accounts: Pick<AccountsStore, 'memberships' | 'members'>): (userId: string) => Promise<string[]> {
  return async (userId) => {
    const out: string[] = [];
    for (const m of await accounts.memberships(userId)) {
      if (m.role !== 'owner') continue;
      const others = (await accounts.members(m.tenantId)).filter((x) => x.userId !== userId);
      if (others.length > 0 && !others.some((x) => x.role === 'owner')) out.push(m.tenantId);
    }
    return out.sort();
  };
}

/** DataRightsRouteOptions.onlyMemberOf: workspaces whose only member is the person. */
export function onlyMemberWorkspaces(accounts: Pick<AccountsStore, 'memberships' | 'members'>): (userId: string) => Promise<string[]> {
  return async (userId) => {
    const out: string[] = [];
    for (const m of await accounts.memberships(userId)) {
      if ((await accounts.members(m.tenantId)).every((x) => x.userId === userId)) out.push(m.tenantId);
    }
    return out.sort();
  };
}

/** Session-scoped routes (SessionAuthenticator sessionScopedRoutes). */
export const DATA_RIGHTS_SESSION_ROUTES: readonly PublicRoute[] = [
  { method: 'GET', path: '/v1/data/workspace-deletion' },
  { method: 'POST', path: '/v1/data/workspace-deletion' },
  { method: 'DELETE', path: '/v1/data/workspace-deletion' },
  { method: 'GET', path: '/v1/data/account-deletion' },
  { method: 'POST', path: '/v1/data/account-deletion' },
  { method: 'DELETE', path: '/v1/data/account-deletion' },
  { method: 'GET', path: '/v1/data/access-log' },
  { method: 'GET', path: '/v1/data/export' },
];

/** Public route (SessionAuthenticator publicRoutes): the emailed token is the credential. */
export const DATA_RIGHTS_PUBLIC_ROUTES: readonly PublicRoute[] = [{ method: 'GET', path: '/v1/data/receipts/:id' }];

// ---------------------------------------------------------------- helpers

function owner(ctx: RequestContext): SessionInfo {
  const s = requireSession(ctx);
  if (s.role !== 'owner') throw new HttpError(403, 'only workspace owners can delete the workspace', { code: 'owner_required' });
  return s;
}

function view(r: DeletionRequestView | null) {
  if (!r) return { deletion: null };
  return {
    deletion: {
      id: r.id, scope: r.scope, status: r.status, requestedAt: r.requestedAt, executeAfter: r.executeAfter,
      ...(r.cancelledAt ? { cancelledAt: r.cancelledAt } : {}),
      ...(r.completedAt ? { completedAt: r.completedAt } : {}),
      undoable: r.status === 'pending',
    },
  };
}

/** Maps platform-core ErasureConflictError (by name and code, structurally) to HTTP. */
async function conflicts<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof Error && e.name === 'ErasureConflictError') {
      const code = (e as Error & { code?: string }).code ?? 'conflict';
      throw new HttpError(code === 'not_found' ? 404 : 409, e.message, { code });
    }
    throw e;
  }
}

function confirmText(body: Record<string, unknown>): string {
  const c = body['confirm'];
  if (typeof c !== 'string' || c.length === 0 || c.length > 300) throw new HttpError(400, 'confirm is required', { code: 'confirmation_required' });
  return c.trim();
}

const CSV_COLS = ['at', 'repo', 'path', 'commit', 'purpose', 'fileClass', 'outcome', 'provider'] as const;

function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? '' : String(v);
  // Spreadsheet formula injection: a cell starting with = + - @ is prefixed with a quote.
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

// ---------------------------------------------------------------- routes

export function dataRightsRoutes(o: DataRightsRouteOptions): Route[] {
  const windowDays = o.undoWindowDays ?? 7;
  return [
    {
      method: 'GET',
      path: '/v1/data/workspace-deletion',
      permission: 'workspace.read',
      async handler(ctx) {
        requireSession(ctx);
        return { json: { ...view(await o.service.status('workspace', ctx.tenant.tenantId)), undoWindowDays: windowDays } };
      },
    },
    {
      method: 'POST',
      path: '/v1/data/workspace-deletion',
      permission: 'workspace.read',
      async handler(ctx) {
        const s = owner(ctx);
        const confirm = confirmText(requireRecord(await readJson(ctx.req, 4096)));
        const name = await o.workspaceName(ctx.tenant.tenantId);
        // The owner types the workspace's name (or its id when the workspace has no name).
        const expected = (name ?? ctx.tenant.tenantId).trim();
        if (confirm !== expected) throw new HttpError(400, 'type the workspace name exactly to confirm', { code: 'confirmation_mismatch' });
        const actor = await ctx.principal.actorRef();
        const r = await conflicts(() => o.service.requestWorkspaceDeletion({ tenantId: ctx.tenant.tenantId, requestedBy: actor, notifyUserId: s.userId }));
        await ctx.audit('workspace.deletion-requested', { type: 'workspace', id: ctx.tenant.tenantId }, { requestId: r.id, executeAfter: r.executeAfter });
        return { status: 202, json: { ...view(r), undoWindowDays: windowDays } };
      },
    },
    {
      method: 'DELETE',
      path: '/v1/data/workspace-deletion',
      permission: 'workspace.read',
      async handler(ctx) {
        owner(ctx);
        const r = await conflicts(() => o.service.cancel('workspace', ctx.tenant.tenantId));
        await ctx.audit('workspace.deletion-cancelled', { type: 'workspace', id: ctx.tenant.tenantId }, { requestId: r.id });
        return { json: view(r) };
      },
    },
    {
      method: 'GET',
      path: '/v1/data/account-deletion',
      permission: 'workspace.read',
      async handler(ctx) {
        const s = requireSession(ctx);
        return { json: { ...view(await o.service.status('account', s.userId)), undoWindowDays: windowDays } };
      },
    },
    {
      method: 'POST',
      path: '/v1/data/account-deletion',
      permission: 'workspace.read',
      async handler(ctx) {
        const s = requireSession(ctx);
        const confirm = confirmText(requireRecord(await readJson(ctx.req, 4096)));
        if (confirm.toLowerCase() !== ACCOUNT_CONFIRMATION) throw new HttpError(400, `type "${ACCOUNT_CONFIRMATION}" to confirm`, { code: 'confirmation_mismatch' });
        const blocking = await o.soleOwnerOf(s.userId);
        if (blocking.length > 0) {
          throw new HttpError(409, 'you are the only owner of a workspace: make someone else owner or delete the workspace first', { code: 'sole_owner', workspaces: blocking });
        }
        const actor = await ctx.principal.actorRef();
        const r = await conflicts(() => o.service.requestAccountDeletion({ userId: s.userId, requestedBy: actor }));
        await ctx.audit('account.deletion-requested', { type: 'user', id: actor }, { requestId: r.id, executeAfter: r.executeAfter });
        // The person's own workspaces (nobody else in them) are deleted with the account, same window.
        const workspaces: string[] = [];
        for (const tenantId of o.onlyMemberOf ? await o.onlyMemberOf(s.userId) : []) {
          const w = await o.service.status('workspace', tenantId);
          if (w?.status !== 'pending') await conflicts(() => o.service.requestWorkspaceDeletion({ tenantId, requestedBy: actor, notifyUserId: null }));
          workspaces.push(tenantId);
        }
        return { status: 202, json: { ...view(r), undoWindowDays: windowDays, workspaces } };
      },
    },
    {
      method: 'DELETE',
      path: '/v1/data/account-deletion',
      permission: 'workspace.read',
      async handler(ctx) {
        const s = requireSession(ctx);
        const r = await conflicts(() => o.service.cancel('account', s.userId));
        await ctx.audit('account.deletion-cancelled', { type: 'user', id: await ctx.principal.actorRef() }, { requestId: r.id });
        // Undo brings back the workspaces that were going with the account.
        for (const tenantId of o.onlyMemberOf ? await o.onlyMemberOf(s.userId) : []) {
          if ((await o.service.status('workspace', tenantId))?.status === 'pending') await o.service.cancel('workspace', tenantId);
        }
        return { json: view(r) };
      },
    },
    {
      method: 'GET',
      path: '/v1/data/access-log',
      permission: 'privacy.read',
      async handler(ctx) {
        const limit = intParam(ctx.url, 'limit', 100, 1, 1000);
        const before = ctx.url.searchParams.get('before') ?? undefined;
        if (before !== undefined && !/^\d{1,19}$/.test(before)) throw new HttpError(400, 'before must be a cursor from a previous page', { code: 'invalid_input' });
        const format = ctx.url.searchParams.get('format') ?? 'json';
        if (format !== 'json' && format !== 'csv') throw new HttpError(400, 'format must be json or csv', { code: 'invalid_input' });
        const page = await o.accessLog.list(ctx.tenant.tenantId, { limit, ...(before ? { before } : {}) });
        if (format === 'csv') {
          const lines = [CSV_COLS.join(','), ...page.items.map((i) => CSV_COLS.map((c) => csvCell(i[c])).join(','))];
          return {
            text: `${lines.join('\n')}\n`, contentType: 'text/csv; charset=utf-8',
            headers: { 'Content-Disposition': 'attachment; filename="access-log.csv"', ...(page.cursor ? { 'X-Next-Cursor': page.cursor } : {}) },
          };
        }
        const summary = { dependencyFiles: 0, ownershipFiles: 0, checkouts: 0, other: 0, denied: 0 };
        for (const i of page.items) {
          if (i.outcome === 'denied') summary.denied++;
          else if (i.fileClass === 'dependency') summary.dependencyFiles++;
          else if (i.fileClass === 'ownership') summary.ownershipFiles++;
          else if (i.fileClass === 'checkout') summary.checkouts++;
          else summary.other++;
        }
        return { json: { items: page.items, cursor: page.cursor, summary } };
      },
    },
    {
      method: 'GET',
      path: '/v1/data/export',
      permission: 'privacy.read',
      async handler(ctx) {
        const out = await o.exporter.exportWorkspace(ctx.tenant.tenantId);
        // Reading everything is itself a security event: GET routes are not audited by the router, so audit here.
        await ctx.audit('workspace.exported', { type: 'workspace', id: ctx.tenant.tenantId }, { tables: Object.keys(out.tables).length });
        return {
          json: { workspace: ctx.tenant.tenantId, exportedAt: ctx.now(), tables: out.tables, notExported: out.omitted, notExportedReason: 'secrets, encryption keys and session hashes never leave the database' },
          headers: { 'Content-Disposition': `attachment; filename="cvecatcher-export-${ctx.tenant.tenantId}.json"` },
        };
      },
    },
    {
      method: 'GET',
      path: '/v1/data/receipts/:id',
      permission: 'workspace.read',
      async handler(ctx) {
        const id = ctx.params['id'] ?? '';
        const token = ctx.url.searchParams.get('token') ?? '';
        if (!/^rcpt_[0-9a-f]{24}$/.test(id) || !/^[A-Za-z0-9_-]{16,64}$/.test(token)) throw new HttpError(404, 'receipt not found');
        const r = await o.receipts.get(id, token, ctx.now());
        if (!r) throw new HttpError(404, 'receipt not found');
        return {
          json: { ...(r.receipt as Record<string, unknown>), ...(o.receiptKey ? { verify: o.receiptKey } : {}) },
          headers: { 'Content-Disposition': `attachment; filename="deletion-receipt-${id}.json"`, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' },
        };
      },
    },
  ];
}

// ---------------------------------------------------------------- WP-135: the person's own account export

/** What the account export reads (PgAccountsStore, PgEmailConsentStore). */
export interface AccountExportOptions {
  accounts: Pick<AccountsStore, 'getUser' | 'identities' | 'memberships'>;
  emailConsent?: Pick<EmailConsentStore, 'get'>;
}

/** Session-scoped: any signed-in person, about themselves only. */
export const ACCOUNT_EXPORT_SESSION_ROUTES: readonly PublicRoute[] = [{ method: 'GET', path: '/v1/data/account-export' }];

/**
 *   GET /v1/data/account-export   signed in  JSON of what we hold about you as a person (not a workspace): your account,
 *                                            sign-in methods, workspaces and roles, and your e-mail choice.
 * The workspace export (GET /v1/data/export) covers workspace data; account deletion erases all of this.
 */
export function accountExportRoutes(opts: AccountExportOptions): Route[] {
  return [
    {
      method: 'GET',
      path: '/v1/data/account-export',
      permission: 'workspace.read',
      async handler(ctx) {
        const s = requireSession(ctx);
        const [user, identities, memberships, consent] = await Promise.all([
          opts.accounts.getUser(s.userId), opts.accounts.identities(s.userId), opts.accounts.memberships(s.userId),
          opts.emailConsent ? opts.emailConsent.get(s.userId) : Promise.resolve(null),
        ]);
        if (!user) throw new HttpError(404, 'account not found', { code: 'not_found' });
        return {
          json: {
            exportedAt: ctx.now(),
            account: user,
            signInMethods: identities.map((i) => ({ provider: i.provider, ...(i.host ? { host: i.host } : {}), linkedAt: i.linkedAt })),
            workspaces: memberships.map((m) => ({ tenantId: m.tenantId, role: m.role, joinedAt: m.joinedAt })),
            ...(consent ? { emailConsent: consent } : {}),
          },
          headers: { 'Content-Disposition': 'attachment; filename="cvecatcher-account-export.json"' },
        };
      },
    },
  ];
}
