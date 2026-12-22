// WP-101 defect 1 (PR #93 finding B): once one workspace connected GitLab.com / Gitea / Bitbucket by OAuth or token
// (account "*", "every repo I can read"), every other workspace got 409 connection_exists. Person-scoped connections are
// now stored per user (account = `user:<provider user id>`), so any number of workspaces can connect the same host.
import { afterEach, describe, expect, it } from 'vitest';
import type { ConnectExchanger } from '../src/routes/connections.js';
import { ctxA, ctxOther, startRepoWorld, type RepoWorld } from './repos-world.js';

let w: RepoWorld;
afterEach(async () => w?.close());

/** The hosted exchanger's answers (apps/api hosted/connect.ts): `*` for person-scoped hosts, plus the user id. */
function personExchanger(users: Record<string, string>, opts: { withUserId?: boolean } = {}): ConnectExchanger {
  const withUserId = opts.withUserId ?? true;
  return {
    async complete(input) {
      const id = users[input.code ?? ''];
      return { account: input.provider === 'azure-devops' ? 'acmeorg' : '*', auth: 'oauth', credential: `oauth-${input.code}`, ...(withUserId && id ? { userId: id } : {}) };
    },
    async inspectToken({ token }) {
      const id = users[token];
      return { account: '*', ...(withUserId && id ? { userId: id } : {}) };
    },
  };
}

const START = '2026-01-01T00:00:00Z';

describe('person-scoped connections: many workspaces on the same Git host', () => {
  it('a second workspace connects gitlab.com with a token while another workspace already has it (was 409)', async () => {
    w = await startRepoWorld({ deps: { connectExchanger: personExchanger({ 'glpat-workspace-b-0001': '2002' }) } });
    // Workspace "other" connected first, as the pre-WP-101 exchanger stored it.
    await w.connections.create(ctxOther(), { provider: 'gitlab', auth: 'token', account: '*', secretRef: 's', createdBy: 'u' }, START);
    const r = await w.api('POST', '/v1/connections', { body: { provider: 'gitlab', auth: 'token', token: 'glpat-workspace-b-0001' } });
    expect(r.status).toBe(201);
    expect(r.json.connection).toMatchObject({ provider: 'gitlab', auth: 'token', account: 'user:2002', host: null });
  });

  it.each(['gitlab', 'gitea', 'bitbucket'] as const)('%s OAuth: two workspaces, each with its own person, both connect', async (provider) => {
    w = await startRepoWorld({ deps: { connectExchanger: personExchanger({ 'code-a': '1001' }) } });
    await w.connections.create(ctxOther(), { provider, auth: 'oauth', account: 'user:9009', secretRef: 's', createdBy: 'u' }, START);
    const start = await w.api('POST', '/v1/connections', { body: { provider } });
    const state = new URL(start.json.url).searchParams.get('state');
    const r = await w.api('POST', '/v1/connections/callback', { body: { state, code: 'code-a' } });
    expect(r.status).toBe(201);
    expect(r.json.connection).toMatchObject({ provider, auth: 'oauth', account: 'user:1001' });
    expect((await w.connections.list(ctxA())).map((c) => c.account)).toEqual(['user:1001']);
  });

  it('two people in ONE workspace connect gitlab.com with their own tokens; the same person twice is a conflict', async () => {
    w = await startRepoWorld({ deps: { connectExchanger: personExchanger({ 'glpat-person-one-01': '1', 'glpat-person-two-02': '2', 'glpat-person-one-again': '1' }) } });
    expect((await w.api('POST', '/v1/connections', { body: { provider: 'gitlab', auth: 'token', token: 'glpat-person-one-01' } })).status).toBe(201);
    expect((await w.api('POST', '/v1/connections', { body: { provider: 'gitlab', auth: 'token', token: 'glpat-person-two-02' } })).status).toBe(201);
    const again = await w.api('POST', '/v1/connections', { body: { provider: 'gitlab', auth: 'token', token: 'glpat-person-one-again' } });
    expect(again).toMatchObject({ status: 409, json: { details: { code: 'connection_exists' } } });
    expect((await w.connections.list(ctxA())).map((c) => c.account).sort()).toEqual(['user:1', 'user:2']);
  });

  it('an exchanger that names no user id (pre-WP-101) still lets another workspace connect', async () => {
    w = await startRepoWorld({ deps: { connectExchanger: personExchanger({}, { withUserId: false }) } });
    await w.connections.create(ctxOther(), { provider: 'gitea', auth: 'token', account: '*', secretRef: 's', createdBy: 'u' }, START);
    const r = await w.api('POST', '/v1/connections', { body: { provider: 'gitea', auth: 'token', token: 'gitea-token-0001' } });
    expect(r.status).toBe(201);
    expect(r.json.connection.account).toBe('*');
  });

  it('organisation / installation scoped connections keep one workspace per account (webhooks route by account)', async () => {
    w = await startRepoWorld({ deps: { connectExchanger: personExchanger({}) } });
    await w.connections.create(ctxOther(), { provider: 'azure-devops', auth: 'oauth', account: 'acmeorg', secretRef: 's', createdBy: 'u' }, START);
    const start = await w.api('POST', '/v1/connections', { body: { provider: 'azure-devops' } });
    const state = new URL(start.json.url).searchParams.get('state');
    const r = await w.api('POST', '/v1/connections/callback', { body: { state, code: 'code-x' } });
    expect(r).toMatchObject({ status: 409, json: { details: { code: 'connection_exists' } } });
  });

  it('a malformed user id from the host is refused, never stored', async () => {
    w = await startRepoWorld({ deps: { connectExchanger: personExchanger({ 'glpat-bad-user-id-1': 'has space' }) } });
    const r = await w.api('POST', '/v1/connections', { body: { provider: 'gitlab', auth: 'token', token: 'glpat-bad-user-id-1' } });
    expect(r).toMatchObject({ status: 400, json: { details: { code: 'host_rejected' } } });
    expect(w.connections.rows).toHaveLength(0);
  });
});
