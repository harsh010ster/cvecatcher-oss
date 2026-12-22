/** Flag configuration and the route gate (body replay, module errors). */
import { PassThrough } from 'node:stream';
import type { IncomingMessage } from 'node:http';
import { describe, expect, it } from 'vitest';
import { FakeFeatureFlags } from '@cvecatcher/contracts/fakes';
import { DeploymentConfigError } from '@cvecatcher/platform-core';
import { BUILT_IN_FLAG_DEFAULTS } from '../../../packages/platform-core/src/flags/index.js';
import { HttpError, readJson } from '../src/http.js';
import type { RequestContext, Route } from '../src/router.js';
import { parseHostedConfig } from '../src/config.js';
import { gateRoutes, HOST_FLAGS, featureGates, LOGIN_FLAGS, parseGlobalFlagsBody, replayRequest } from '../src/routes/flags.js';
import { hostedEnv } from './hosted-world.js';

function problemsOf(fn: () => unknown): string[] {
  try {
    fn();
  } catch (e) {
    if (e instanceof DeploymentConfigError) return e.problems;
    throw e;
  }
  return [];
}

describe('flag defaults in parseHostedConfig', () => {
  it('reports malformed flags together with other configuration problems', () => {
    const problems = problemsOf(() => parseHostedConfig(hostedEnv({ VC_FLAG_COMPLY: 'sometimes', VC_PUBLIC_APP_URL: undefined })));
    expect(problems).toEqual(expect.arrayContaining([expect.stringContaining('VC_FLAG_COMPLY'), expect.stringContaining('VC_PUBLIC_APP_URL')]));
  });

  it('VC_FLAG_* sets what an untouched flag means; the rest keep the built-in default', () => {
    const c = parseHostedConfig(hostedEnv({ VC_FLAG_COMPLY: 'off', VC_FLAG_AUTO_FIX: 'on' }));
    expect(c.flagDefaults).toEqual({ ...BUILT_IN_FLAG_DEFAULTS, comply: false, 'auto-fix': true });
  });
});

describe('flag tables', () => {
  it('GitHub repos and GitHub sign-in need no flag; everything else does', () => {
    expect(HOST_FLAGS.github).toBeNull();
    expect(Object.entries(HOST_FLAGS).filter(([, f]) => f === null).map(([h]) => h)).toEqual(['github']);
    expect(LOGIN_FLAGS['github']).toBeNull();
    for (const k of ['google', 'gitlab', 'bitbucket', 'microsoft', 'email']) expect(LOGIN_FLAGS[k]).toBe(`login-${k}`);
  });

  it('parseGlobalFlagsBody', () => {
    expect(parseGlobalFlagsBody({ flags: { slack: true, comply: false } })).toEqual([['slack', true], ['comply', false]]);
    expect(() => parseGlobalFlagsBody({ flags: { x: true } })).toThrow(HttpError);
    expect(() => parseGlobalFlagsBody([])).toThrow(HttpError);
  });
});

// ---------------------------------------------------------------- gate

function fakeReq(body: string, headers: Record<string, string> = { 'content-type': 'application/json' }): IncomingMessage {
  const s = new PassThrough();
  s.end(body);
  return Object.assign(s, { headers, method: 'POST', url: '/x' }) as unknown as IncomingMessage;
}

function ctxFor(req: IncomingMessage, tenantId = 't-1'): RequestContext {
  return { req, tenant: { tenantId }, deps: {} } as unknown as RequestContext;
}

describe('replayRequest', () => {
  it('serves the same body again and keeps headers and other properties of the original', async () => {
    const original = fakeReq('{"a":1}');
    const replay = replayRequest(original, Buffer.from('{"a":1}'));
    expect(replay.headers['content-type']).toBe('application/json');
    expect(replay.method).toBe('POST');
    expect(await readJson(replay)).toEqual({ a: 1 });
  });

  it('an empty body replays as empty', async () => {
    const replay = replayRequest(fakeReq(''), Buffer.alloc(0));
    const chunks: unknown[] = [];
    for await (const c of replay) chunks.push(c);
    expect(chunks).toEqual([]);
  });
});

describe('gateRoutes', () => {
  const echo: Route = { method: 'POST', path: '/v1/connections', permission: 'workspace.read', handler: async (ctx) => ({ json: await readJson(ctx.req) }) };
  const throwsDisabled: Route = {
    method: 'POST', path: '/v1/other', permission: 'workspace.read',
    handler: async () => { throw Object.assign(new Error('off'), { name: 'FeatureDisabledError', flag: 'slack' }); },
  };

  it('answers feature_disabled before the handler runs; the handler gets the unread body when allowed', async () => {
    const flags = new FakeFeatureFlags();
    const [gated] = gateRoutes([echo], flags, featureGates());
    await expect(gated!.handler(ctxFor(fakeReq('{"provider":"gitlab"}')))).rejects.toMatchObject({ status: 404, details: { code: 'feature_disabled', flag: 'host-gitlab' } });
    await flags.setForTenant('host-gitlab', 't-1' as never, true);
    expect(await gated!.handler(ctxFor(fakeReq('{"provider":"gitlab","token":"t"}')))).toEqual({ json: { provider: 'gitlab', token: 't' } });
    expect(await gated!.handler(ctxFor(fakeReq('{"provider":"github"}'), 't-2'))).toEqual({ json: { provider: 'github' } });
  });

  it('leaves malformed bodies to the handler', async () => {
    const [gated] = gateRoutes([echo], new FakeFeatureFlags(), featureGates());
    await expect(gated!.handler(ctxFor(fakeReq('{not json')))).rejects.toMatchObject({ status: 400 });
  });

  it('maps a module FeatureDisabledError to 404 feature_disabled; ungated routes are untouched', async () => {
    const [a] = gateRoutes([throwsDisabled], new FakeFeatureFlags(), featureGates());
    await expect(a!.handler(ctxFor(fakeReq('')))).rejects.toMatchObject({ status: 404, details: { code: 'feature_disabled', flag: 'slack' } });
  });
});
