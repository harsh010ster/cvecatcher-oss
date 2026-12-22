/**
 * WP-140 (QA S6): "Sign in with GitHub" while the API is down opens a page in plain words, not raw JSON; API calls
 * keep their JSON. Also: the bundle carries the website's font.
 */
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import { buildStaticBundle, type BuildResult } from '../src/build.js';
import { createWebServer, type WebServerOptions } from '../src/server.js';

let tmp: string;
let bundle: BuildResult;
const servers: Server[] = [];

beforeAll(async () => {
  tmp = await mkdtemp(join(tmpdir(), 'vc-web-down-'));
  bundle = await buildStaticBundle({ outDir: join(tmp, 'public') });
});
afterAll(async () => {
  for (const s of servers) await new Promise((r) => s.close(r));
  await rm(tmp, { recursive: true, force: true });
});

async function serve(opts: Partial<WebServerOptions> = {}): Promise<string> {
  const server = createWebServer({ staticDir: () => bundle.outDir, logger: new RecordingLogger(), ...opts });
  servers.push(server);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

const PAGE = { accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8' };

describe('API down (QA S6)', () => {
  it('a page load of the sign-in route gets a friendly HTML page; an API call keeps the JSON', async () => {
    const base = await serve({ upstream: async () => { throw new Error('ECONNREFUSED'); } });
    const r = await fetch(`${base}/v1/auth/github/start?returnTo=%2F`, { headers: PAGE, redirect: 'manual' });
    expect(r.status).toBe(502);
    expect(r.headers.get('content-type')).toContain('text/html');
    const body = await r.text();
    expect(body).toContain('Sign-in is not available right now');
    expect(body).toContain('try again in a minute');
    expect(body).not.toContain('{"error"');
    const api = await fetch(`${base}/v1/me`, { headers: { accept: 'application/json' } });
    expect(api.status).toBe(502);
    expect(await api.json()).toEqual({ error: 'api unavailable' });
  });

  it('a gateway answering 502-504 for a stopped API gives the same page to a page load', async () => {
    const base = await serve({ upstream: async () => ({ status: 503, headers: { 'content-type': 'text/plain' }, body: new TextEncoder().encode('upstream down') }) });
    const r = await fetch(`${base}/v1/auth/github/start`, { headers: PAGE, redirect: 'manual' });
    expect(r.status).toBe(503);
    expect(await r.text()).toContain('Sign-in is not available right now');
  });

  it('no API configured: the page too', async () => {
    const base = await serve({});
    const r = await fetch(`${base}/v1/auth/github/start`, { headers: PAGE, redirect: 'manual' });
    expect(r.status).toBe(503);
    expect(await r.text()).toContain('Sign-in is not available right now');
  });
});

describe('the website font (Vault look)', () => {
  it('is in the bundle with its licence, served as font/woff2, and the stylesheet uses it', async () => {
    const base = await serve({});
    const r = await fetch(`${base}/assets/fonts/sora-latin-wght-normal.woff2`);
    expect(r.status).toBe(200);
    expect(r.headers.get('content-type')).toBe('font/woff2');
    expect((await fetch(`${base}/assets/fonts/OFL.txt`)).status).toBe(200);
    const css = await readFile(join(bundle.outDir, 'assets', bundle.styles), 'utf8');
    expect(css).toContain("url('/assets/fonts/sora-latin-wght-normal.woff2')");
    expect(css).toMatch(/font-family:\s*'Sora'/);
  });
});
