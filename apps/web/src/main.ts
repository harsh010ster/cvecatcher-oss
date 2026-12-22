/**
 * Entry point of the web image (`node --import tsx src/main.ts`, see deploy/docker/web.Dockerfile).
 * Reads the shared deployment config, starts serving /healthz at once, builds the static bundle into $TMPDIR
 * (read-only root FS), then reports ready. /v1 is forwarded to VC_API_URL through the platform HttpClient.
 */
import { mkdtemp } from 'node:fs/promises';
import type { Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import type { HttpClient, Logger } from '@cvecatcher/contracts';
import { FetchHttpClient, JsonLogger, describeDeploymentConfig, parseDeploymentConfig } from '@cvecatcher/platform-core';
import { buildStaticBundle } from './build.js';
import { createWebServer } from './server.js';
import { proxyUpstream, type ApiUpstream } from './upstream.js';

export interface StartWebDeps {
  logger?: Logger;
  http?: HttpClient;
  /** Replaces the proxy to VC_API_URL (dev server: in-process mock api). */
  upstream?: ApiUpstream;
  /** Where the bundle is built. Default: a fresh directory under $TMPDIR. */
  outDir?: string;
  /** Listen host. Default all interfaces. */
  host?: string;
}

/**
 * The HttpClient behind /v1: no retries (the browser decides; a retried POST could act twice) and redirects are
 * passed to the browser, never followed (sign-in answers 302 + Set-Cookie, which following would swallow).
 */
export function proxyHttpClient(): HttpClient {
  return new FetchHttpClient({ userAgent: 'cvecatcher-web/0.1', retry: false, fetch: (input, init) => fetch(input, { ...init, redirect: 'manual' }) });
}

export interface RunningWeb {
  server: Server;
  port: number;
  /** Resolves when the bundle is built (readyz turns 200 if the api is configured). */
  ready: Promise<void>;
  close(): Promise<void>;
}

export async function startWeb(env: Record<string, string | undefined>, deps: StartWebDeps = {}): Promise<RunningWeb> {
  const cfg = parseDeploymentConfig(env);
  const logger = deps.logger ?? new JsonLogger({ component: 'web', tenant_id: cfg.tenant.id });
  if (cfg.component !== 'web') logger.warn('VC_COMPONENT is not "web"; starting the dashboard anyway', { component: cfg.component });
  logger.info('web starting', describeDeploymentConfig(cfg));

  const upstream = deps.upstream ?? (cfg.http.apiUrl ? proxyUpstream(cfg.http.apiUrl, deps.http ?? proxyHttpClient()) : undefined);
  if (!upstream) logger.warn('VC_API_URL is not set; /v1 answers 503 and /readyz stays not ready');

  let staticDir: string | undefined;
  const server = createWebServer({ staticDir: () => staticDir, ...(upstream ? { upstream } : {}), logger });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(cfg.http.port, deps.host, () => resolve());
  });
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : cfg.http.port;
  logger.info('web listening', { port });

  const ready = (async () => {
    const outDir = deps.outDir ?? join(await mkdtemp(join(tmpdir(), 'cvecatcher-web-')), 'public');
    const built = await buildStaticBundle({ outDir });
    staticDir = built.outDir;
    logger.info('static bundle built', { files: built.files.length });
  })();
  ready.catch((e: unknown) => logger.error('static bundle build failed', { error: e instanceof Error ? e.message : 'unknown' }));

  return {
    server,
    port,
    ready,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

const isMain = process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isMain) {
  startWeb(process.env).then(
    (web) => {
      const stop = () => void web.close().then(() => process.exit(0));
      process.once('SIGTERM', stop);
      process.once('SIGINT', stop);
    },
    (e: unknown) => {
      process.stderr.write(`${e instanceof Error ? e.message : String(e)}\n`);
      process.exit(1);
    },
  );
}
