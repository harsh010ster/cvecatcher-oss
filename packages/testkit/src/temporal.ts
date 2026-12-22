/**
 * Temporal test helpers.
 *
 * - createTestEnv(): TestWorkflowEnvironment.createTimeSkipping() plus a `runWorker` helper. The time-skipping test
 *   server is a native binary: set TEMPORAL_TEST_SERVER_PATH (or `testServerPath`) to use a pre-installed one
 *   (hermetic / air-gapped CI); otherwise the SDK downloads and caches it on first use.
 * - bundleWorkflows(): bundleWorkflowCode() configured for this monorepo's TypeScript-source packages
 *   (".js" import specifiers resolve to ".ts" files), with an in-process cache per path.
 */
import { dirname, isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { TestWorkflowEnvironment, type TimeSkippingTestWorkflowEnvironmentOptions } from '@temporalio/testing';
import { bundleWorkflowCode, DefaultLogger, Runtime, Worker, type BundleOptions, type WorkerOptions } from '@temporalio/worker';

export type WorkflowBundle = Awaited<ReturnType<typeof bundleWorkflowCode>>;

export interface TestEnvOptions {
  /** Path to a `temporal-test-server` binary. Defaults to $TEMPORAL_TEST_SERVER_PATH, else cached download. */
  testServerPath?: string;
  /** Download dir for the cached test server (default: $TEMPORAL_TEST_SERVER_DOWNLOAD_DIR or the OS temp dir). */
  downloadDir?: string;
  /** Passed through to createTimeSkipping (merged over the server config built from the options above). */
  envOptions?: TimeSkippingTestWorkflowEnvironmentOptions;
  /** Silence SDK core logs below this level (default WARN). Installed once per process. */
  logLevel?: 'TRACE' | 'DEBUG' | 'INFO' | 'WARN' | 'ERROR';
}

export interface RunWorkerOptions {
  /** Path to the workflows module (bundled with bundleWorkflows()). Exactly one of workflowsPath/workflowBundle. */
  workflowsPath?: string;
  workflowBundle?: WorkflowBundle;
  activities?: object;
  /** Default: a unique queue per call, so parallel tests never steal each other's tasks. */
  taskQueue?: string;
  /** Extra WorkerOptions (interceptors, sinks, ...). */
  worker?: Partial<Omit<WorkerOptions, 'connection' | 'namespace' | 'taskQueue' | 'workflowsPath' | 'workflowBundle' | 'activities'>>;
}

export interface TestEnv {
  /** The underlying environment: `.client`, `.nativeConnection`, `.sleep()`, `.currentTimeMs()`. */
  readonly env: TestWorkflowEnvironment;
  readonly client: TestWorkflowEnvironment['client'];
  /** Creates a worker on the env, runs `fn(taskQueue)` while it polls, then shuts it down. */
  runWorker<T>(opts: RunWorkerOptions, fn: (taskQueue: string) => Promise<T>): Promise<T>;
  /** Skips time forward (time-skipping server only). */
  sleep(ms: number): Promise<void>;
  teardown(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

/** Server config for createTimeSkipping, without starting anything (exported for tests). */
export function testServerConfig(opts: Pick<TestEnvOptions, 'testServerPath' | 'downloadDir'> = {}): NonNullable<TimeSkippingTestWorkflowEnvironmentOptions['server']> {
  const path = opts.testServerPath ?? process.env['TEMPORAL_TEST_SERVER_PATH'];
  if (path) return { executable: { type: 'existing-path', path } };
  const downloadDir = opts.downloadDir ?? process.env['TEMPORAL_TEST_SERVER_DOWNLOAD_DIR'];
  return { executable: { type: 'cached-download', ...(downloadDir ? { downloadDir } : {}) } };
}

let runtimeInstalled = false;
function installRuntime(level: NonNullable<TestEnvOptions['logLevel']>) {
  if (runtimeInstalled) return;
  runtimeInstalled = true;
  try {
    Runtime.install({ logger: new DefaultLogger(level) });
  } catch {
    // Another helper (or the test itself) already installed the runtime; keep theirs.
  }
}

let queueSeq = 0;

export async function createTestEnv(opts: TestEnvOptions = {}): Promise<TestEnv> {
  installRuntime(opts.logLevel ?? 'WARN');
  const env = await TestWorkflowEnvironment.createTimeSkipping({
    ...opts.envOptions,
    server: { ...testServerConfig(opts), ...opts.envOptions?.server },
  });
  const testEnv: TestEnv = {
    env,
    get client() { return env.client; },
    async runWorker<T>(o: RunWorkerOptions, fn: (taskQueue: string) => Promise<T>): Promise<T> {
      if (!!o.workflowsPath === !!o.workflowBundle) throw new Error('runWorker: pass exactly one of workflowsPath / workflowBundle');
      const taskQueue = o.taskQueue ?? `testkit-${process.pid}-${++queueSeq}`;
      const workflowBundle = o.workflowBundle ?? (await bundleWorkflows(o.workflowsPath!));
      const worker = await Worker.create({
        ...o.worker,
        connection: env.nativeConnection,
        namespace: env.namespace ?? 'default',
        taskQueue,
        workflowBundle,
        ...(o.activities ? { activities: o.activities } : {}),
      });
      return worker.runUntil(fn(taskQueue));
    },
    sleep: (ms: number) => env.sleep(ms),
    teardown: () => env.teardown(),
    [Symbol.asyncDispose]: () => env.teardown(),
  };
  return testEnv;
}

// ---------------------------------------------------------------- bundling
/** Lets webpack resolve `import './x.js'` to `x.ts`, as tsc's Bundler resolution does in this repo. */
export const tsSourceWebpackHook: NonNullable<BundleOptions['webpackConfigHook']> = (config) => ({
  ...config,
  resolve: {
    ...config.resolve,
    extensions: [...new Set(['.ts', '.tsx', '.js', '.mjs', ...(config.resolve?.extensions ?? [])])],
    extensionAlias: { ...config.resolve?.extensionAlias, '.js': ['.ts', '.tsx', '.js'], '.mjs': ['.mts', '.mjs'] },
  },
});

const bundleCache = new Map<string, Promise<WorkflowBundle>>();

/**
 * Bundles a workflows module once per process (keyed by absolute path + options). Pass `cache: false` to force a rebuild.
 * Relative paths resolve against `from` (a directory or a file:// URL such as `import.meta.url`), default process.cwd().
 */
export function bundleWorkflows(
  workflowsPath: string,
  opts: Omit<BundleOptions, 'workflowsPath'> & { from?: string | URL; cache?: boolean } = {},
): Promise<WorkflowBundle> {
  const { from, cache = true, ...rest } = opts;
  const abs = resolveWorkflowsPath(workflowsPath, from);
  const key = JSON.stringify([abs, rest.ignoreModules ?? [], rest.workflowInterceptorModules ?? [], rest.payloadConverterPath ?? null]);
  const cached = cache ? bundleCache.get(key) : undefined;
  if (cached) return cached;
  const userHook = rest.webpackConfigHook;
  const p = bundleWorkflowCode({
    logger: new DefaultLogger('WARN'),
    ...rest,
    workflowsPath: abs,
    webpackConfigHook: (c) => (userHook ? userHook(tsSourceWebpackHook(c)) : tsSourceWebpackHook(c)),
  });
  if (cache) {
    bundleCache.set(key, p);
    p.catch(() => bundleCache.delete(key));
  }
  return p;
}

/** Resolves a workflows module path relative to a directory or a file:// URL (e.g. `import.meta.url`). */
export function resolveWorkflowsPath(workflowsPath: string, from?: string | URL): string {
  if (isAbsolute(workflowsPath)) return workflowsPath;
  if (from === undefined) return resolve(process.cwd(), workflowsPath);
  const base = from instanceof URL || from.startsWith('file:') ? dirname(fileURLToPath(from)) : from;
  return resolve(base, workflowsPath);
}
