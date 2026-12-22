/**
 * Typed runtime configuration for every app (worker, api, webhook-bridge, web).
 * The env var names are the contract defined by deploy/helm (see deploy/helm/README.md); apps must not invent their own.
 * Parsing is strict: all problems are reported together, so a bad deployment fails fast with one clear error.
 */
import { PRODUCTS, type AiProviderKey, type Entitlement, type Region } from '@cvecatcher/contracts';

export type AppComponent = 'worker' | 'api' | 'webhook-bridge' | 'web';
export type HostingShape = 'A' | 'B' | 'C';

export interface DeploymentConfig {
  component: AppComponent;
  hostingShape: HostingShape;
  tenant: { id: string; name: string; region: Region; entitlements: Entitlement[] };
  temporal: { address: string; namespace: string; taskQueue?: string; tlsDir?: string; tlsServerName?: string; codecEndpoint?: string };
  /** Absent for components that need no database (web). */
  databaseUrl?: string;
  kms: { mode: 'local'; localMasterKey: string } | { mode: 'aws'; awsKeyArn: string; awsRegion: string } | { mode: 'none' };
  ai:
    | { provider: 'disabled'; tokenBudget: 0 }
    | { provider: 'anthropic-api'; tokenBudget: number; apiKey: string }
    | { provider: 'bedrock-eu'; tokenBudget: number; bedrockRegion: string }
    | { provider: 'vertex-eu'; tokenBudget: number; vertexProjectId: string; vertexLocation: string };
  airgap: { enabled: boolean; feedMirrorDir?: string };
  worker: { maxConcurrentActivities: number };
  http: { port: number; apiUrl?: string; webhookPublicHost?: string };
  logLevel: 'debug' | 'info' | 'warn' | 'error';
  /** Triage when no reachability analyzer supports an asset (VC_TRIAGE_UNANALYZED). */
  triageUnanalyzed: 'affected' | 'needs_human';
}

export class DeploymentConfigError extends Error {
  constructor(readonly problems: string[]) {
    super(`Invalid deployment configuration:\n- ${problems.join('\n- ')}`);
    this.name = 'DeploymentConfigError';
  }
}

const COMPONENTS: readonly AppComponent[] = ['worker', 'api', 'webhook-bridge', 'web'];
const NEEDS_DB: Record<AppComponent, boolean> = { worker: true, api: true, 'webhook-bridge': true, web: false };
const NEEDS_AI: Record<AppComponent, boolean> = { worker: true, api: false, 'webhook-bridge': false, web: false };

export function parseDeploymentConfig(env: Record<string, string | undefined> = process.env): DeploymentConfig {
  const problems: string[] = [];
  const get = (k: string) => {
    const v = env[k]?.trim();
    return v ? v : undefined;
  };
  const req = (k: string) => {
    const v = get(k);
    if (v === undefined) problems.push(`${k} is required`);
    return v ?? '';
  };
  const oneOf = <T extends string>(k: string, allowed: readonly T[], dflt?: T): T => {
    const v = get(k) ?? dflt;
    if (v === undefined || !allowed.includes(v as T)) {
      problems.push(`${k} must be one of ${allowed.join(', ')} (got ${v === undefined ? 'nothing' : JSON.stringify(v)})`);
      return (dflt ?? allowed[0]) as T;
    }
    return v as T;
  };
  const int = (k: string, dflt: number, min = 0) => {
    const raw = get(k);
    if (raw === undefined) return dflt;
    const n = Number(raw);
    if (!Number.isInteger(n) || n < min) {
      problems.push(`${k} must be an integer >= ${min}`);
      return dflt;
    }
    return n;
  };

  const component = oneOf('VC_COMPONENT', COMPONENTS);
  const hostingShape = oneOf('VC_HOSTING_SHAPE', ['A', 'B', 'C'] as const, 'A');
  const region = oneOf<Region>('VC_REGION', ['eu', 'us']);

  let entitlements: Entitlement[] = [];
  const entRaw = get('VC_ENTITLEMENTS');
  if (entRaw) {
    try {
      const parsed = JSON.parse(entRaw) as unknown;
      if (!Array.isArray(parsed) || !parsed.every((e) => e && typeof e === 'object' && PRODUCTS.includes((e as Entitlement).product))) {
        throw new Error('not an Entitlement[]');
      }
      entitlements = parsed as Entitlement[];
    } catch {
      problems.push('VC_ENTITLEMENTS must be a JSON array of { "product": "detect" | "watch" | "fix" | "comply" | "vendor", ... }');
    }
  }

  const databaseUrl = NEEDS_DB[component] ? req('DATABASE_URL') : get('DATABASE_URL');

  let kms: DeploymentConfig['kms'] = { mode: 'none' };
  if (NEEDS_DB[component]) {
    const mode = oneOf('VC_KMS_MODE', ['local', 'aws'] as const, 'local');
    if (mode === 'local') {
      const key = req('VC_KMS_LOCAL_MASTER_KEY');
      if (key && Buffer.from(key, 'base64').length !== 32) problems.push('VC_KMS_LOCAL_MASTER_KEY must be base64 of exactly 32 bytes');
      kms = { mode: 'local', localMasterKey: key };
    } else {
      kms = { mode: 'aws', awsKeyArn: req('VC_KMS_AWS_KEY_ARN'), awsRegion: req('AWS_REGION') };
    }
  }

  const airgap = get('VC_AIRGAP') === 'true';
  let ai: DeploymentConfig['ai'] = { provider: 'disabled', tokenBudget: 0 };
  if (NEEDS_AI[component]) {
    const provider = oneOf<AiProviderKey>('VC_AI_PROVIDER', ['disabled', 'anthropic-api', 'bedrock-eu', 'vertex-eu'], 'disabled');
    const tokenBudget = int('VC_AI_TOKEN_BUDGET', 0);
    if (airgap && provider !== 'disabled') problems.push('VC_AIRGAP=true requires VC_AI_PROVIDER=disabled');
    if (provider === 'anthropic-api') ai = { provider, tokenBudget, apiKey: req('ANTHROPIC_API_KEY') };
    else if (provider === 'bedrock-eu') ai = { provider, tokenBudget, bedrockRegion: req('VC_AI_BEDROCK_REGION') };
    else if (provider === 'vertex-eu') ai = { provider, tokenBudget, vertexProjectId: req('VC_AI_VERTEX_PROJECT_ID'), vertexLocation: req('VC_AI_VERTEX_LOCATION') };
    // EU tenants on anthropic-api need a zero-data-retention agreement; the worker logs this at startup.
  }

  const tlsDir = get('VC_TEMPORAL_TLS_DIR');
  const tlsServerName = get('VC_TEMPORAL_TLS_SERVER_NAME');
  const taskQueue = get('VC_TEMPORAL_TASK_QUEUE');
  const codecEndpoint = get('VC_TEMPORAL_CODEC_ENDPOINT');
  const temporal: DeploymentConfig['temporal'] = {
    address: component === 'web' ? (get('VC_TEMPORAL_ADDRESS') ?? '') : req('VC_TEMPORAL_ADDRESS'),
    namespace: component === 'web' ? (get('VC_TEMPORAL_NAMESPACE') ?? '') : req('VC_TEMPORAL_NAMESPACE'),
    ...(taskQueue ? { taskQueue } : {}),
    ...(tlsDir ? { tlsDir } : {}),
    ...(tlsServerName ? { tlsServerName } : {}),
    ...(codecEndpoint ? { codecEndpoint } : {}),
  };

  const feedMirrorDir = get('VC_FEED_MIRROR_DIR');
  if (airgap && !feedMirrorDir && component === 'worker') problems.push('VC_AIRGAP=true requires VC_FEED_MIRROR_DIR');
  const apiUrl = get('VC_API_URL');
  const webhookPublicHost = get('VC_WEBHOOK_PUBLIC_HOST');

  const cfg: DeploymentConfig = {
    component,
    hostingShape,
    tenant: { id: req('VC_TENANT_ID'), name: get('VC_TENANT_NAME') ?? get('VC_TENANT_ID') ?? '', region, entitlements },
    temporal,
    ...(databaseUrl ? { databaseUrl } : {}),
    kms,
    ai,
    airgap: { enabled: airgap, ...(feedMirrorDir ? { feedMirrorDir } : {}) },
    worker: { maxConcurrentActivities: int('VC_WORKER_MAX_CONCURRENT_ACTIVITIES', 20, 1) },
    http: { port: int('PORT', 8080, 1), ...(apiUrl ? { apiUrl } : {}), ...(webhookPublicHost ? { webhookPublicHost } : {}) },
    logLevel: oneOf('LOG_LEVEL', ['debug', 'info', 'warn', 'error'] as const, 'info'),
    triageUnanalyzed: oneOf('VC_TRIAGE_UNANALYZED', ['affected', 'needs_human'] as const, 'affected'),
  };
  if (problems.length) throw new DeploymentConfigError(problems);
  return cfg;
}

/** Config summary that is safe to log: secrets are replaced by "set" / "missing". */
export function describeDeploymentConfig(cfg: DeploymentConfig): Record<string, unknown> {
  return {
    component: cfg.component,
    hostingShape: cfg.hostingShape,
    tenant: { id: cfg.tenant.id, region: cfg.tenant.region, entitlements: cfg.tenant.entitlements.map((e) => e.product) },
    temporal: { address: cfg.temporal.address, namespace: cfg.temporal.namespace, tls: !!cfg.temporal.tlsDir },
    database: cfg.databaseUrl ? 'set' : 'missing',
    kms: cfg.kms.mode,
    ai: { provider: cfg.ai.provider, tokenBudget: cfg.ai.tokenBudget },
    airgap: cfg.airgap.enabled,
  };
}
