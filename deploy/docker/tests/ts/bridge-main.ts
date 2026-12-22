/**
 * apps/webhook-bridge/src/main.ts, self-hosted with a database (how deploy/prod starts it): the repositories are the
 * Postgres ones the worker and api write, Git-host webhooks are mounted, and the Temporal address comes from
 * VC_TEMPORAL_ADDRESS (TEMPORAL_ADDRESS still works, with a deprecation warning). PGlite and a recording Temporal
 * gateway: no Docker, no network. Run: node --test deploy/docker/tests/bridge-main.test.mjs
 */
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { RecordingLogger, sampleTarget } from '../../../../packages/contracts/src/fakes/index.ts';
import type { TenantContext } from '../../../../packages/contracts/src/index.ts';
import { INVENTORY_MIGRATIONS_DIR } from '../../../../packages/inventory/src/store.ts';
import { PgTargetRepository } from '../../../../packages/inventory/src/index.ts';
import {
  createPgliteDb,
  LocalKms,
  migrate,
  parseMasterKey,
  PgGitConnectionStore,
  PgSecretStore,
  PgTenantRepository,
  type Db,
} from '../../../../packages/platform-core/src/index.ts';
import { startBridge, temporalAddressEnv, type RunningBridge } from '../../../../apps/webhook-bridge/src/main.ts';
import { RecordingTemporalGateway } from '../../../../apps/webhook-bridge/src/temporal.ts';

const repo = join(import.meta.dirname, '..', '..', '..', '..');
const FIXTURES = join(repo, 'apps', 'webhook-bridge', 'test', 'hosts', 'fixtures');
const T = 't-acme';
const MASTER = randomBytes(32).toString('base64');
const GH_SECRET = 'gh-webhook-secret';
const GL_SECRET = 'gl-connection-secret';

async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = createServer().listen(0, () => {
      const a = s.address();
      s.close(() => resolve(typeof a === 'object' && a ? a.port : 0));
    });
  });
}

describe('webhook-bridge main.ts with a database (self-hosted)', () => {
  let db: Db;
  let dir: string;
  let bridge: RunningBridge;
  let base: string;
  const gateway = new RecordingTemporalGateway();
  const logger = new RecordingLogger();

  before(async () => {
    db = await createPgliteDb();
    await migrate(db, [join(repo, 'packages', 'platform-core', 'migrations'), INVENTORY_MIGRATIONS_DIR]);
    const ctx: TenantContext = { tenantId: T, region: 'eu', logger };
    await new PgTenantRepository(db).upsert({ id: T, name: 'Acme', region: 'eu', entitlements: [{ product: 'detect' }], aiProvider: 'disabled', aiTokenBudget: 0, retention: { findingsDays: 365, auditDays: 365, sbomDays: 365 } as never, createdAt: '2026-01-01T00:00:00.000Z' });
    const secrets = new PgSecretStore(db, new LocalKms(db, parseMasterKey(MASTER)));
    await secrets.put(T, 'governance.personal_ref_pepper', randomBytes(32).toString('base64')); // apps/api creates it
    const gitlab = await new PgGitConnectionStore(db).create(ctx, { provider: 'gitlab', auth: 'oauth', account: 'acme-group', secretRef: 'conn-gl', createdBy: 'u' }, '2026-01-01T00:00:00.000Z');
    await secrets.put(T, 'conn-gl.webhook', GL_SECRET);
    const targets = new PgTargetRepository(db);
    await targets.upsert(ctx, sampleTarget({ id: 'tgt-gh', tenantId: T, ref: 'acme/payments', provider: 'github' }));
    await targets.upsert(ctx, sampleTarget({ id: 'tgt-gl', tenantId: T, ref: 'acme-group/backend/api', provider: 'gitlab', connectionId: gitlab.id }));

    dir = mkdtempSync(join(tmpdir(), 'vc-bridge-main-'));
    writeFileSync(join(dir, 'routing.json'), JSON.stringify({ tenants: { [T]: { region: 'eu', githubInstallations: ['555'] } } }));
    const port = await freePort();
    base = `http://127.0.0.1:${port}`;
    bridge = await startBridge({
      VC_COMPONENT: 'webhook-bridge',
      VC_TENANT_ID: T,
      VC_REGION: 'eu',
      DATABASE_URL: 'postgres://unused', // the test passes its PGlite instead
      VC_KMS_MODE: 'local',
      VC_KMS_LOCAL_MASTER_KEY: MASTER,
      TEMPORAL_ADDRESS: 'temporal:7233', // the old name: still accepted, with a warning
      VC_TEMPORAL_NAMESPACE: 'default',
      TENANT_ROUTING_FILE: join(dir, 'routing.json'),
      GITHUB_WEBHOOK_SECRET: GH_SECRET,
      PORT: String(port),
    }, { db, gateway, logger });
  });

  after(async () => {
    await bridge?.close();
    await db?.close();
    rmSync(dir, { recursive: true, force: true });
  });

  it('a GitHub push starts the inventory of the target stored in Postgres', async () => {
    const body = readFileSync(join(FIXTURES, 'github-push.json'));
    const res = await fetch(`${base}/webhooks/github`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-github-event': 'push',
        'x-github-delivery': 'd-gh-1',
        'x-hub-signature-256': `sha256=${createHmac('sha256', GH_SECRET).update(body).digest('hex')}`,
      },
      body,
    });
    assert.ok(res.status < 300, `status ${res.status}: ${await res.text()}`);
    assert.ok(gateway.starts.some((s) => s.tenantId === T && JSON.stringify(s.args).includes('tgt-gh')), JSON.stringify(gateway.starts));
  });

  it('GitLab webhooks are mounted: a push verified with the connection secret scans the GitLab target', async () => {
    const res = await fetch(`${base}/webhooks/gitlab`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-gitlab-event': 'Push Hook', 'x-gitlab-event-uuid': 'd-gl-1', 'x-gitlab-token': GL_SECRET },
      body: readFileSync(join(FIXTURES, 'gitlab-push.json')),
    });
    assert.ok(res.status < 300, `status ${res.status}: ${await res.text()}`);
    assert.ok(gateway.starts.some((s) => s.tenantId === T && JSON.stringify(s.args).includes('tgt-gl')), JSON.stringify(gateway.starts));
    const bad = await fetch(`${base}/webhooks/gitlab`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-gitlab-event': 'Push Hook', 'x-gitlab-event-uuid': 'd-gl-2', 'x-gitlab-token': 'wrong' },
      body: readFileSync(join(FIXTURES, 'gitlab-push.json')),
    });
    assert.equal(bad.status, 401);
  });

  it('warns that TEMPORAL_ADDRESS is deprecated (names only, never values)', () => {
    const w = logger.lines.find((l) => l.level === 'warn' && /TEMPORAL_ADDRESS/.test(l.msg));
    assert.ok(w, JSON.stringify(logger.lines.map((l) => l.msg)));
    assert.ok(!JSON.stringify(logger.lines).includes(MASTER), 'the master key was logged');
    assert.ok(!JSON.stringify(logger.lines).includes(GH_SECRET), 'a webhook secret was logged');
  });
});

describe('temporalAddressEnv', () => {
  it('VC_TEMPORAL_ADDRESS wins; TEMPORAL_ADDRESS fills it in with one warning; neither: unchanged', () => {
    const l1 = new RecordingLogger();
    assert.equal(temporalAddressEnv({ VC_TEMPORAL_ADDRESS: 'a:1', TEMPORAL_ADDRESS: 'b:2' }, l1).VC_TEMPORAL_ADDRESS, 'a:1');
    assert.equal(l1.lines.length, 0);
    const l2 = new RecordingLogger();
    assert.equal(temporalAddressEnv({ TEMPORAL_ADDRESS: 'b:2' }, l2).VC_TEMPORAL_ADDRESS, 'b:2');
    assert.equal(l2.lines.filter((l) => l.level === 'warn').length, 1);
    const l3 = new RecordingLogger();
    assert.equal(temporalAddressEnv({}, l3).VC_TEMPORAL_ADDRESS, undefined);
    assert.equal(l3.lines.length, 0);
  });
});
