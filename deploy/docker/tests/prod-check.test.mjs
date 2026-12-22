// check-prod.mjs must pass on deploy/prod and fail on each kind of breakage (a check that never fails proves nothing).
//   node --test deploy/docker/tests/*.test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const prod = join(here, '..', '..', 'prod');
const run = (dir) => spawnSync(process.execPath, [join(here, 'check-prod.mjs')], { env: { ...process.env, ...(dir ? { VC_PROD_DIR: dir } : {}) }, encoding: 'utf8' });

test('deploy/prod passes', () => {
  const r = run();
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /deploy\/prod checks OK/);
});

const breakages = [
  ['a service without a health check', 'docker-compose.yml', (s) => s.replace(/(\n {2}web:\n[\s\S]*?)\n {4}healthcheck:\n(?: {6}.*\n)+/, '$1\n'), /web: no healthcheck/],
  ['a published database port', 'docker-compose.yml', (s) => s.replace('    networks: [core]', '    ports: ["5432:5432"]\n    networks: [core]'), /postgres: publishes a port/],
  ['memory limits over budget', 'docker-compose.yml', (s) => s.replace('memory: 2560M', 'memory: 6G'), /memory limits add up/],
  ['a literal password', 'docker-compose.yml', (s) => s.replace('POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?set POSTGRES_PASSWORD in .env}', 'POSTGRES_PASSWORD: hunter2'), /secret POSTGRES_PASSWORD/],
  ['an undocumented variable', 'docker-compose.yml', (s) => s.replace('  LOG_LEVEL: ${LOG_LEVEL:-info}\n\n', '  LOG_LEVEL: ${LOG_LEVEL:-info}\n  NEW_THING: ${NEW_THING:-}\n\n'), /NEW_THING/],
  ['an unpinned image', 'docker-compose.yml', (s) => s.replace('image: caddy:2.8.4', 'image: caddy:latest'), /caddy: image caddy:latest not pinned/],
  ['Postgres on the internet network', 'docker-compose.yml', (s) => s.replace('    networks: [core]', '    networks: [core, egress]'), /postgres is on network egress/],
  ['WAL archiving off', 'docker-compose.yml', (s) => s.replace('archive_mode=on', 'archive_mode=off'), /WAL archiving is off/],
  ['migrate building the worker image again (build race)', 'docker-compose.yml', (s) => s.replace('    pull_policy: never\n', '    pull_policy: never\n    build: { context: ../.., dockerfile: deploy/docker/worker.Dockerfile }\n'), /migrate: must use the worker image/],
  ['a missing Caddy site', 'Caddyfile', (s) => s.replace('hooks.{$VC_DOMAIN} {', 'hooks2.{$VC_DOMAIN} {'), /no site hooks/],
  ['a secret value in the template', '.env.example', (s) => s.replace('POSTGRES_PASSWORD=\n', 'POSTGRES_PASSWORD=abc\n'), /value for secret POSTGRES_PASSWORD/],
  ['a missing runbook section', 'RUNBOOK.md', (s) => s.replace('## Rotate secrets', '## Secrets'), /Rotate secrets/],
  ['an app logging in as the owner', 'docker-compose.yml', (s) => s.replace('postgres://vc_api:${VC_DB_API_PASSWORD}@', 'postgres://cvecatcher:${POSTGRES_PASSWORD}@'), /api: logs in to Postgres as cvecatcher, expected vc_api/],
  ['an app not waiting for migrations', 'docker-compose.yml', (s) => s.replace(/(\n {2}worker:\n[\s\S]*?)\n {6}migrate: \{ condition: service_completed_successfully \}/, '$1'), /worker: does not wait for the migrate service/],
  ['a one-shot service that restarts', 'docker-compose.yml', (s) => s.replace('    restart: "no"\n', ''), /migrate: a one-shot service needs restart: "no"/],
  ['a login role with BYPASSRLS', 'postgres/10-init.sh', (s) => s.replace('CREATE ROLE vc_bridge LOGIN NOSUPERUSER NOBYPASSRLS', 'CREATE ROLE vc_bridge LOGIN NOSUPERUSER BYPASSRLS'), /vc_bridge must be NOSUPERUSER NOBYPASSRLS/],
  ['a login role not created', 'postgres/10-init.sh', (s) => s.replace(/CREATE ROLE vc_worker [^;]*;\n/, ''), /does not create vc_worker/],
  ['a generated secret init-env.sh forgets', 'scripts/init-env.sh', (s) => s.replace(' VC_DB_BRIDGE_PASSWORD "$(hex 24)"', ''), /does not generate VC_DB_BRIDGE_PASSWORD/],
  ['a hosted variable the api does not get', 'docker-compose.yml', (s) => s.replace('      VC_CONNECT_STATE_SECRET: ${VC_CONNECT_STATE_SECRET:-}\n', ''), /api: hosted variable VC_CONNECT_STATE_SECRET/],
  ['a hosted anchor the api does not merge', 'docker-compose.yml', (s) => s.replace(/<<: \[\*platform-env, \*hosted-env, \*limits-env, \*email-env\]\n {6}VC_COMPONENT: api/, '<<: [*platform-env, *hosted-env, *limits-env]\n      VC_COMPONENT: api'), /api: hosted variable VC_EMAIL_PROVIDER/],
  ['a worker without the e-mail settings', 'docker-compose.yml', (s) => s.replace(/<<: \[\*platform-env, \*hosted-env, \*limits-env, \*email-env\]\n {6}VC_COMPONENT: worker/, '<<: [*platform-env, *hosted-env, *limits-env]\n      VC_COMPONENT: worker'), /worker: hosted variable VC_EMAIL_UNSUBSCRIBE_SECRETS/],
  ['the deprecated bridge variable', 'docker-compose.yml', (s) => s.replace('      TENANT_ROUTING_FILE: /config/tenant-routing.json\n', '      TEMPORAL_ADDRESS: temporal:7233\n      TENANT_ROUTING_FILE: /config/tenant-routing.json\n'), /TEMPORAL_ADDRESS is deprecated/],
  ['the app./email/* workaround back in Caddy', 'Caddyfile', (s) => s.replace('\thandle /status* {', '\thandle /email/* {\n\t\treverse_proxy api:8080\n\t}\n\thandle /status* {'), /app\.\/email\/\* still goes to the API/],
  ['a worker that migrates at start', 'docker-compose.yml', (s) => s.replace('      VC_MIGRATIONS: external\n', ''), /worker: VC_MIGRATIONS must be external/],
  ['CREATE granted to vc_worker again', 'migrate/roles.mjs', (s) => s.replace('REVOKE CREATE ON SCHEMA public FROM vc_worker', 'GRANT CREATE ON SCHEMA public TO vc_worker'), /vc_worker must not get CREATE/],
  ['roles.mjs changed without the helm chart copy', 'migrate/roles.mjs', (s) => s.replace('CONNECTION LIMIT 40', 'CONNECTION LIMIT 41'), /files\/roles\.mjs differs/],
  ['a worker without VC_PUBLIC_API_URL (unsubscribe links)', 'docker-compose.yml', (s) => s.replace('  VC_PUBLIC_API_URL: https://api.${VC_DOMAIN}\n', ''), /worker: hosted variable VC_PUBLIC_API_URL/],
  ['no app-registration section', 'RUNBOOK.md', (s) => s.replace('## Register the sign-in apps and the mail provider', '## Apps'), /Register the sign-in apps and the mail provider/],
  ['a missing callback URL', 'RUNBOOK.md', (s) => s.replaceAll('https://hooks.<domain>/webhooks/github', 'the bridge'), /callback URL https:\/\/hooks.<domain>\/webhooks\/github/],
  ['a TOKEN-named secret not from .env', 'docker-compose.yml', (s) => s.replace('VC_RESEND_API_KEY: ${VC_RESEND_API_KEY:-}', 'VC_RESEND_API_KEY: re_live_123'), /secret VC_RESEND_API_KEY/],
];

for (const [what, file, mutate, expect] of breakages) {
  test(`fails on ${what}`, () => {
    const dir = mkdtempSync(join(tmpdir(), 'vc-prod-check-'));
    try {
      cpSync(prod, dir, { recursive: true });
      const before = readFileSync(join(dir, file), 'utf8');
      const after = mutate(before);
      assert.notEqual(after, before, 'the mutation did not apply: update this test');
      writeFileSync(join(dir, file), after);
      const r = run(dir);
      assert.equal(r.status, 1, r.stdout);
      assert.match(r.stderr, expect);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
}
