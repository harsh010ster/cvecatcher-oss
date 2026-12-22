#!/usr/bin/env node
// Hermetic checks for deploy/prod (no Docker, no network, no YAML library: line-based reading of the compose file,
// which is written in a fixed style for this). Run: node deploy/docker/tests/check-prod.mjs
// - every service: restart policy, log rotation, memory + cpu limits, a health check
// - only Caddy publishes ports (temporal-ui only on 127.0.0.1); Postgres/Temporal only on internal networks
// - app images are built from deploy/docker/*.Dockerfile; third-party images pinned
// - the sum of memory limits fits a 8 GB server with headroom for the OS
// - every ${VAR} the compose file reads is documented in .env.example, and every .env.example key is used
// - no secret values in the compose file; .env is git-ignored
// - Caddy serves app., api. and hooks.; the restore/backup scripts and the runbook sections exist
// - an overridden ENTRYPOINT runs the same command as the image's ENTRYPOINT + CMD
// - a one-shot migrate service runs the migrations as the owner; worker, api and webhook-bridge wait for it and log in
//   as their own roles (vc_worker, vc_api, vc_bridge), created in postgres/10-init.sh without SUPERUSER/BYPASSRLS
// - every hosted-mode variable of apps/api/src/hosted/README.md reaches the api; worker and webhook-bridge get theirs
// - the runbook has the app-registration section
// - the worker runs with VC_MIGRATIONS=external and roles.mjs gives vc_worker no CREATE (the migrate service owns DDL)
// - unsubscribe links go to the API by VC_PUBLIC_API_URL (worker gets it); the app./email/* Caddy workaround is gone
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, '..', '..', '..');
// VC_PROD_DIR: check another copy (the tests break a copy on purpose).
const prod = process.env.VC_PROD_DIR ?? join(repo, 'deploy', 'prod');
const read = (p) => readFileSync(join(prod, p), 'utf8');
const errors = [];
const fail = (m) => errors.push(m);

/** Splits the top-level `services:` block into { name: text } (2-space indented service keys). */
export function servicesOf(compose) {
  const lines = compose.split('\n');
  const start = lines.findIndex((l) => l === 'services:');
  const out = {};
  let cur = null;
  for (const line of lines.slice(start + 1)) {
    if (/^\S/.test(line) && line.trim() && !line.startsWith('#')) break; // next top-level key
    const m = /^ {2}([a-z0-9-]+):\s*$/.exec(line);
    if (m) { cur = m[1]; out[cur] = ''; continue; }
    if (cur) out[cur] += `${line}\n`;
  }
  return out;
}

/** Memory string (512M, 1536M, 3G) -> MiB. */
export const mib = (s) => {
  const m = /^(\d+(?:\.\d+)?)([MG])$/.exec(s);
  if (!m) throw new Error(`bad memory value ${s}`);
  return Number(m[1]) * (m[2] === 'G' ? 1024 : 1);
};

const compose = read('docker-compose.yml');
const services = servicesOf(compose);
const appAnchor = /^x-app: &app\n([\s\S]*?)\n\n/m.exec(compose)?.[1] ?? '';
const expected = ['postgres', 'temporal', 'migrate', 'worker', 'api', 'web', 'webhook-bridge', 'caddy', 'status', 'backup', 'temporal-ui'];
// Services that run to completion (no health check, no restart); they finish before the apps start, so their memory
// limit does not add to the steady-state sum.
const ONE_SHOT = new Set(['migrate']);
for (const s of expected) if (!services[s]) fail(`service ${s} missing`);

const OS_HEADROOM_MIB = 512;
const SERVER_MIB = 8 * 1024;
let memSum = 0;
for (const [name, body] of Object.entries(services)) {
  const usesApp = body.includes('<<: *app');
  const has = (re) => re.test(body) || (usesApp && re.test(appAnchor));
  if (ONE_SHOT.has(name)) {
    if (!/^\s*restart: "no"/m.test(body)) fail(`${name}: a one-shot service needs restart: "no"`);
  } else {
    if (!has(/^\s*restart: unless-stopped/m)) fail(`${name}: no restart: unless-stopped`);
    if (!/^\s*healthcheck:/m.test(body)) fail(`${name}: no healthcheck`);
  }
  if (!has(/^\s*logging: \*logging/m)) fail(`${name}: no log rotation (logging: *logging)`);
  const mem = /limits: \{ cpus: "([\d.]+)", memory: (\w+) \}/.exec(body);
  if (!mem) fail(`${name}: no deploy.resources.limits { cpus, memory }`);
  else if (!/profiles:/.test(body) && !ONE_SHOT.has(name)) memSum += mib(mem[2]);
  const ports = /^\s*ports:\s*(.*)$/m.exec(body);
  if (ports && name !== 'caddy') {
    const block = body.slice(ports.index, ports.index + 200);
    if (!/127\.0\.0\.1:/.test(block)) fail(`${name}: publishes a port on all interfaces (only caddy may)`);
  }
  const image = /^\s*image: (\S+)/m.exec(body)?.[1];
  if (!image) fail(`${name}: no image`);
  else if (/:latest$/.test(image) || !image.includes(':')) fail(`${name}: image ${image} not pinned`);
  if (image?.startsWith('cvecatcher-') && !/\$\{VC_IMAGE_TAG:-local\}$/.test(image)) fail(`${name}: own image must be tagged \${VC_IMAGE_TAG:-local}`);
}
if (memSum > SERVER_MIB - OS_HEADROOM_MIB) fail(`memory limits add up to ${memSum} MiB; a 8 GB server needs ${OS_HEADROOM_MIB} MiB for the OS`);

// Own images come from the repository's Dockerfiles.
const builds = {
  worker: 'deploy/docker/worker.Dockerfile', api: 'deploy/docker/api.Dockerfile', web: 'deploy/docker/web.Dockerfile',
  'webhook-bridge': 'deploy/docker/webhook-bridge.Dockerfile',
};
// migrate runs the worker's image without building it: two services building one tag race and fail the upgrade.
if (!/image: cvecatcher-worker:\$\{VC_IMAGE_TAG:-local\}\n {4}pull_policy: never/.test(services.migrate ?? '') || /\n {4}build:/.test(services.migrate ?? '')) {
  fail('migrate: must use the worker image with pull_policy: never and no build of its own');
}
for (const [svc, df] of Object.entries(builds)) {
  if (!services[svc]?.includes(`build: { context: ../.., dockerfile: ${df} }`)) fail(`${svc}: not built from ${df}`);
  if (!existsSync(join(repo, df))) fail(`${df} missing`);
}

// Networks: data services never on a network with internet access.
const nets = (svc) => (/^\s*networks: \[([^\]]*)\]/m.exec(services[svc] ?? '')?.[1] ?? '').split(',').map((s) => s.trim());
for (const svc of ['postgres', 'temporal']) for (const n of nets(svc)) if (n !== 'core') fail(`${svc} is on network ${n}`);
if (!/^ {2}core: \{ internal: true \}/m.test(compose)) fail('core must be an internal network');

// Overridden entrypoints must still run the image's command.
for (const [svc, df] of Object.entries(builds)) {
  const ep = /^\s*entrypoint: (\[.*\])$/m.exec(services[svc] ?? '')?.[1];
  if (!ep) continue;
  const dockerfile = readFileSync(join(repo, df), 'utf8');
  const entry = JSON.parse(/^ENTRYPOINT (\[.*\])$/m.exec(dockerfile)[1]).slice(2).join(' '); // drop tini --
  const cmd = JSON.parse(/^CMD (\[.*\])$/m.exec(dockerfile)[1]).join(' ');
  if (!JSON.parse(ep).join(' ').includes(`exec ${entry} ${cmd}`)) fail(`${svc}: entrypoint override does not exec "${entry} ${cmd}" (the Dockerfile's)`);
}

// Variables: compose <-> .env.example.
const envExample = read('.env.example');
const documented = new Set([...envExample.matchAll(/^([A-Z][A-Z0-9_]*)=/gm)].map((m) => m[1]));
const used = new Set([...compose.matchAll(/\$\{([A-Z][A-Z0-9_]*)/g)].map((m) => m[1]));
for (const v of used) if (!documented.has(v)) fail(`docker-compose.yml reads \${${v}} but .env.example does not document it`);
for (const v of documented) if (!used.has(v)) fail(`.env.example documents ${v} but docker-compose.yml never passes it to a service`);
for (const m of envExample.matchAll(/^([A-Z0-9_]*(?:PASSWORD|SECRET|KEY|TOKEN)[A-Z0-9_]*)=(.*)$/gm)) {
  if (/_BUDGET$/.test(m[1])) continue; // a number, not a secret
  if (m[2].trim()) fail(`.env.example has a value for secret ${m[1]}`);
}
for (const m of compose.matchAll(/^\s*([A-Z0-9_]*(?:PASSWORD|SECRET|_KEY|TOKEN|PWD)[A-Z0-9_]*): (.+)$/gm)) {
  if (/_URL$/.test(m[1])) continue; // a token endpoint, not a secret
  if (!/^\$\{[A-Z0-9_]+(:[-?][^}]*)?\}$/.test(m[2].trim())) fail(`secret ${m[1]} in docker-compose.yml is not taken from .env`);
}
if (/postgres:\/\/[^:]+:(?!\$\{)/.test(compose)) fail('a DATABASE_URL embeds a literal password');
const ignore = read('.gitignore');
if (!/^\.env$/m.test(ignore)) fail('deploy/prod/.gitignore must ignore .env');

// Caddy.
const caddy = read('Caddyfile');
for (const host of ['app', 'api', 'hooks']) if (!caddy.includes(`${host}.{$VC_DOMAIN} {`)) fail(`Caddyfile: no site ${host}.{$VC_DOMAIN}`);
if (!/handle \/status\*/.test(caddy)) fail('Caddyfile: /status is not routed');

// Backups and runbook.
for (const f of ['migrate/migrate.mjs', 'migrate/roles.mjs', 'backup/backup.sh', 'backup/restore.sh', 'backup/basebackup.sh', 'backup/entrypoint.sh', 'backup/healthcheck.sh', 'scripts/restore.sh', 'scripts/upgrade.sh', 'scripts/rollback.sh', 'scripts/init-env.sh', 'status/status.mjs', 'postgres/10-init.sh']) {
  if (!existsSync(join(prod, f))) fail(`deploy/prod/${f} missing`);
}
if (!/archive_mode=on/.test(compose)) fail('postgres: WAL archiving is off');
const runbook = existsSync(join(prod, 'RUNBOOK.md')) ? read('RUNBOOK.md') : '';
for (const h of ['First install', 'Upgrade', 'Rollback', 'Restore', 'Rotate secrets', 'The server is down', 'Monitoring']) {
  if (!new RegExp(`^## .*${h}`, 'm').test(runbook)) fail(`RUNBOOK.md: no "## ${h}" section`);
}

// Least privilege: who logs in to Postgres as whom.
const envBlock = (svc) => /^ {4}environment:\n((?: {6}.*\n)+)/m.exec(services[svc] ?? '')?.[1] ?? '';
const dbUser = (svc) => /DATABASE_URL: postgres:\/\/([^:]+):/.exec(envBlock(svc))?.[1];
const LOGINS = { migrate: 'cvecatcher', worker: 'vc_worker', api: 'vc_api', 'webhook-bridge': 'vc_bridge' };
for (const [svc, user] of Object.entries(LOGINS)) {
  const got = dbUser(svc);
  if (got !== user) fail(`${svc}: logs in to Postgres as ${got ?? 'nobody'}, expected ${user}`);
}
for (const [svc, body] of Object.entries(services)) {
  if (!(svc in LOGINS) && /DATABASE_URL: postgres:\/\/cvecatcher:/.test(body)) fail(`${svc}: logs in as the database owner (only migrate may)`);
}
for (const svc of ['worker', 'api', 'webhook-bridge']) {
  if (!/^\s*migrate: \{ condition: service_completed_successfully \}/m.test(services[svc] ?? '')) fail(`${svc}: does not wait for the migrate service`);
}
if (!/^\s*command: \["vc-migrate\.mjs"\]/m.test(services.migrate ?? '')) fail('migrate: does not run vc-migrate.mjs');
for (const [src, dst] of [['migrate.mjs', 'vc-migrate.mjs'], ['roles.mjs', 'vc-roles.mjs']]) {
  if (!(services.migrate ?? '').includes(`./migrate/${src}:/app/${dst}:ro`)) fail(`migrate: does not mount migrate/${src} at /app/${dst}`);
}
const init = existsSync(join(prod, 'postgres/10-init.sh')) ? read('postgres/10-init.sh') : '';
for (const role of ['vc_api', 'vc_worker', 'vc_bridge']) {
  const line = new RegExp(`CREATE ROLE ${role} ([^;]*);`).exec(init)?.[1];
  if (!line) fail(`postgres/10-init.sh: does not create ${role}`);
  else if (!/NOSUPERUSER/.test(line) || !/NOBYPASSRLS/.test(line) || /\b(SUPERUSER|BYPASSRLS|CREATEROLE|CREATEDB)\b/.test(line.replace(/\bNO(SUPERUSER|BYPASSRLS|CREATEROLE|CREATEDB)\b/g, ''))) {
    fail(`postgres/10-init.sh: ${role} must be NOSUPERUSER NOBYPASSRLS (and nothing more)`);
  }
}
const initEnv = existsSync(join(prod, 'scripts/init-env.sh')) ? read('scripts/init-env.sh') : '';
for (const v of ['POSTGRES_PASSWORD', 'TEMPORAL_DB_PASSWORD', 'VC_DB_API_PASSWORD', 'VC_DB_WORKER_PASSWORD', 'VC_DB_BRIDGE_PASSWORD', 'VC_KMS_LOCAL_MASTER_KEY', 'VC_EMAIL_UNSUBSCRIBE_SECRETS']) {
  if (!new RegExp(`\\b${v} "\\$\\((?:hex|rnd) \\d+\\)"`).test(initEnv)) fail(`scripts/init-env.sh does not generate ${v}`);
}

// Hosted mode: every variable apps/api/src/hosted/README.md documents reaches the api service.
/** Environment keys a service receives: its own lines plus the x-... anchors it merges. */
export function envKeysOf(svcBody, composeText) {
  const keys = new Set([...(/^ {4}environment:\n((?: {6}.*\n)+)/m.exec(svcBody)?.[1] ?? '').matchAll(/^ {6}([A-Z][A-Z0-9_]*):/gm)].map((m) => m[1]));
  const merge = /^ {6}<<: (\[[^\]]*\]|\*[\w-]+)/m.exec(svcBody)?.[1] ?? '';
  for (const [, anchor] of merge.matchAll(/\*([\w-]+)/g)) {
    const block = new RegExp(`^x-[\\w-]+: &${anchor}\\n((?: {2}.*\\n)+)`, 'm').exec(composeText)?.[1] ?? '';
    for (const [, k] of block.matchAll(/^ {2}([A-Z][A-Z0-9_]*):/gm)) keys.add(k);
  }
  return keys;
}
/** Variable names in the hosted README's table: `A` / `_SECRET` siblings and {X,Y} alternatives expanded; wildcards skipped. */
export function hostedReadmeVariables(readme) {
  const out = new Set();
  const expand = (name) => {
    const m = /\{([A-Z0-9_,]+)\}/.exec(name);
    if (!m) return [name];
    return m[1].split(',').flatMap((alt) => expand(name.slice(0, m.index) + alt + name.slice(m.index + m[0].length)));
  };
  for (const line of readme.split('\n').filter((l) => l.startsWith('| `VC_'))) {
    const cell = line.split('|')[1];
    let first = null;
    let last = null;
    for (const [, tok] of cell.matchAll(/`([A-Z0-9_{},*…]+)`/g)) {
      if (tok.includes('*')) continue; // a family (VC_OIDC_*): checked through the package's own variables
      if (tok.startsWith('…') && first) { // `VC_X_URL`, `…_CLIENT_ID`: relative to the first name's stem
        last = first.replace(/_[A-Z]+$/, '') + tok.slice(1);
        for (const n of expand(last)) out.add(n);
        continue;
      }
      if (tok.startsWith('_') && last) { // `…_CLIENT_ID` / `_SECRET`: sibling of the previous name
        for (const n of expand(last)) out.add(n.replace(/_[A-Z]+$/, tok));
        continue;
      }
      for (const n of expand(tok)) out.add(n);
      first ??= tok;
      last = tok;
    }
  }
  return out;
}
const hostedReadmePath = join(repo, 'apps', 'api', 'src', 'hosted', 'README.md');
if (existsSync(hostedReadmePath)) {
  const apiKeys = envKeysOf(services.api ?? '', compose);
  const wanted = hostedReadmeVariables(readFileSync(hostedReadmePath, 'utf8'));
  for (const v of wanted) if (!apiKeys.has(v)) fail(`api: hosted variable ${v} (apps/api/src/hosted/README.md) is not passed`);
}
const SERVICE_HOSTED = {
  worker: ['VC_HOSTED', 'VC_APP_BASE_URL', 'VC_PUBLIC_API_URL', 'VC_EMAIL_PROVIDER', 'VC_EMAIL_UNSUBSCRIBE_SECRETS', 'VC_EMAIL_COMPANY_NAME', 'VC_EMAIL_POSTAL_ADDRESS', 'VC_LIMITS', 'VC_ALLOW_PRIVATE_GIT_HOSTS', 'VC_GIT_GITLAB_CLIENT_ID'],
  'webhook-bridge': ['VC_HOSTED', 'VC_WEBHOOK_SECRET_GITHUB', 'VC_WEBHOOK_SECRET_GITLAB', 'VC_SLACK_SIGNING_SECRET', 'VC_REGISTRY_WEBHOOK_SECRET', 'VC_GITHUB_APP_ID', 'VC_GITHUB_APP_PRIVATE_KEY'],
};
for (const [svc, vars] of Object.entries(SERVICE_HOSTED)) {
  const keys = envKeysOf(services[svc] ?? '', compose);
  for (const v of vars) if (!keys.has(v)) fail(`${svc}: hosted variable ${v} is not passed`);
}
if (envKeysOf(services['webhook-bridge'] ?? '', compose).has('TEMPORAL_ADDRESS')) fail('webhook-bridge: TEMPORAL_ADDRESS is deprecated, it reads VC_TEMPORAL_ADDRESS');
if (/app\.\{\$VC_DOMAIN\} \{[^}]*?handle \/email\/\*/.test(caddy)) fail('Caddyfile: app./email/* still goes to the API (unsubscribe links use VC_PUBLIC_API_URL)');
if (!/^\s+VC_MIGRATIONS: external$/m.test(services.worker ?? '')) fail('worker: VC_MIGRATIONS must be external (the migrate service runs them; vc_worker has no CREATE)');
const rolesMjs = existsSync(join(prod, 'migrate', 'roles.mjs')) ? read('migrate/roles.mjs') : '';
// The helm chart's migrate Job runs copies of the same two scripts (charts can only read files inside the chart).
for (const f of ['migrate.mjs', 'roles.mjs']) {
  const chartCopy = join(repo, 'deploy', 'helm', 'cvecatcher', 'files', f);
  const prodFile = join(prod, 'migrate', f);
  if (existsSync(prodFile) && (!existsSync(chartCopy) || readFileSync(chartCopy, 'utf8') !== readFileSync(prodFile, 'utf8'))) {
    fail(`deploy/helm/cvecatcher/files/${f} differs from deploy/prod/migrate/${f} (copy it over)`);
  }
}
if (/GRANT CREATE ON (DATABASE|SCHEMA)[^`]*TO vc_worker/.test(rolesMjs)) fail('migrate/roles.mjs: vc_worker must not get CREATE (VC_MIGRATIONS=external)');
if (!/^## .*Register the sign-in apps and the mail provider/m.test(runbook)) fail('RUNBOOK.md: no "## Register the sign-in apps and the mail provider" section');
// sign-in goes through the web app (app.<domain>), which holds the session cookie; api.<domain> is a
// different host, so a callback there sets the cookie where the web app never sees it.
if (/https:\/\/api\.<domain>\/v1\/auth\/[a-z-]+\/callback/.test(runbook)) fail('RUNBOOK.md: sign-in callbacks must be on https://app.<domain>, not api.<domain>');
if (!/VC_AUTH_CALLBACK_BASE_URL: https:\/\/app\.\$\{VC_DOMAIN\}\n/.test(compose)) fail('docker-compose.yml: the api needs VC_AUTH_CALLBACK_BASE_URL: https://app.${VC_DOMAIN} (sign-in through the web app)');
if (!/VC_API_URL: http:\/\/api:8080\n\s+(#[^\n]*\n\s+)*VC_TRUST_PROXY: "true"/.test(compose)) fail('docker-compose.yml: web needs VC_TRUST_PROXY "true" (client address for the api sign-in rate limits)');
for (const url of ['https://app.<domain>/v1/auth/github/callback', 'https://app.<domain>/sign-in/email', 'https://hooks.<domain>/webhooks/github', 'https://app.<domain>/connect/callback', 'https://api.<domain>/email/webhooks/']) {
  if (!runbook.includes(url)) fail(`RUNBOOK.md: callback URL ${url} is not listed`);
}

if (errors.length) {
  console.error(`deploy/prod checks FAILED (${errors.length}):\n  - ${errors.join('\n  - ')}`);
  process.exit(1);
}
console.log(`deploy/prod checks OK: ${Object.keys(services).length} services, memory limits ${memSum} MiB of ${SERVER_MIB}, ${used.size} variables documented`);
