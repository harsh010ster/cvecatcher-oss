#!/usr/bin/env node
// The /status page of the single-server deploy (deploy/prod). No dependencies: runs on the stock Node 22 image.
//
// Every STATUS_INTERVAL_SECONDS it polls each service's health endpoint on the internal Docker networks, reads the
// backup state file the backup container writes, and checks free disk space. Visitors get the cached result, so
// public traffic never fans out to the services. Answers:
//   GET /status        HTML page (no scripts), refreshes itself every 60 s
//   GET /status/json   {"status":"ok"|"degraded"|"down", ...}: point an uptime monitor at it (keyword "status":"ok")
//   GET /healthz       this process is alive
// Optionally pings STATUS_HEARTBEAT_URL (e.g. a healthchecks.io check) after every poll where everything is ok, so
// silence (server down, Docker down, or a service unhealthy) raises an alert from outside.
//
// Nothing internal leaks: only the service names, up/down and response time are shown, never error messages.
import { createServer } from 'node:http';
import { readFile, statfs } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

/** @typedef {{ name: string, url: string, critical: boolean }} Target */
/** @typedef {{ name: string, ok: boolean, ms: number | null, critical: boolean }} CheckResult */

/** Parses "name=url,name=url" (a trailing "?" on the name marks a non-critical check). */
export function parseTargets(spec) {
  /** @type {Target[]} */
  const out = [];
  for (const part of (spec ?? '').split(',').map((s) => s.trim()).filter(Boolean)) {
    const eq = part.indexOf('=');
    if (eq <= 0) throw new Error(`STATUS_TARGETS: "${part}" is not name=url`);
    let name = part.slice(0, eq).trim();
    const url = part.slice(eq + 1).trim();
    const critical = !name.endsWith('?');
    if (!critical) name = name.slice(0, -1);
    if (!/^[a-z0-9-]+$/.test(name)) throw new Error(`STATUS_TARGETS: invalid name "${name}"`);
    if (!/^https?:\/\//.test(url)) throw new Error(`STATUS_TARGETS: invalid url for ${name}`);
    out.push({ name, url, critical });
  }
  return out;
}

/** @param {Target} t @param {typeof fetch} fetchImpl @param {number} timeoutMs @returns {Promise<CheckResult>} */
export async function checkTarget(t, fetchImpl, timeoutMs, now = () => performance.now()) {
  const start = now();
  try {
    const res = await fetchImpl(t.url, { signal: AbortSignal.timeout(timeoutMs), redirect: 'manual' });
    await res.arrayBuffer().catch(() => undefined);
    return { name: t.name, ok: res.status >= 200 && res.status < 300, ms: Math.round(now() - start), critical: t.critical };
  } catch {
    return { name: t.name, ok: false, ms: null, critical: t.critical };
  }
}

/**
 * Backup freshness from the state file written by deploy/prod/backup/backup.sh:
 * {"lastSuccess":"<ISO time>","lastAttempt":"<ISO time>","ok":true|false}
 * @returns {Promise<{ ok: boolean, lastSuccess: string | null, ageHours: number | null }>}
 */
export async function backupState(path, maxAgeHours, nowMs = Date.now()) {
  try {
    const s = JSON.parse(await readFile(path, 'utf8'));
    const last = typeof s.lastSuccess === 'string' ? Date.parse(s.lastSuccess) : NaN;
    if (Number.isNaN(last)) return { ok: false, lastSuccess: null, ageHours: null };
    const ageHours = Math.round(((nowMs - last) / 3_600_000) * 10) / 10;
    return { ok: ageHours <= maxAgeHours && s.ok !== false, lastSuccess: new Date(last).toISOString(), ageHours };
  } catch {
    return { ok: false, lastSuccess: null, ageHours: null };
  }
}

/** @returns {Promise<{ ok: boolean, usedPercent: number | null }>} */
export async function diskState(path, maxUsedPercent, statfsImpl = statfs) {
  try {
    const s = await statfsImpl(path);
    const total = Number(s.blocks) * Number(s.bsize);
    const avail = Number(s.bavail) * Number(s.bsize);
    if (!total) return { ok: false, usedPercent: null };
    const usedPercent = Math.round((1 - avail / total) * 1000) / 10;
    return { ok: usedPercent < maxUsedPercent, usedPercent };
  } catch {
    return { ok: false, usedPercent: null };
  }
}

/**
 * down: a critical service fails. degraded: a non-critical service, the backup or the disk is not ok.
 * @param {CheckResult[]} checks
 */
export function overall(checks, backup, disk) {
  if (checks.some((c) => c.critical && !c.ok)) return 'down';
  if (checks.some((c) => !c.ok) || !backup.ok || !disk.ok) return 'degraded';
  return 'ok';
}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export function renderHtml(snap, title) {
  const label = { ok: 'All systems working', degraded: 'Working, with a problem the operator is looking at', down: 'Some services are down' }[snap.status];
  const color = { ok: '#1a7f37', degraded: '#9a6700', down: '#cf222e' }[snap.status];
  const rows = snap.checks
    .map((c) => `<tr><td>${esc(c.name)}</td><td class="${c.ok ? 'up' : 'dn'}">${c.ok ? 'up' : 'down'}</td><td>${c.ms === null ? '-' : `${c.ms} ms`}</td></tr>`)
    .join('');
  const backup = snap.backup.lastSuccess ? `last good backup ${esc(snap.backup.ageHours)} h ago` : 'no backup recorded yet';
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="60"><meta name="robots" content="noindex"><title>${esc(title)} status</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:2rem auto;padding:0 1rem;color:#1f2328;background:#fff}
@media(prefers-color-scheme:dark){body{color:#e6edf3;background:#0d1117}}h1{font-size:1.4rem}.s{color:${color};font-weight:600}
table{border-collapse:collapse;width:100%}td{padding:.4rem .2rem;border-bottom:1px solid #8884}.up{color:#1a7f37}.dn{color:#cf222e}
small{color:#8b949e}</style></head><body><h1>${esc(title)} status</h1><p class="s">${esc(label)}</p>
<table><tbody>${rows}<tr><td>backups</td><td class="${snap.backup.ok ? 'up' : 'dn'}">${snap.backup.ok ? 'ok' : 'late'}</td><td>${backup}</td></tr>
<tr><td>disk</td><td class="${snap.disk.ok ? 'up' : 'dn'}">${snap.disk.ok ? 'ok' : 'nearly full'}</td><td>${snap.disk.usedPercent === null ? '-' : `${esc(snap.disk.usedPercent)} % used`}</td></tr>
</tbody></table><p><small>Checked ${esc(snap.checkedAt)} (UTC). Machine-readable: <a href="/status/json">/status/json</a></small></p></body></html>`;
}

export function loadConfig(env) {
  const int = (k, d) => {
    const v = env[k];
    if (v === undefined || v === '') return d;
    const n = Number(v);
    if (!Number.isFinite(n) || n <= 0) throw new Error(`${k} must be a positive number`);
    return n;
  };
  return {
    targets: parseTargets(env.STATUS_TARGETS),
    port: int('PORT', 8080),
    intervalMs: int('STATUS_INTERVAL_SECONDS', 30) * 1000,
    timeoutMs: int('STATUS_TIMEOUT_SECONDS', 5) * 1000,
    backupStateFile: env.STATUS_BACKUP_STATE_FILE || '/state/backup.json',
    backupMaxAgeHours: int('STATUS_BACKUP_MAX_AGE_HOURS', 26),
    diskPath: env.STATUS_DISK_PATH || '/state',
    diskMaxUsedPercent: int('STATUS_DISK_MAX_USED_PERCENT', 85),
    heartbeatUrl: env.STATUS_HEARTBEAT_URL || '',
    title: env.STATUS_TITLE || 'cvecatcher',
  };
}

export async function poll(cfg, fetchImpl = fetch, nowMs = Date.now()) {
  const checks = await Promise.all(cfg.targets.map((t) => checkTarget(t, fetchImpl, cfg.timeoutMs)));
  const backup = await backupState(cfg.backupStateFile, cfg.backupMaxAgeHours, nowMs);
  const disk = await diskState(cfg.diskPath, cfg.diskMaxUsedPercent);
  const status = overall(checks, backup, disk);
  return { status, checkedAt: new Date(nowMs).toISOString().replace(/\.\d+Z$/, 'Z'), checks, backup, disk };
}

/** The HTTP handler over the latest snapshot (null before the first poll finishes). */
export function handler(getSnap, title) {
  return (req, res) => {
    const path = (req.url ?? '/').split('?')[0];
    const send = (code, type, body) => {
      res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'" });
      res.end(req.method === 'HEAD' ? undefined : body);
    };
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(405, 'text/plain', 'method not allowed\n');
    if (path === '/healthz') return send(200, 'application/json', '{"ok":true}\n');
    const snap = getSnap();
    if (path === '/status/json' || path === '/status.json') {
      if (!snap) return send(503, 'application/json', '{"status":"starting"}\n');
      // 200 even when down, so a keyword monitor can tell "down" (keyword missing) from "status page unreachable".
      return send(200, 'application/json', `${JSON.stringify(snap)}\n`);
    }
    if (path === '/status' || path === '/status/' || path === '/') {
      if (!snap) return send(503, 'text/plain', 'starting\n');
      return send(200, 'text/html; charset=utf-8', renderHtml(snap, title));
    }
    return send(404, 'text/plain', 'not found\n');
  };
}

async function main() {
  const cfg = loadConfig(process.env);
  let snap = null;
  const log = (msg, extra = {}) => process.stdout.write(`${JSON.stringify({ time: new Date().toISOString(), service: 'status', msg, ...extra })}\n`);
  let last = 'unknown';
  const tick = async () => {
    try {
      snap = await poll(cfg);
      if (snap.status !== last) log('status changed', { from: last, to: snap.status, failing: snap.checks.filter((c) => !c.ok).map((c) => c.name), backup: snap.backup.ok, disk: snap.disk.ok });
      last = snap.status;
      if (cfg.heartbeatUrl && snap.status === 'ok') await fetch(cfg.heartbeatUrl, { signal: AbortSignal.timeout(10_000) }).catch(() => log('heartbeat failed'));
    } catch {
      log('poll failed');
    }
  };
  await tick();
  setInterval(tick, cfg.intervalMs).unref();
  const server = createServer(handler(() => snap, cfg.title));
  server.listen(cfg.port, () => log('status listening', { port: cfg.port, targets: cfg.targets.map((t) => t.name) }));
  const stop = () => server.close(() => process.exit(0));
  process.once('SIGTERM', stop);
  process.once('SIGINT', stop);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => {
    process.stderr.write(`status failed to start: ${e instanceof Error ? e.message : 'unknown error'}\n`);
    process.exit(1);
  });
}
