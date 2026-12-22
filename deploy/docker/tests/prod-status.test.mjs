// Unit tests for deploy/prod/status/status.mjs (hermetic: fake fetch, temp files, a real local HTTP server).
//   node --test deploy/docker/tests/*.test.mjs
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { backupState, checkTarget, diskState, handler, loadConfig, overall, parseTargets, poll, renderHtml } from '../../prod/status/status.mjs';

const okFetch = (status = 200) => async () => new Response('{}', { status });

test('parseTargets: names, urls, non-critical marker, rejects junk', () => {
  assert.deepEqual(parseTargets('app=http://web:8080/healthz, scan?=http://s:1/h'), [
    { name: 'app', url: 'http://web:8080/healthz', critical: true },
    { name: 'scan', url: 'http://s:1/h', critical: false },
  ]);
  assert.deepEqual(parseTargets(''), []);
  assert.throws(() => parseTargets('noequals'));
  assert.throws(() => parseTargets('Bad Name=http://x'));
  assert.throws(() => parseTargets('x=file:///etc/passwd'));
});

test('checkTarget: 2xx is up, 5xx/redirect/network error is down, never throws', async () => {
  const t = { name: 'api', url: 'http://api/readyz', critical: true };
  assert.equal((await checkTarget(t, okFetch(200), 1000)).ok, true);
  assert.equal((await checkTarget(t, okFetch(503), 1000)).ok, false);
  assert.equal((await checkTarget(t, okFetch(302), 1000)).ok, false);
  const down = await checkTarget(t, async () => { throw new TypeError('fetch failed'); }, 1000);
  assert.deepEqual(down, { name: 'api', ok: false, ms: null, critical: true });
});

test('checkTarget: a hanging service times out as down', async () => {
  // AbortSignal.timeout does not keep the event loop alive; a real socket would. Hold it open the same way.
  const hang = (_u, init) => new Promise((_r, rej) => {
    const socket = setTimeout(() => {}, 5000);
    init.signal.addEventListener('abort', () => { clearTimeout(socket); rej(init.signal.reason); });
  });
  const r = await checkTarget({ name: 'w', url: 'http://w', critical: true }, hang, 20);
  assert.equal(r.ok, false);
});

test('backupState: fresh, stale, failed, missing, garbage', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'vc-status-'));
  try {
    const f = join(dir, 'backup.json');
    const now = Date.parse('2026-11-29T12:00:00Z');
    await writeFile(f, JSON.stringify({ ok: true, lastSuccess: '2026-11-29T03:15:00Z' }));
    assert.deepEqual(await backupState(f, 26, now), { ok: true, lastSuccess: '2026-11-29T03:15:00.000Z', ageHours: 8.8 });
    await writeFile(f, JSON.stringify({ ok: true, lastSuccess: '2026-11-27T03:15:00Z' }));
    assert.equal((await backupState(f, 26, now)).ok, false);
    await writeFile(f, JSON.stringify({ ok: false, lastSuccess: '2026-11-29T03:15:00Z' }));
    assert.equal((await backupState(f, 26, now)).ok, false, 'last attempt failed');
    await writeFile(f, JSON.stringify({ ok: false, lastSuccess: '' }));
    assert.deepEqual(await backupState(f, 26, now), { ok: false, lastSuccess: null, ageHours: null });
    await writeFile(f, 'not json');
    assert.equal((await backupState(f, 26, now)).ok, false);
    assert.equal((await backupState(join(dir, 'missing.json'), 26, now)).ok, false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('diskState: percent used and threshold', async () => {
  const fake = (bavail) => async () => ({ blocks: 1000, bsize: 4096, bavail });
  assert.deepEqual(await diskState('/x', 85, fake(500)), { ok: true, usedPercent: 50 });
  assert.deepEqual(await diskState('/x', 85, fake(100)), { ok: false, usedPercent: 90 });
  assert.deepEqual(await diskState('/x', 85, async () => { throw new Error('ENOENT'); }), { ok: false, usedPercent: null });
});

test('overall: critical down -> down; anything else failing -> degraded', () => {
  const up = { name: 'a', ok: true, ms: 1, critical: true };
  const okB = { ok: true }, okD = { ok: true };
  assert.equal(overall([up], okB, okD), 'ok');
  assert.equal(overall([up, { ...up, ok: false }], okB, okD), 'down');
  assert.equal(overall([up, { ...up, ok: false, critical: false }], okB, okD), 'degraded');
  assert.equal(overall([up], { ok: false }, okD), 'degraded');
  assert.equal(overall([up], okB, { ok: false }), 'degraded');
});

test('renderHtml escapes everything and has no script', () => {
  const html = renderHtml({
    status: 'down', checkedAt: '2026-11-29T12:00:00Z',
    checks: [{ name: '<img src=x onerror=alert(1)>', ok: false, ms: null, critical: true }],
    backup: { ok: false, lastSuccess: null, ageHours: null }, disk: { ok: true, usedPercent: 40 },
  }, 'acme "status"');
  assert.ok(!html.includes('<img'));
  assert.ok(!/<script/i.test(html));
  assert.ok(html.includes('&lt;img src=x'));
  assert.ok(html.includes('Some services are down'));
});

test('loadConfig: defaults and validation', () => {
  const c = loadConfig({ STATUS_TARGETS: 'a=http://a/h' });
  assert.equal(c.intervalMs, 30_000);
  assert.equal(c.backupMaxAgeHours, 26);
  assert.throws(() => loadConfig({ STATUS_TARGETS: 'a=http://a', STATUS_INTERVAL_SECONDS: '-1' }));
});

test('poll + handler over a real HTTP server: json, html, healthz, 404, 405, no internal detail', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'vc-status-'));
  const upstream = createServer((req, res) => { res.writeHead(req.url === '/up' ? 200 : 500); res.end('internal stack trace here'); });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${upstream.address().port}`;
  try {
    await writeFile(join(dir, 'backup.json'), JSON.stringify({ ok: true, lastSuccess: new Date().toISOString() }));
    const cfg = loadConfig({ STATUS_TARGETS: `app=${base}/up,scan?=${base}/down`, STATUS_BACKUP_STATE_FILE: join(dir, 'backup.json'), STATUS_DISK_PATH: dir, STATUS_DISK_MAX_USED_PERCENT: '100' });
    const snap = await poll(cfg);
    assert.equal(snap.status, 'degraded');
    assert.deepEqual(snap.checks.map((c) => [c.name, c.ok]), [['app', true], ['scan', false]]);

    let current = null;
    const srv = createServer(handler(() => current, 'test'));
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const url = `http://127.0.0.1:${srv.address().port}`;
    try {
      assert.equal((await fetch(`${url}/status/json`)).status, 503, 'before the first poll');
      current = snap;
      const j = await fetch(`${url}/status/json`);
      assert.equal(j.status, 200);
      assert.equal(j.headers.get('cache-control'), 'no-store');
      const body = await j.text();
      assert.match(body, /"status":"degraded"/);
      assert.ok(!body.includes('stack trace'));
      const h = await fetch(`${url}/status`);
      assert.match(h.headers.get('content-type'), /text\/html/);
      assert.match(h.headers.get('content-security-policy'), /default-src 'none'/);
      assert.equal((await fetch(`${url}/healthz`)).status, 200);
      assert.equal((await fetch(`${url}/nope`)).status, 404);
      assert.equal((await fetch(`${url}/status`, { method: 'POST' })).status, 405);
    } finally {
      await new Promise((r) => srv.close(r));
    }
  } finally {
    await new Promise((r) => upstream.close(r));
    await rm(dir, { recursive: true, force: true });
  }
});
