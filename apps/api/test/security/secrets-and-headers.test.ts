/**
 * WP-110 attack tests: secrets never in logs, error bodies or plaintext storage; security headers on every API
 * response (real hosted composition, PGlite).
 *
 * Threats: a Git token, session cookie, CSRF token, magic-link token, OAuth code or provider secret ends up in a log
 * line (log shipping widens who can read it), in an error body (reflected to an attacker), or in a database row in
 * plaintext (a DB dump becomes a token dump); a response is framed, sniffed or cached by a shared proxy.
 * HSTS is set by the edge proxy (deploy/prod/Caddyfile), not the app: checked against that file.
 * One hosted world for the file (lesson 14).
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ALL_FLAGS_ON, hostedEnv, startHostedWorld, type HostedWorld, type Res } from '../hosted-world.js';

const GOOD_TOKEN = 'glpat-hostedworld-0001';
const BAD_TOKEN = 'glpat-rejected-00000';
let w: HostedWorld;
let cookie = '';
let csrf: Record<string, string> = {};
/** Every secret value this file sends or receives; none may show up in a log line or an error body. */
const secrets: string[] = [];
const responses: Res[] = [];

function headerLines(h: Headers): string[] {
  const out: string[] = [];
  h.forEach((v, k) => {
    if (k !== 'set-cookie') out.push(`${k}: ${v}`);
  });
  return out;
}

async function call(...a: Parameters<HostedWorld['call']>): Promise<Res> {
  const r = await w.call(...a);
  responses.push(r);
  return r;
}

beforeAll(async () => {
  w = await startHostedWorld(hostedEnv(ALL_FLAGS_ON));
  // A full sign-in (OAuth code + state, login cookie, session cookie, CSRF), a magic link, a token connection.
  const start = await call('GET', '/v1/auth/github/start?returnTo=/onboarding');
  const { code, state } = w.external.oauth.approve(start.location!);
  const loginCookie = start.setCookie('__Secure-vc_login')!;
  const cb = await call('GET', `/v1/auth/github/callback?code=${code}&state=${state}`, { cookie: loginCookie });
  cookie = cb.setCookie('__Host-vc_session')!;
  const me = await call('GET', '/v1/me', { cookie });
  csrf = { 'x-csrf-token': String(me.json.csrfToken) };
  const n = w.external.emails.length;
  await call('POST', '/v1/auth/email/start', { body: { email: 'privacy-check@customer.example' } });
  const magic = /token=([A-Za-z0-9_.~%-]+)/.exec(w.external.emails[n]!.text)![1]!;
  // An old link's GET only points at the landing page (its Location carries the caller's own token, checked
  // below rather than in the leak scan); POST { token } spends it once.
  magicToken = decodeURIComponent(magic);
  scanned = await w.call('GET', `/v1/auth/email/verify?token=${magic}`);
  await call('POST', '/v1/auth/email/verify', { body: { token: decodeURIComponent(magic) } });
  await call('POST', '/v1/auth/email/verify', { body: { token: decodeURIComponent(magic) } }); // replay: refused, must not log the token either
  const c = await call('POST', '/v1/connections', { cookie, headers: csrf, body: { provider: 'gitlab', auth: 'token', token: GOOD_TOKEN } });
  expect(c.status, c.text).toBe(201);
  await call('POST', '/v1/connections', { cookie, headers: csrf, body: { provider: 'gitlab', auth: 'token', token: BAD_TOKEN } });
  const env = hostedEnv(ALL_FLAGS_ON);
  secrets.push(
    GOOD_TOKEN, BAD_TOKEN, code, state, loginCookie.split('=')[1]!, cookie.split('=')[1]!, cookie.split('=')[1]!.split('~')[0]!, cookie.split('~')[1]!,
    csrf['x-csrf-token']!, decodeURIComponent(magic),
    env['VC_AUTH_GITHUB_CLIENT_SECRET']!, env['VC_POSTMARK_SERVER_TOKEN']!,
    env['VC_POSTMARK_WEBHOOK_BASIC_AUTH']!, env['VC_CONNECT_GITLAB_CLIENT_SECRET']!,
  );
}, 120_000);

let scanned: Res;
let magicToken = '';

afterAll(async () => {
  await w?.close();
});

describe('hostile input never echoes secrets or internals in error bodies', () => {
  it('malformed, oversized, wrongly typed and unknown requests get short JSON errors without stack traces', async () => {
    const hostile: [string, string, Parameters<HostedWorld['call']>[2]][] = [
      ['POST', '/v1/connections', { cookie, headers: { ...csrf, 'content-type': 'application/json' }, raw: `{"token":"${GOOD_TOKEN}"` }],
      ['POST', '/v1/connections', { cookie, headers: csrf, body: { provider: 'gitlab', auth: 'token', token: { $gt: '' } } }],
      ['POST', '/v1/connections', { cookie, headers: csrf, body: { provider: "gitlab'; DROP TABLE secrets;--", auth: 'token', token: GOOD_TOKEN } }],
      ['POST', '/v1/repos', { cookie, headers: { ...csrf, 'content-type': 'application/json' }, raw: 'x'.repeat(1024 * 1024 + 10) }],
      ['POST', '/v1/repos', { cookie, headers: { ...csrf, 'content-type': 'text/xml' }, raw: '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a SYSTEM "file:///etc/passwd">]><x>&a;</x>' }],
      ['POST', '/v1/repos', { cookie, headers: csrf, body: JSON.parse('{"__proto__":{"isAdmin":true},"connectionId":"x","fullName":"a/b"}') }],
      ['GET', '/v1/findings/%E0%A4%A', { cookie }],
      ['GET', `/v1/findings?limit=${'9'.repeat(400)}`, { cookie }],
      ['GET', '/v1/findings/..%2F..%2Fetc%2Fpasswd', { cookie }],
      // PUT /v1/teams/:id used to crash in hosted mode (VC-SA-11); fixed in the Wave 16 integration, so it is no longer hostile input.
      ['DELETE', '/v1/me', { cookie, headers: csrf }],
      ['GET', '/v1/does-not-exist', { cookie }],
      ['GET', '/v1/repos', { headers: { authorization: `Bearer ${GOOD_TOKEN}` } }],
      ['GET', '/v1/repos', { headers: { cookie: `__Host-vc_session=${GOOD_TOKEN}~${GOOD_TOKEN}` } }],
      ['POST', '/email/webhooks/postmark', { raw: '{"RecordType":"Bounce"}', headers: { authorization: `Basic ${Buffer.from('pm-hook:wrong').toString('base64')}` } }],
    ];
    const bad: string[] = [];
    for (const [m, p, o] of hostile) {
      const r = await call(m, p, o);
      expect(r.status, `${m} ${p}`).toBeGreaterThanOrEqual(400);
      expect(r.text.length, `${m} ${p}`).toBeLessThan(2000);
      if (/\bat [^\s]+ \(|\.ts:\d+|node_modules|stack|SELECT |INSERT |relation "|syntax error/i.test(r.text)) bad.push(`${m} ${p}: ${r.text}`);
      if (r.status === 500) expect(r.json).toEqual({ error: 'internal error' });
    }
    expect(bad).toEqual([]);
  });

  it('no response body, Location or header carries a secret value it was not meant to (only Set-Cookie holds the session)', () => {
    const leaks: string[] = [];
    for (const r of responses) {
      const visible = [r.text, r.location ?? '', ...headerLines(r.headers)].join('\n');
      for (const s of secrets) {
        // GET /v1/me returns the CSRF token by design (the web app echoes it); the OAuth start redirect carries the state.
        if (s === csrf['x-csrf-token'] && r.json?.csrfToken === s) continue;
        if (s === secrets[3] && r.location?.startsWith('https://github.com/')) continue;
        if (visible.includes(s)) leaks.push(`${r.status} body/header contains secret #${secrets.indexOf(s)}`);
      }
    }
    expect(leaks).toEqual([]);
  });

  it('GET verify (an old link) echoes only the caller\'s own token, into the web app landing page, and sets no cookie', () => {
    const token = magicToken;
    expect(scanned.status).toBe(302);
    expect(scanned.location).toBe(`https://app.cvecatcher.example/sign-in/email?token=${encodeURIComponent(token)}`);
    expect(scanned.headers.get('set-cookie')).toBeNull();
    const visible = [scanned.text, ...headerLines(scanned.headers)].join('\n');
    for (const s of secrets) if (s !== token) expect(visible.includes(s), `secret #${secrets.indexOf(s)}`).toBe(false);
  });
});

describe('secrets never reach the logs', () => {
  it('no log line holds a token, cookie, CSRF token, magic-link token, OAuth code or provider secret', () => {
    const logged = JSON.stringify(w.logger.lines);
    expect(w.logger.lines.length).toBeGreaterThan(20);
    const found = secrets.filter((s) => logged.includes(s)).map((s) => `secret #${secrets.indexOf(s)}`);
    expect(found).toEqual([]);
  });

  it('no log line holds an email address, a raw request path with ids, or a query string', () => {
    const logged = JSON.stringify(w.logger.lines);
    expect(logged).not.toMatch(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}/);
    expect(logged).not.toContain('token=');
    expect(logged).not.toContain('code=');
    // Request lines carry the route pattern, never the concrete path.
    const requestLines = w.logger.lines.filter((l) => l.msg === 'request');
    expect(requestLines.length).toBeGreaterThan(10);
    for (const l of requestLines) expect(String(l.fields['route'])).toMatch(/^(unmatched|[A-Z]+ \/[a-z0-9/:_-]*)$/);
  });

  it('an unexpected error is logged by error class only', () => {
    // The only known crash (PUT /v1/teams, VC-SA-11) is fixed, so this may find no error line; whatever is logged at
    // error level above stays short (class and route, never a stack, body or token).
    const errors = w.logger.lines.filter((l) => l.level === 'error');
    for (const e of errors) for (const v of Object.values(e.fields)) expect(String(v).length).toBeLessThan(200);
  });
});

describe('secrets at rest', () => {
  it('no table stores a Git token, session token, refresh token, magic-link token or provider secret in plaintext', async () => {
    const tables = await w.db.admin((sql) => sql.query<{ s: string; t: string }>(
      "SELECT table_schema AS s, table_name AS t FROM information_schema.tables WHERE table_type = 'BASE TABLE' AND table_schema NOT IN ('pg_catalog', 'information_schema')",
    ));
    expect(tables.rows.length).toBeGreaterThan(20);
    const hits: string[] = [];
    for (const { s, t } of tables.rows) {
      const { rows } = await w.db.admin((sql) => sql.query<{ j: string }>(`SELECT row_to_json(x)::text AS j FROM "${s}"."${t}" x`));
      const dump = rows.map((r) => r.j).join('\n');
      for (const v of secrets) if (dump.includes(v)) hits.push(`${s}.${t} holds secret #${secrets.indexOf(v)}`);
    }
    expect(hits).toEqual([]);
  });
});

describe('security headers on API responses', () => {
  const expectHardened = (r: Res, what: string, frame = true) => {
    expect(r.headers.get('x-content-type-options'), what).toBe('nosniff');
    expect(r.headers.get('cache-control'), what).toBe('no-store');
    expect(r.headers.get('referrer-policy'), what).toBe('no-referrer');
    if ((r.headers.get('content-type') ?? '').includes('html')) {
      expect(r.headers.get('content-security-policy'), what).toMatch(/default-src 'none'/);
    } else if (frame) {
      expect(r.headers.get('x-frame-options'), what).toBe('DENY');
      expect(r.headers.get('content-security-policy'), what).toContain("frame-ancestors 'none'");
    }
    expect(r.headers.get('x-powered-by'), what).toBeNull();
  };

  it('every route answer (2xx, 3xx, 4xx, 5xx) is no-store, nosniff, not frameable, no referrer', async () => {
    const samples: [string, string, Parameters<HostedWorld['call']>[2]?][] = [
      ['GET', '/v1/me', { cookie }],
      ['GET', '/v1/repos', { cookie }],
      ['GET', '/v1/auth/github/start'],
      ['GET', '/v1/auth/github/callback?code=x&state=y'],
      ['GET', '/v1/repos'],
      ['POST', '/v1/repos', { cookie }],
      ['GET', '/v1/nope', { cookie }],
      ['PATCH', '/v1/repos', { cookie }],
      ['PUT', '/v1/teams/team-2', { cookie, headers: csrf, body: {} }],
      ['GET', '/email/unsubscribe?token=forged'],
    ];
    for (const [m, p, o] of samples) expectHardened(await w.call(m, p, o ?? {}), `${m} ${p}`);
    // Provider webhook answers (machine to machine, never rendered) are nosniff/no-store; framing does not apply.
    expectHardened(await w.call('POST', '/email/webhooks/postmark', { raw: '{}' }), 'POST /email/webhooks/postmark', false);
  });

  it('health endpoints leak no versions or internals', async () => {
    for (const p of ['/healthz', '/readyz']) {
      const r = await w.call('GET', p);
      expect(r.status).toBe(200);
      expect(r.headers.get('x-powered-by')).toBeNull();
      expect(r.text).not.toMatch(/version|node|postgres|\d+\.\d+\.\d+/i);
    }
  });

  it('HSTS (1 year, subdomains), nosniff and no Server header are set at the edge for every public host', () => {
    const caddy = readFileSync(fileURLToPath(new URL('../../../../deploy/prod/Caddyfile', import.meta.url)), 'utf8');
    const common = /\(common\) \{([\s\S]*?)\n\}/.exec(caddy)?.[1] ?? '';
    expect(common).toMatch(/Strict-Transport-Security "max-age=(\d+); includeSubDomains"/);
    expect(Number(/max-age=(\d+)/.exec(common)![1])).toBeGreaterThanOrEqual(31536000);
    expect(common).toContain('-Server');
    // Access logs drop query strings (magic-link and report tokens), cookies and Authorization headers.
    expect(common).toMatch(/request>uri regexp \\\?\.\*/);
    expect(common).toContain('request>headers>Cookie delete');
    expect(common).toContain('request>headers>Authorization delete');
    for (const host of ['app', 'api', 'hooks']) {
      const block = new RegExp(`${host}\\.\\{\\$VC_DOMAIN\\} \\{([\\s\\S]*?)\\n\\}`).exec(caddy)?.[1] ?? '';
      expect(block, host).toContain('import common');
    }
  });
});
