// End-to-end part of deploy/local/smoke.sh. Runs INSIDE the stack (piped into `docker compose exec -T web node`), so
// the computer needs nothing but Docker. It talks to the same edge Caddy as your browser (edge:3000 is
// localhost:3000) and to Mailpit's API. Prints PASS/FAIL/INFO lines; exits 1 on any FAIL.
const APP = 'http://edge:3000';
const API = 'http://edge:3001';
const MAILPIT = 'http://mailpit:8025';
const stamp = Date.now().toString(36);

let failures = 0;
const pass = (m) => console.log(`PASS  ${m}`);
const info = (m) => console.log(`INFO  ${m}`);
const fail = (m) => { failures++; console.log(`FAIL  ${m}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function json(url, init) {
  const res = await fetch(url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(30_000) });
  const text = await res.text();
  let body;
  try { body = text ? JSON.parse(text) : undefined; } catch { body = text; }
  return { status: res.status, headers: res.headers, body };
}

/** The newest Mailpit message to `to`, waiting up to `ms`. Returns { subject, text, html } or undefined. */
async function mailTo(to, ms) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    const r = await json(`${MAILPIT}/api/v1/search?query=${encodeURIComponent(`to:"${to}"`)}&limit=5`);
    const m = r.body?.messages?.[0];
    if (m) {
      const full = await json(`${MAILPIT}/api/v1/message/${m.ID}`);
      return { subject: m.Subject, text: full.body?.Text ?? '', html: full.body?.HTML ?? '' };
    }
    await sleep(1000);
  }
  return undefined;
}

// ---------------------------------------------------------------- 1. sign-in by e-mail link (proves app + API + mail)
async function signIn() {
  const email = `smoke-${stamp}@example.test`;
  const start = await json(`${API}/v1/auth/email/start`, {
    method: 'POST', headers: { 'content-type': 'application/json', origin: 'http://localhost:3000' }, body: JSON.stringify({ email }),
  });
  if (start.status === 404) {
    info(`e-mail sign-in is switched off (login-email flag), skipped the sign-in e-mail check (${JSON.stringify(start.body)})`);
    return;
  }
  if (start.status !== 202 && start.status !== 200) return fail(`POST /v1/auth/email/start answered ${start.status}: ${JSON.stringify(start.body)}`);
  const mail = await mailTo(email, 30_000);
  if (!mail) return fail('the sign-in e-mail did not reach Mailpit within 30 s (api logs: docker compose logs api)');
  pass(`sign-in e-mail reached Mailpit ("${mail.subject}")`);
  const link = /https?:\/\/[^\s"'<>]*token=[A-Za-z0-9._~%-]+/.exec(mail.text || mail.html)?.[0]?.replace(/&amp;/g, '&');
  if (!link) return fail('no sign-in link with a token in the e-mail');
  // The link opens the web app's landing page (localhost:3000 is edge:3000 here). Opening it must NOT sign in
  // (mail scanners open every link); the page's button POSTs the token to the web server, which sets the cookie.
  const url = new URL(link);
  if (url.origin !== 'http://localhost:3000' || url.pathname !== '/sign-in/email') return fail(`the sign-in link opens ${url.origin}${url.pathname}, not the web app's sign-in page`);
  const token = url.searchParams.get('token') ?? '';
  const page = await json(`${APP}/sign-in/email?token=${encodeURIComponent(token)}`);
  if (page.status !== 200 || (page.headers.getSetCookie?.() ?? []).length) return fail(`opening the sign-in link answered ${page.status} or set a cookie by itself`);
  const verify = await json(`${APP}/auth/email/verify`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: APP }, body: `token=${encodeURIComponent(token)}`,
  });
  const cookie = (verify.headers.getSetCookie?.() ?? []).map((c) => c.split(';')[0]).join('; ');
  if (verify.status !== 303) return fail(`the sign-in button answered ${verify.status}: ${JSON.stringify(verify.body).slice(0, 200)}`);
  if (!cookie) return fail(`the sign-in button set no session cookie (redirect to ${verify.headers.get('location')})`);
  const to = verify.headers.get('location') ?? '';
  if (!to.startsWith('http://localhost:3000')) return fail(`signing in redirects to ${to}, not the web app`);
  // Same-origin request from the web app (it checks Origin against Host).
  const me = await json(`${APP}/v1/me`, { headers: { cookie, origin: APP } });
  if (me.status !== 200) return fail(`GET /v1/me with the new session answered ${me.status}: ${JSON.stringify(me.body).slice(0, 200)}`);
  pass('signed in with the e-mail link through the web app (landing page, then the button); /v1/me answers 200');
}

await signIn().catch((e) => fail(`sign-in check crashed: ${e?.message ?? e}`));
process.exit(failures ? 1 : 0);
