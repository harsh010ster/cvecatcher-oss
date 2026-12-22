import { describe, expect, it } from 'vitest';
import { RecordingLogger, tenantContext, fixedClock } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '../../src/runtime/http.js';
import { GitHubApiError } from '../../src/github/app-client.js';
import { DependabotAlertsClient, parseDependabotAlert } from '../../src/github/dependabot-alerts.js';

const API = 'https://api.github.com';
const TOKEN = 'ghs_' + 'b'.repeat(36);
const page = (n: number, per = 2) => `GET ${API}/repos/acme/app/dependabot/alerts?state=open&per_page=${per}&page=${n}`;

/** Recorded shape of GitHub's response (trimmed to the fields GitHub documents; bodies we must drop included). */
function alert(n: number, over: { eco?: string; name?: string; path?: string; ghsa?: string; cve?: string | null } = {}) {
  const ghsa = over.ghsa ?? `GHSA-aaaa-bbbb-${String(n).padStart(4, '0')}`;
  const cve = over.cve === undefined ? `CVE-2026-${1000 + n}` : over.cve;
  return {
    number: n,
    state: 'open',
    html_url: `https://github.com/acme/app/security/dependabot/${n}`,
    dependency: { package: { ecosystem: over.eco ?? 'npm', name: over.name ?? `pkg-${n}` }, manifest_path: over.path ?? 'web/package-lock.json', scope: 'runtime' },
    security_advisory: {
      ghsa_id: ghsa, cve_id: cve, summary: 'SECRET SUMMARY TEXT', description: 'long body that must never be stored',
      identifiers: [{ type: 'GHSA', value: ghsa }, ...(cve ? [{ type: 'CVE', value: cve }] : [])],
    },
    security_vulnerability: { vulnerable_version_range: '< 1.2.3', first_patched_version: { identifier: '1.2.3' } },
    dismissed_by: { login: 'someone' },
  };
}

function client(recordings: ConstructorParameters<typeof RecordedHttpClient>[0], perPage = 2) {
  const http = new RecordedHttpClient(recordings);
  const tokens = { installationToken: async () => TOKEN };
  const c = new DependabotAlertsClient({ http, tokens, perPage, clock: fixedClock('2026-12-02T00:00:00.000Z') });
  return { c, http };
}

describe('DependabotAlertsClient', () => {
  it('pages with per_page/page until a short page and returns coordinates only', async () => {
    const { c, http } = client({
      [page(1)]: { body: [alert(1), alert(2, { eco: 'pip', name: 'Django', path: 'requirements.txt' })] },
      [page(2)]: { body: [alert(3, { eco: 'rust', name: 'tokio', path: 'Cargo.lock', cve: null })] },
    });
    const logger = new RecordingLogger();
    const r = await c.listOpenAlerts({ ...tenantContext('t-acme'), logger }, 'acme/app');
    expect(http.requests).toEqual([page(1), page(2)]);
    expect(r.status).toBe('ok');
    if (r.status !== 'ok') return;
    expect(r.truncated).toBe(false);
    expect(r.alerts.map((a) => [a.number, a.ecosystem, a.package, a.manifestPath])).toEqual([
      [1, 'npm', 'pkg-1', 'web/package-lock.json'], [2, 'pypi', 'Django', 'requirements.txt'], [3, 'cargo', 'tokio', 'Cargo.lock'],
    ]);
    expect(r.alerts[0]!.ids).toEqual(['CVE-2026-1001', 'GHSA-AAAA-BBBB-0001']);
    expect(r.alerts[2]!.ids).toEqual(['GHSA-AAAA-BBBB-0003']);
    const serialised = JSON.stringify(r) + JSON.stringify(logger.lines);
    expect(serialised).not.toMatch(/SECRET SUMMARY|long body|someone|html_url|security\/dependabot/);
    expect(serialised).not.toContain(TOKEN);
  });

  it('a full last page asks for one more (empty) page', async () => {
    const { c, http } = client({ [page(1)]: { body: [alert(1), alert(2)] }, [page(2)]: { body: [] } });
    const r = await c.listOpenAlerts(tenantContext('t-acme'), 'acme/app');
    expect(http.requests).toHaveLength(2);
    expect(r.status === 'ok' && r.alerts.length).toBe(2);
  });

  it('stops at maxPages and reports truncated', async () => {
    const http = new RecordedHttpClient({ [page(1)]: { body: [alert(1), alert(2)] } });
    const c = new DependabotAlertsClient({ http, tokens: { installationToken: async () => TOKEN }, perPage: 2, maxPages: 1 });
    const r = await c.listOpenAlerts(tenantContext('t-acme'), 'acme/app');
    expect(r).toMatchObject({ status: 'ok', truncated: true });
  });

  it('403 without the permission is a typed not-permitted result, not an error', async () => {
    const { c } = client({ [page(1)]: { status: 403, body: { message: 'Resource not accessible by integration', documentation_url: 'https://docs.github.com/rest' } } });
    await expect(c.listOpenAlerts(tenantContext('t-acme'), 'acme/app')).resolves.toEqual({ status: 'not-permitted' });
  });

  it('alerts switched off and unknown repos are typed results too', async () => {
    const off = client({ [page(1)]: { status: 403, body: { message: 'Dependabot alerts are disabled for this repository.' } } });
    await expect(off.c.listOpenAlerts(tenantContext('t-acme'), 'acme/app')).resolves.toEqual({ status: 'disabled' });
    const gone = client({ [page(1)]: { status: 404, body: { message: 'Not Found' } } });
    await expect(gone.c.listOpenAlerts(tenantContext('t-acme'), 'acme/app')).resolves.toEqual({ status: 'not-found' });
  });

  it('other failures throw GitHubApiError with the status only', async () => {
    const limited = client({ [page(1)]: { status: 403, body: { message: 'You have exceeded a secondary rate limit.' } } });
    await expect(limited.c.listOpenAlerts(tenantContext('t-acme'), 'acme/app')).rejects.toBeInstanceOf(GitHubApiError);
    const { c } = client({ [page(1)]: { status: 500, body: { message: 'boom' } } });
    await expect(c.listOpenAlerts(tenantContext('t-acme'), 'acme/app')).rejects.toBeInstanceOf(GitHubApiError);
  });

  it('rejects repo names that could change the URL', async () => {
    const { c } = client({});
    await expect(c.listOpenAlerts(tenantContext('t-acme'), '../x')).rejects.toThrow(/invalid repository/);
    await expect(c.listOpenAlerts(tenantContext('t-acme'), 'a/b?state=dismissed')).rejects.toThrow(/invalid repository/);
  });

  it('parse: actions has no ecosystem of ours; alerts without coordinates are skipped', () => {
    expect(parseDependabotAlert(alert(9, { eco: 'actions', name: 'actions/checkout', path: '.github/workflows/ci.yml' }))).toMatchObject({ ecosystem: null, githubEcosystem: 'actions' });
    expect(parseDependabotAlert({ number: 1, dependency: {} })).toBeNull();
    expect(parseDependabotAlert(null)).toBeNull();
    expect(parseDependabotAlert(alert(4, { eco: 'erlang' }))?.ecosystem).toBe('hex');
  });
});
