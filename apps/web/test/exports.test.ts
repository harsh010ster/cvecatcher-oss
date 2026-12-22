// @vitest-environment happy-dom
/**
 * The Exports page (/exports) and the audit page for a workspace with only Detect: every download button is
 * there, works, and a failure shows a plain message; no plan or signing text; the http client asks the right routes.
 */
import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { HttpApiClient, type FetchLike } from '../src/api/client.js';
import { MockApiClient, type MockApiOptions } from '../src/api/mock.js';
import { ApiError, type ApiClient } from '../src/api/types.js';
import { mountApp, type MountedApp } from '../src/client/app.js';

let root: HTMLElement;
let app: MountedApp | undefined;
const T0 = Date.parse('2026-11-28T12:00:00.000Z');

beforeEach(() => {
  root = document.createElement('div');
  document.body.appendChild(root);
});
afterEach(() => {
  app?.destroy();
  app = undefined;
  document.body.replaceChildren();
  vi.restoreAllMocks();
});

const mock = (o: MockApiOptions = {}) => new MockApiClient({ products: ['detect'], now: () => T0, history: true, ...o });
const settle = async () => {
  for (let i = 0; i < 30; i++) await new Promise((r) => setTimeout(r, 0));
};
async function start(api: ApiClient, path: string): Promise<void> {
  app = mountApp(root, api, { path, history: false, listen: false, now: () => T0, pollMs: 3000, setTimeout: () => undefined, redirect: () => undefined });
  await app.ready;
  await settle();
}
const all = (sel: string) => [...document.querySelectorAll<HTMLElement>(sel)];
const button = (name: string) => {
  const b = all('button').find((x) => x.textContent!.trim() === name);
  if (!b) throw new Error(`no button ${name}: ${all('button').map((x) => x.textContent).join(' | ')}`);
  return b as HTMLButtonElement;
};
const click = async (name: string) => {
  button(name).click();
  await settle();
};

describe('Findings page Download', () => {
  it('saves exactly the rows the filters show: the filters go to the api', async () => {
    const blobs: Blob[] = [];
    vi.spyOn(URL, 'createObjectURL').mockImplementation((b: Blob | MediaSource) => (blobs.push(b as Blob), 'blob:mock'));
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const api = mock({ products: ['detect', 'watch', 'fix'] });
    await start(api, '/findings');
    await click('Download');
    const sel = document.querySelector<HTMLSelectElement>('#filter-priority')!;
    sel.value = 'critical';
    sel.dispatchEvent(new Event('change'));
    await settle();
    const repo = document.querySelector<HTMLSelectElement>('#filter-repo')!;
    repo.value = repo.options[1]!.value;
    repo.dispatchEvent(new Event('change'));
    await settle();
    await click('Download');
    expect(api.calls.filter((c) => c.startsWith('downloadExport'))).toEqual([
      'downloadExport findings {}',
      `downloadExport findings ${JSON.stringify({ priority: 'critical', ref: repo.value })}`,
    ]);
    expect(blobs).toHaveLength(2);
  });

  it('shows a failure under the button', async () => {
    const api = mock({ products: ['detect', 'watch', 'fix'] });
    api.failExport = new ApiError(500, 'boom', 'internal');
    await start(api, '/findings');
    await click('Download');
    expect(document.querySelector('main .error-slot')!.textContent!.length).toBeGreaterThan(0);
  });
});

describe('Exports page', () => {
  it('is in the sidebar and shows every download with one sentence, for a Detect-only workspace', async () => {
    await start(mock(), '/exports');
    expect(document.title).toBe('Exports · cvecatcher');
    expect(all('a').some((a) => a.getAttribute('href') === '/exports' && a.textContent!.includes('Exports'))).toBe(true);
    expect(all('main h2').map((x) => x.textContent)).toEqual(['Audit log', 'Findings export', 'Software parts list', 'Vulnerability statements', 'EU Cyber Resilience Act report draft']);
    for (const b of ['Download audit log', 'Download spreadsheet', 'Download for this repository', 'Download all repositories (zip)', 'Download vulnerability statements', 'Download report draft']) expect(button(b)).toBeTruthy();
    expect(all('.export-card').every((c) => c.querySelector('p')!.textContent!.length > 20)).toBe(true);
    expect(document.querySelector('main')!.textContent).not.toMatch(/upgrade|available on team|signed|signature|attestation/i);
    expect(all('select[name="sbom-repo"] option').length).toBeGreaterThan(0);
  });

  it('each button asks for its own file and saves it', async () => {
    const blobs: Blob[] = [];
    vi.spyOn(URL, 'createObjectURL').mockImplementation((b: Blob | MediaSource) => (blobs.push(b as Blob), 'blob:mock'));
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const api = mock();
    await start(api, '/exports');
    for (const b of ['Download audit log', 'Download spreadsheet', 'Download vulnerability statements', 'Download for this repository', 'Download all repositories (zip)']) await click(b);
    expect(api.calls.filter((c) => c.startsWith('downloadExport'))).toEqual(['downloadExport audit-log', 'downloadExport findings', 'downloadExport vex', 'downloadExport sbom', 'downloadExport sbom-zip']);
    expect(blobs).toHaveLength(5);
    expect(blobs[4]!.type).toBe('application/zip');
  });

  it('the report draft needs its four fields, then downloads', async () => {
    vi.spyOn(URL, 'createObjectURL').mockImplementation(() => 'blob:mock');
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const api = mock();
    await start(api, '/exports');
    await click('Download report draft');
    expect(api.calls.some((c) => c === 'downloadExport cra')).toBe(false);
    expect(document.querySelector('main')!.textContent).toContain('Fill in all four fields first.');
    const set = (n: string, v: string) => ((document.querySelector(`input[name="${n}"]`) as HTMLInputElement).value = v);
    set('manufacturerName', 'Acme GmbH');
    set('mainEstablishment', 'de');
    set('contactPoint', 'psirt@acme.example');
    set('productName', 'Acme Pay');
    await click('Download report draft');
    expect(api.calls).toContain('downloadExport cra');
  });

  it('a failed download shows a plain message, not the server text, and the button works again', async () => {
    const api = mock();
    api.failExport = new ApiError(500, 'TypeError: boom at db.ts:12', 'internal');
    await start(api, '/exports');
    await click('Download audit log');
    const msg = document.querySelector('.export-card .error-slot')!.textContent!;
    expect(msg.length).toBeGreaterThan(10);
    expect(msg).not.toContain('boom');
    expect(button('Download audit log').disabled).toBe(false);
  });
});

describe('audit page for a Detect-only workspace', () => {
  it('shows the document and its export buttons, with no plan text', async () => {
    await start(mock(), '/reports/audit');
    expect(document.querySelector('.audit-doc')).not.toBeNull();
    expect(all('.audit-buttons button').map((b) => b.textContent)).toEqual(['Save as PDF', 'Download JSON', 'Download CSV']);
    expect(document.querySelector('.plan-locked')).toBeNull();
  });
});

describe('no upgrade text in the files of this work package', () => {
  it.each(['../src/client/views/audit.ts', '../src/client/views/exports.ts'])('%s', (f) => {
    const src = readFileSync(new URL(f, import.meta.url), 'utf8');
    expect(src).not.toMatch(/available on Team|plan_upgrade_required|See plans|attestation|signed/i);
  });
});

describe('HttpApiClient.downloadExport', () => {
  const body = (s: string) => new TextEncoder().encode(s).buffer as ArrayBuffer;
  function client(status = 200, content = 'x') {
    const urls: string[] = [];
    const fetch: FetchLike = async (url) => {
      urls.push(url);
      return {
        status,
        ok: status < 400,
        json: async () => ({ error: 'forbidden', details: { permission: 'comply.read' } }),
        arrayBuffer: async () => body(content),
        headers: { get: (n) => (n === 'content-disposition' ? 'attachment; filename="named.json"' : n === 'content-type' ? 'application/json' : null) },
      };
    };
    return { urls, api: new HttpApiClient({ fetch, now: () => new Date(T0) }) };
  }

  it('asks the right route for each file', async () => {
    const { api, urls } = client();
    await api.downloadExport({ kind: 'audit-log' });
    await api.downloadExport({ kind: 'findings' });
    await api.downloadExport({ kind: 'findings', filter: { priority: 'high', ref: 'acme/web', team: 't1', fix: 'no', suppressed: 'include' } });
    await api.downloadExport({ kind: 'findings', filter: { suppressed: 'hide' } });
    await api.downloadExport({ kind: 'vex' });
    await api.downloadExport({ kind: 'sbom', repo: 'tgt-1', format: 'spdx' });
    await api.downloadExport({ kind: 'sbom-zip', format: 'both' });
    await api.downloadExport({ kind: 'cra', repo: 'tgt-1', manufacturerName: 'Acme GmbH', mainEstablishment: 'DE', contactPoint: 'a@b.example', productName: 'P' });
    expect(urls).toEqual([
      '/v1/comply/audit-export',
      '/v1/reports/export?format=csv',
      '/v1/reports/export?view=groups&format=csv&priority=high&ref=acme%2Fweb&team=t1&fix=no&suppressed=include',
      '/v1/reports/export?view=groups&format=csv',
      '/v1/comply/vex?format=openvex',
      '/v1/sbom/repos/tgt-1?format=spdx',
      '/v1/sbom/bundle?format=both',
      '/v1/sbom/repos/tgt-1/cra?manufacturerName=Acme%20GmbH&mainEstablishment=DE&contactPoint=a%40b.example&productName=P',
    ]);
  });

  it('returns the file name from the server and the bytes of a zip', async () => {
    const { api } = client(200, 'PK');
    const f = await api.downloadExport({ kind: 'sbom-zip', format: 'cyclonedx' });
    expect(f.name).toBe('named.json');
    expect(f.data).toBeInstanceOf(Uint8Array);
    expect((await api.downloadExport({ kind: 'vex' })).data).toBe('PK');
  });

  it('turns a refusal into an ApiError', async () => {
    const { api } = client(403);
    await expect(api.downloadExport({ kind: 'vex' })).rejects.toMatchObject({ status: 403 });
  });
});
