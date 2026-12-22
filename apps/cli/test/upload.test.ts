/** `cvecatcher upload`: collects only dependency files, dry-run sends nothing, the token is never printed. */
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { collectDependencyFiles, runUploadCommand, type UploadIo } from '../src/upload.js';

const TOKEN = 'vc_live_s3cr3t-token-value';
const SHA = '0123456789abcdef0123456789abcdef01234567';
let root: string;
let outside: string;

beforeAll(async () => {
  root = await mkdtemp(join(tmpdir(), 'vc-cli-upload-'));
  outside = await mkdtemp(join(tmpdir(), 'vc-cli-outside-'));
  const files: Record<string, string> = {
    'package.json': '{"name":"app","dependencies":{"lodash":"^4"}}',
    'package-lock.json': '{"lockfileVersion":3,"packages":{}}',
    'src/index.js': 'const apiKey = "AKIAIOSFODNN7EXAMPLE";',
    'src/util.py': 'print(1)',
    '.env': 'TOKEN=abc',
    'README.md': '# app',
    'services/api/go.mod': 'module example.com/api\n',
    'services/api/go.sum': '',
    'services/api/main.go': 'package main',
    'node_modules/lodash/package.json': '{"name":"lodash"}',
    'dist/package.json': '{}',
    'vendor/modules.txt': '# example.com/x v1.0.0\n',
    'vendor/example.com/x/x.go': 'package x',
  };
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(dirname(join(root, rel)), { recursive: true });
    await writeFile(join(root, rel), content);
  }
  await writeFile(join(outside, 'secret.txt'), 'outside the checkout');
  await mkdir(join(root, 'linked'), { recursive: true });
  await symlink(join(outside, 'secret.txt'), join(root, 'linked', 'requirements.txt'));
  await symlink(outside, join(root, 'linkdir'));
});
afterAll(async () => {
  await rm(root, { recursive: true, force: true });
  await rm(outside, { recursive: true, force: true });
});

function io(env: Record<string, string> = {}, fetchImpl?: typeof fetch) {
  const out: string[] = [];
  const err: string[] = [];
  const calls: { url: string; init: RequestInit }[] = [];
  const value: UploadIo = {
    env: { CVECATCHER_TOKEN: TOKEN, ...env },
    cwd: root,
    out: (l) => out.push(l),
    err: (l) => err.push(l),
    fetch: (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), init: init ?? {} });
      return fetchImpl ? fetchImpl(url, init) : new Response(JSON.stringify({ outcome: 'stored', sbomId: 'sbom_upl_x', components: 3, detectRequested: true, coverageGaps: [] }), { status: 201 });
    }) as typeof fetch,
  };
  return { io: value, out, err, calls };
}

describe('collectDependencyFiles', () => {
  it('lists only dependency files; never source, secrets, node_modules, build output or symlinks', async () => {
    const r = await collectDependencyFiles(root);
    expect(r.files.map((f) => f.path)).toEqual(['package-lock.json', 'package.json', 'services/api/go.mod', 'services/api/go.sum', 'vendor/modules.txt']);
    expect(r.skippedSymlinks).toEqual(['linked/requirements.txt']);
    expect(r.oversize).toEqual([]);
  });

  it('reports files over the per-file limit', async () => {
    const r = await collectDependencyFiles(root, { maxFileBytes: 30 });
    expect(r.oversize.map((f) => f.path)).toEqual(['package-lock.json', 'package.json']);
  });
});

describe('cvecatcher upload', () => {
  it('--dry-run prints what would be sent and sends nothing', async () => {
    const t = io();
    expect(await runUploadCommand(['--target', 'tgt-1', '--api', 'https://vc.example.com', '--dry-run', '--source-revision', SHA], t.io)).toBe(0);
    expect(t.calls).toEqual([]);
    expect(t.out).toEqual([
      `Target tgt-1: 5 dependency file(s), 126 B at ${SHA}`,
      '  package-lock.json (35 B)',
      '  package.json (45 B)',
      '  services/api/go.mod (23 B)',
      '  services/api/go.sum (0 B)',
      '  vendor/modules.txt (23 B)',
      'Dry run: nothing was sent.',
    ]);
    expect(t.err).toEqual(['skipped symlink (never followed): linked/requirements.txt']);
  });

  it('uploads the dependency files with the token from the environment, never printing it', async () => {
    const t = io({ GITHUB_SHA: SHA });
    expect(await runUploadCommand(['--target', 'tgt-1', '--api', 'https://vc.example.com/base/'], t.io)).toBe(0);
    expect(t.calls).toHaveLength(1);
    const { url, init } = t.calls[0]!;
    expect(url).toBe('https://vc.example.com/base/v1/targets/tgt-1/uploads');
    expect((init.headers as Record<string, string>)['authorization']).toBe(`Bearer ${TOKEN}`);
    const body = JSON.parse(String(init.body)) as { sourceRevision: string; files: { path: string; contentBase64: string }[] };
    expect(body.sourceRevision).toBe(SHA);
    expect(body.files.map((f) => f.path)).toEqual(['package-lock.json', 'package.json', 'services/api/go.mod', 'services/api/go.sum', 'vendor/modules.txt']);
    expect(String(init.body)).not.toContain(Buffer.from('AKIAIOSFODNN7EXAMPLE').toString('base64').slice(0, 12));
    expect(t.out.at(-1)).toBe('Upload stored: sbom sbom_upl_x, 3 component(s), detection started');
    expect([...t.out, ...t.err].join('\n')).not.toContain(TOKEN);
  });

  it('uploads one SBOM with the CI workspace as basePath', async () => {
    await writeFile(join(root, 'bom.cdx.json'), '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}');
    const t = io({ GITHUB_WORKSPACE: root });
    expect(await runUploadCommand(['--target', 'tgt-1', '--api', 'https://vc.example.com', '--sbom', 'bom.cdx.json'], t.io)).toBe(0);
    const body = JSON.parse(String(t.calls[0]!.init.body)) as Record<string, unknown>;
    expect(body).toEqual({ sbom: '{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}', basePath: root });
    await rm(join(root, 'bom.cdx.json'));
  });

  it('fails clearly: no token, plain http, bad SHA, server rejection (token redacted)', async () => {
    const noToken = io();
    noToken.io.env = {};
    expect(await runUploadCommand(['--target', 'tgt-1', '--api', 'https://vc.example.com'], noToken.io)).toBe(2);
    expect(noToken.err).toEqual(['CVECATCHER_TOKEN is not set']);

    const plain = io();
    expect(await runUploadCommand(['--target', 'tgt-1', '--api', 'http://vc.example.com'], plain.io)).toBe(2);
    expect(plain.calls).toEqual([]);

    const sha = io();
    expect(await runUploadCommand(['--target', 'tgt-1', '--api', 'https://vc.example.com', '--source-revision', 'main'], sha.io)).toBe(2);

    const rejected = io({}, async () => new Response(JSON.stringify({ error: `forbidden ${TOKEN}`, details: { permission: 'teams.write' } }), { status: 403 }));
    expect(await runUploadCommand(['--target', 'tgt-1', '--api', 'https://vc.example.com'], rejected.io)).toBe(1);
    expect(rejected.err.at(-1)).toBe('upload rejected (403): forbidden [REDACTED] {"permission":"teams.write"}');

    const usage = io();
    expect(await runUploadCommand(['--api', 'https://vc.example.com'], usage.io)).toBe(2);
  });
});
