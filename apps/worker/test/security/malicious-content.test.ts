/**
 * WP-110 attack tests: malicious repository content through inventory, wired as the worker wires it
 * (registries.ts: UploadInventorySource over createReadersOnlyDirectoryInventory with every ecosystem adapter in
 * readers-only mode, and the same readers over a checkout directory).
 *
 * Threat: "malicious repo content". A repository (or a CI upload) is attacker-controlled input: path traversal in
 * uploaded paths, symlinks that point outside the checkout, oversized files and too many files, YAML alias bombs
 * (billion laughs), XML external entities and entity expansion (pom.xml, packages.config, *.csproj), deeply nested
 * JSON. Each must end in a refusal or a coverage gap with bounded work, never a read outside the checkout, a hang,
 * a crash of the worker process, or file content in an error.
 *
 * No timing budgets (lesson 7): boundedness is asserted on output size and on refusals, and the vitest timeout is the
 * backstop for a hang. Hermetic: the HTTP client refuses every call.
 */
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { HttpClient, Sbom } from '@cvecatcher/contracts';
import { RecordingLogger, T, fixedClock, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import {
  UploadInventorySource, UploadRejectedError, createReadersOnlyDirectoryInventory, manifestSourcesFrom, repoFiles, unsafePathReason,
  validateUploadedFiles, type UploadedFile,
} from '@cvecatcher/inventory';
import { createSchemeRegistry } from '@cvecatcher/matching';
import { isSafeRepoPath } from '@cvecatcher/platform-core';
import { createEcosystemRegistry } from '../../src/registries.js';

const clock = fixedClock('2026-11-30T10:00:00.000Z');
const target = sampleTarget({ id: 'tgt-mal', ref: 'upload:acme/payments' });
const ctx = { ...tenantContext(T), logger: new RecordingLogger() };
const refusingHttp: HttpClient = { request: async () => { throw new Error('no network in tests'); } };
const enc = (s: string) => new TextEncoder().encode(s);
const file = (path: string, content: string): UploadedFile => ({ path, content: enc(content) });

const ecosystems = createEcosystemRegistry(refusingHttp, createSchemeRegistry(), new RecordingLogger());
const manifestSources = manifestSourcesFrom(Object.fromEntries(ecosystems.list().map((a) => [a.key, a])), { readersOnly: true });
const directory = createReadersOnlyDirectoryInventory({ clock, manifestSources });
const uploads = (limits = {}) => new UploadInventorySource({ clock, sboms: { latest: async () => null }, directory, limits });

/** Reads uploaded files the way the worker does; a parser error must surface as a gap or a typed refusal, never a crash. */
async function inventory(files: UploadedFile[], limits = {}): Promise<{ sbom?: Sbom; error?: Error }> {
  try {
    return { sbom: (await uploads(limits).fromFiles(ctx, target, { files })).sbom };
  } catch (e) {
    return { error: e as Error };
  }
}
const sbomText = (r: { sbom?: Sbom }) => JSON.stringify(r.sbom ?? {});

let outside: string;
const SECRET = 'TOP-SECRET-OUTSIDE-THE-CHECKOUT-4711';
beforeAll(async () => {
  outside = await mkdtemp(join(tmpdir(), 'vc-sec-outside-'));
  await writeFile(join(outside, 'secret.txt'), SECRET);
  await writeFile(join(outside, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': {}, 'node_modules/leaked-secret-pkg': { version: '6.6.6' } } }));
});
afterAll(async () => { await rm(outside, { recursive: true, force: true }); });

describe('path traversal in uploaded paths', () => {
  it.each([
    ['../package-lock.json'], ['a/../../package-lock.json'], ['/etc/package-lock.json'], ['\\\\server\\share\\package-lock.json'], ['a\\..\\package-lock.json'],
    ['C:/work/package-lock.json'], ['c:package-lock.json'], ['~/package-lock.json'], ['./package-lock.json'], ['a//package-lock.json'], ['a/package-lock.json\u0000.txt'],
    ['a/\u001b[31mpackage-lock.json'], [`${'a/'.repeat(600)}package-lock.json`], [''],
  ])('%j is refused before anything is written', async (path) => {
    expect(unsafePathReason(path)).not.toBeNull();
    const r = await inventory([file(path, '{}')]);
    expect(r.error).toBeInstanceOf(UploadRejectedError);
    expect((r.error as UploadRejectedError).code).toBe('invalid-path');
    expect((r.error as UploadRejectedError).status).toBe(400);
  });

  it('only dependency files are accepted: source files, git metadata, keys and dotfiles are refused (GitHub workflow files are dependency files)', async () => {
    for (const p of ['src/index.js', '.git/config', '.npmrc', 'id_rsa', '.env']) {
      const r = await inventory([file(p, 'x')]);
      expect((r.error as UploadRejectedError | undefined)?.code, p).toBe('not-a-dependency-file');
    }
  });

  it('case-variant duplicates (which overwrite each other on case-insensitive disks) are refused', () => {
    expect(() => validateUploadedFiles([file('a/package-lock.json', '{}'), file('A/package-lock.json', '{}')])).toThrow(/twice/);
  });

  it('the checkout writer uses the same syntactic rule for repository paths', () => {
    for (const p of ['../x/package.json', '/x/package.json', 'a/../package.json', 'a\\package.json', '.git/hooks/post-checkout']) expect(isSafeRepoPath(p), p).toBe(false);
    expect(isSafeRepoPath('services/api/package.json')).toBe(true);
  });
});

describe('symlinks pointing outside the checkout', () => {
  it('a symlinked lockfile and a symlinked directory in a checkout are not read; nothing from outside reaches the SBOM', async () => {
    const checkout = await mkdtemp(join(tmpdir(), 'vc-sec-checkout-'));
    try {
      await writeFile(join(checkout, 'package.json'), JSON.stringify({ name: 'app', version: '1.0.0', dependencies: {} }));
      await symlink(join(outside, 'package-lock.json'), join(checkout, 'package-lock.json'));
      await mkdir(join(checkout, 'services'));
      await symlink(outside, join(checkout, 'services', 'linked'));
      const sbom = await directory.fromDirectory(ctx, target, checkout, 'a'.repeat(40));
      const text = JSON.stringify(sbom);
      expect(text).not.toContain('leaked-secret-pkg');
      expect(text).not.toContain(SECRET);
    } finally {
      await rm(checkout, { recursive: true, force: true });
    }
  });

  it('sibling reads (workspaces, path dependencies) are confined to the checkout, also through symlinks', async () => {
    const checkout = await mkdtemp(join(tmpdir(), 'vc-sec-siblings-'));
    try {
      await symlink(join(outside, 'secret.txt'), join(checkout, 'escape.txt'));
      await writeFile(join(checkout, 'inside.txt'), 'ok');
      const files = repoFiles(checkout);
      expect(files.read('inside.txt')).toBe('ok');
      expect(files.read('escape.txt')).toBeUndefined();
      expect(files.read('../secret.txt')).toBeUndefined();
      expect(files.read(join(outside, 'secret.txt'))).toBeUndefined();
      expect(files.read('a/../../secret.txt')).toBeUndefined();
    } finally {
      await rm(checkout, { recursive: true, force: true });
    }
  });
});

describe('size limits', () => {
  it('one file over the per-file limit, an upload over the total, and too many files are refused with 413', async () => {
    const big = file('package-lock.json', `{"x":"${'a'.repeat(2048)}"}`);
    expect((await inventory([big], { maxFileBytes: 1024 })).error).toMatchObject({ code: 'file-too-large', status: 413 });
    const many = Array.from({ length: 4 }, (_, i) => file(`s${i}/package-lock.json`, `{"pad":"${'b'.repeat(400)}"}`));
    expect((await inventory(many, { maxTotalBytes: 1000 })).error).toMatchObject({ code: 'upload-too-large', status: 413 });
    expect((await inventory(many, { maxFiles: 3 })).error).toMatchObject({ code: 'too-many-files', status: 413 });
  });

  it('refusals never echo file content', async () => {
    const r = await inventory([file('package-lock.json', `{"token":"${SECRET}${'c'.repeat(2048)}"}`)], { maxFileBytes: 1024 });
    expect(r.error?.message).not.toContain(SECRET);
    expect(JSON.stringify(r.error)).not.toContain(SECRET);
  });

  it('the default limits are finite (per file, total, count, path length)', async () => {
    const { DEFAULT_UPLOAD_LIMITS } = await import('@cvecatcher/inventory');
    expect(DEFAULT_UPLOAD_LIMITS.maxFileBytes).toBeLessThanOrEqual(20 * 1024 * 1024);
    expect(DEFAULT_UPLOAD_LIMITS.maxTotalBytes).toBeLessThanOrEqual(200 * 1024 * 1024);
    expect(DEFAULT_UPLOAD_LIMITS.maxFiles).toBeLessThanOrEqual(10_000);
    expect(DEFAULT_UPLOAD_LIMITS.maxPathLength).toBeLessThanOrEqual(1024);
  });
});

describe('YAML alias bombs (billion laughs)', () => {
  const laughs = (top: string) => {
    const lines = ['a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]'];
    for (let i = 1; i < 10; i++) {
      const prev = String.fromCharCode(96 + i);
      const cur = String.fromCharCode(97 + i);
      lines.push(`${cur}: &${cur} [${Array(9).fill(`*${prev}`).join(',')}]`);
    }
    return `${top}${lines.join('\n')}\n`;
  };

  it.each([
    ['pnpm-lock.yaml', "lockfileVersion: '9.0'\n"],
    ['stack.yaml', ''],
    ['pubspec.lock', ''],
    ['pubspec.yaml', 'name: app\n'],
  ])('%s with a 9^10-node alias bomb ends as a gap or a refusal, with a small SBOM', async (path, top) => {
    const r = await inventory([file(path, laughs(top))]);
    if (r.error) expect(r.error.message.length).toBeLessThan(2000);
    else {
      expect(r.sbom!.components.length).toBeLessThan(100);
      expect(sbomText(r).length).toBeLessThan(200_000);
    }
  });
});

describe('XML: external entities and entity expansion', () => {
  const xxe = (root: string, inner: string) =>
    `<?xml version="1.0"?>\n<!DOCTYPE r [\n  <!ENTITY xxe SYSTEM "file://${join(outside, 'secret.txt')}">\n  <!ENTITY lol "lol">\n  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">\n  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">\n  <!ENTITY lol9 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">\n]>\n<${root}>${inner}</${root.split(' ')[0]}>\n`;

  it.each([
    ['pom.xml', 'project xmlns="http://maven.apache.org/POM/4.0.0"', '<modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>&xxe;</artifactId><version>&lol9;</version><dependencies><dependency><groupId>&xxe;</groupId><artifactId>x</artifactId><version>&lol9;</version></dependency></dependencies>'],
    ['packages.config', 'packages', '<package id="&xxe;" version="1.0.0" /><package id="lol" version="&lol9;" />'],
    ['App/App.csproj', 'Project Sdk="Microsoft.NET.Sdk"', '<ItemGroup><PackageReference Include="&xxe;" Version="1.0.0" /><PackageReference Include="Lol" Version="&lol9;" /></ItemGroup>'],
    ['Directory.Packages.props', 'Project', '<ItemGroup><PackageVersion Include="&xxe;" Version="&lol9;" /></ItemGroup>'],
  ])('%s: the external entity is never resolved and custom entities never expand', async (path, root, inner) => {
    const r = await inventory([file(path, xxe(root, inner))]);
    const text = sbomText(r) + (r.error?.message ?? '');
    expect(text).not.toContain(SECRET);
    expect(text).not.toContain('lollollol');
    expect(text.length).toBeLessThan(200_000);
  });

  it('out-of-range character references do not crash the reader', async () => {
    const r = await inventory([file('packages.config', '<?xml version="1.0"?><packages><package id="&#x110000;" version="1.0.0" /><package id="&#99999999999;" version="1" /></packages>')]);
    expect(r.error === undefined || r.error instanceof Error).toBe(true);
  });
});

describe('deeply nested JSON', () => {
  it.each([
    ['package-lock.json', (deep: string) => `{"lockfileVersion":3,"packages":{"":{"dependencies":${deep}}}}`],
    ['composer.lock', (deep: string) => `{"packages":[{"name":"a/b","version":"1.0.0","extra":${deep}}]}`],
    ['Pipfile.lock', (deep: string) => `{"default":{"x":${deep}}}`],
    ['bom.cdx.json', (deep: string) => `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"name":"x","properties":${deep}}]}`],
  ])('%s nested 100k levels deep ends as a gap or a refusal, not a stack overflow of the worker', async (path, wrap) => {
    const deep = `${'['.repeat(100_000)}${']'.repeat(100_000)}`;
    const r = await inventory([file(path, wrap(deep))]);
    if (r.error) {
      expect(r.error).toBeInstanceOf(Error);
      expect(r.error.message.length).toBeLessThan(2000);
    } else expect(r.sbom!.components.length).toBeLessThan(10);
  });
});
