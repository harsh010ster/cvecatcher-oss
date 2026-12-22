/** Upload path safety (traversal, absolute, symlinks, oversize) and the temp-dir writer. */
import { lstat, mkdtemp, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { UploadRejectedError, assertUploadablePath, unsafePathReason, validCommitSha } from '../../src/upload/limits.js';
import { dependencyFingerprint, fileSetHash, gitBlobSha, validateUploadedFiles, withUploadedFiles, writeUploadedFiles } from '../../src/upload/files.js';
import { file } from './helpers.js';

const dirs: string[] = [];
afterEach(async () => { await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true }))); });
const tmp = async () => { const d = await mkdtemp(join(tmpdir(), 'vc-upload-test-')); dirs.push(d); return d; };

function code(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    if (e instanceof UploadRejectedError) return e.code;
    throw e;
  }
  return 'ok';
}

describe('path validation', () => {
  it.each([
    ['../package.json', 'relative path segment'],
    ['a/../../package.json', 'relative path segment'],
    ['./package.json', 'relative path segment'],
    ['/etc/package.json', 'absolute path'],
    ['C:/repo/package.json', 'absolute path'],
    ['~/package.json', 'absolute path'],
    ['a\\..\\package.json', 'backslash in path'],
    ['a//package.json', 'empty path segment'],
    ['a/package.json/', 'empty path segment'],
    ['pack\u0000age.json', 'control character in path'],
    ['', 'empty path'],
    [`${'a/'.repeat(600)}package.json`, 'path too long'],
  ])('rejects %j (%s)', (path, why) => {
    expect(unsafePathReason(path)).toBe(why);
    expect(code(() => assertUploadablePath(path))).toBe('invalid-path');
  });

  it('accepts only paths isDependencyFile accepts (never source files)', () => {
    for (const ok of ['package-lock.json', 'services/api/go.sum', 'pom.xml', 'gradle/libs.versions.toml', 'requirements/dev.txt']) {
      expect(code(() => assertUploadablePath(ok))).toBe('ok');
    }
    for (const src of ['src/index.ts', 'main.go', '.env', 'node_modules/lodash/package.json', 'id_rsa']) {
      expect(code(() => assertUploadablePath(src))).toBe('not-a-dependency-file');
    }
  });

  it('validates commit SHAs', () => {
    expect(validCommitSha('0123456789ABCDEF0123456789abcdef01234567')).toBe('0123456789abcdef0123456789abcdef01234567');
    expect(validCommitSha('a'.repeat(64))).toBe('a'.repeat(64));
    for (const bad of ['abc123', 'main', `${'a'.repeat(40)};rm -rf /`, 'g'.repeat(40)]) expect(code(() => validCommitSha(bad))).toBe('invalid-source-revision');
  });
});

describe('file-set limits', () => {
  const limits = { maxFileBytes: 10, maxTotalBytes: 25, maxFiles: 3, maxPathLength: 1024 };
  it('per file, total, count, duplicates (case-insensitive), empty', () => {
    expect(code(() => validateUploadedFiles([file('package.json', 'x'.repeat(11))], limits))).toBe('file-too-large');
    expect(code(() => validateUploadedFiles([file('a/package.json', 'x'.repeat(10)), file('b/package.json', 'x'.repeat(10)), file('c/package.json', 'x'.repeat(10))], limits))).toBe('upload-too-large');
    expect(code(() => validateUploadedFiles(['a', 'b', 'c', 'd'].map((d) => file(`${d}/go.mod`, 'm')), limits))).toBe('too-many-files');
    expect(code(() => validateUploadedFiles([file('App/go.mod', 'a'), file('app/go.mod', 'b')], limits))).toBe('duplicate-path');
    expect(code(() => validateUploadedFiles([], limits))).toBe('empty-upload');
    const e = (() => { try { validateUploadedFiles([file('package.json', 'x'.repeat(11))], limits); } catch (x) { return x as UploadRejectedError; } return null; })();
    expect(e?.status).toBe(413);
  });

  it('defaults: 20 MB per file, 200 MB total', () => {
    const big = new Uint8Array(20 * 1024 * 1024 + 1);
    expect(code(() => validateUploadedFiles([file('package-lock.json', big)]))).toBe('file-too-large');
    const ten = new Uint8Array(19 * 1024 * 1024);
    const many = Array.from({ length: 11 }, (_, i) => file(`p${i}/package-lock.json`, ten));
    expect(code(() => validateUploadedFiles(many))).toBe('upload-too-large');
  });

  it('hashes are order-independent; the fingerprint uses git blob SHAs', () => {
    const a = [file('a/go.mod', 'module a\n'), file('b/go.mod', 'module b\n')];
    expect(fileSetHash(a)).toBe(fileSetHash([...a].reverse()));
    expect(fileSetHash(a)).not.toBe(fileSetHash([file('a/go.mod', 'module a\n'), file('b/go.mod', 'module c\n')]));
    // `git hash-object` of "hello\n"
    expect(gitBlobSha(Buffer.from('hello\n'))).toBe('ce013625030ba8dba906f756967f9e9ca394464a');
    expect(dependencyFingerprint([{ path: 'b', blobSha: '2' }, { path: 'a', blobSha: '1' }])).toBe(dependencyFingerprint([{ path: 'a', blobSha: '1' }, { path: 'b', blobSha: '2' }]));
  });
});

describe('temp-dir writer', () => {
  it('writes exactly the uploaded files and removes the directory afterwards', async () => {
    let seen: string[] = [];
    let root = '';
    await withUploadedFiles([file('services/api/package-lock.json', '{}'), file('go.mod', 'module x\n')], async (r) => {
      root = r;
      seen = (await readdir(r, { recursive: true })).map(String).sort();
      expect(await readFile(join(r, 'go.mod'), 'utf8')).toBe('module x\n');
    });
    expect(seen).toEqual(['go.mod', 'services', 'services/api', 'services/api/package-lock.json']);
    await expect(lstat(root)).rejects.toThrow();
  });

  it('never follows a symlink: an existing entry makes the write fail instead of writing through it', async () => {
    const root = await tmp();
    const outside = await tmp();
    await writeFile(join(outside, 'victim'), 'original');
    await symlink(join(outside, 'victim'), join(root, 'package.json'));
    await expect(writeUploadedFiles(root, [file('package.json', 'overwritten')])).rejects.toThrow(/EEXIST/);
    expect(await readFile(join(outside, 'victim'), 'utf8')).toBe('original');
  });

  it('re-checks containment on resolved paths (defence in depth for unvalidated callers)', async () => {
    const root = await tmp();
    await expect(writeUploadedFiles(root, [file('../escape/package.json', 'x')])).rejects.toBeInstanceOf(UploadRejectedError);
  });

  it('rejects traversal before creating any directory', async () => {
    let created = false;
    await expect(withUploadedFiles([file('ok/go.mod', 'm'), file('../go.mod', 'm')], async () => {}, { tempDirs: { create: async () => { created = true; return tmp(); }, remove: async () => {} } }))
      .rejects.toMatchObject({ code: 'invalid-path' });
    expect(created).toBe(false);
  });
});
