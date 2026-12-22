/**
 * Dependency files uploaded by CI -> a private temp directory holding exactly those files.
 * Every path is validated syntactically (unsafePathReason) and against isDependencyFile before anything is written;
 * files are created with O_EXCL inside a fresh mkdtemp directory whose subdirectories we create ourselves, so no
 * symlink can be followed and nothing can be written outside it. Content is never logged.
 */
import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve, sep } from 'node:path';
import { canonicalJson, sha256Hex } from '@cvecatcher/contracts';
import { cmp } from '../cyclonedx.js';
import { DEFAULT_UPLOAD_LIMITS, UploadRejectedError, assertUploadablePath, type UploadLimits } from './limits.js';

export interface UploadedFile {
  /** Repo-relative path, e.g. "services/api/package-lock.json". */
  path: string;
  content: Uint8Array;
}

/** Git blob SHA-1 of a file's content ("blob <len>\0<content>"), the same address GitHub's tree API returns. */
export function gitBlobSha(content: Uint8Array): string {
  return createHash('sha1').update(`blob ${content.byteLength}\0`).update(content).digest('hex');
}

/** contracts v0.6 Sbom.dependencyFingerprint: sha256 over the sorted "<path>\t<git blob sha>" lines. */
export function dependencyFingerprint(entries: readonly { path: string; blobSha: string }[]): string {
  return sha256Hex(entries.map((e) => `${e.path}\t${e.blobSha}`).sort(cmp).join('\n'));
}

/** Content hash of an upload's file set (path + content), independent of the order files arrive in. */
export function fileSetHash(files: readonly UploadedFile[]): string {
  return sha256Hex(canonicalJson(files.map((f) => [f.path, createHash('sha256').update(f.content).digest('hex')]).sort((a, b) => cmp(a[0]!, b[0]!))));
}

/**
 * Validates an upload's file set: safe repo-relative dependency-file paths, no duplicates, per-file / total / count
 * limits. Returns the files sorted by path. Throws UploadRejectedError.
 */
export function validateUploadedFiles(files: readonly UploadedFile[], limits: Pick<UploadLimits, 'maxFileBytes' | 'maxTotalBytes' | 'maxFiles' | 'maxPathLength'> = DEFAULT_UPLOAD_LIMITS): UploadedFile[] {
  if (files.length === 0) throw new UploadRejectedError('empty-upload', 'no dependency files in the upload');
  if (files.length > limits.maxFiles) throw new UploadRejectedError('too-many-files', `more than ${limits.maxFiles} files`);
  const seen = new Set<string>();
  let total = 0;
  for (const f of files) {
    assertUploadablePath(f.path, limits);
    // Case-insensitive duplicates would overwrite each other on case-insensitive file systems.
    const key = f.path.toLowerCase();
    if (seen.has(key)) throw new UploadRejectedError('duplicate-path', 'the same path was uploaded twice', f.path);
    seen.add(key);
    if (f.content.byteLength > limits.maxFileBytes) throw new UploadRejectedError('file-too-large', `file exceeds ${limits.maxFileBytes} bytes`, f.path);
    total += f.content.byteLength;
    if (total > limits.maxTotalBytes) throw new UploadRejectedError('upload-too-large', `upload exceeds ${limits.maxTotalBytes} bytes`);
  }
  return [...files].sort((a, b) => cmp(a.path, b.path));
}

export interface TempDirs {
  create(): Promise<string>;
  remove(path: string): Promise<void>;
}
export const nodeUploadTempDirs: TempDirs = {
  create: () => mkdtemp(join(tmpdir(), 'vc-upload-')),
  remove: (p) => rm(p, { recursive: true, force: true }),
};

/**
 * Writes validated files under `root` (which must be a fresh, empty directory). Re-checks containment on the resolved
 * path as a second line of defence and creates every file with the "wx" flag (fails on an existing entry, symlinks
 * included).
 */
export async function writeUploadedFiles(root: string, files: readonly UploadedFile[]): Promise<void> {
  const base = resolve(root) + sep;
  for (const f of files) {
    const target = resolve(root, f.path);
    if (!target.startsWith(base)) throw new UploadRejectedError('invalid-path', 'rejected path: outside the upload directory', f.path);
    await mkdir(dirname(target), { recursive: true });
    await writeFile(target, f.content, { flag: 'wx', mode: 0o600 });
  }
}

/** Runs `fn` over a temp directory holding exactly `files` (validated), and always removes it. */
export async function withUploadedFiles<T>(files: readonly UploadedFile[], fn: (root: string, files: UploadedFile[]) => Promise<T>, opts: { limits?: Partial<UploadLimits>; tempDirs?: TempDirs } = {}): Promise<T> {
  const valid = validateUploadedFiles(files, { ...DEFAULT_UPLOAD_LIMITS, ...opts.limits });
  const temps = opts.tempDirs ?? nodeUploadTempDirs;
  const root = await temps.create();
  try {
    await writeUploadedFiles(root, valid);
    return await fn(root, valid);
  } finally {
    await temps.remove(root);
  }
}
