/**
 * Limits and validation shared by the upload API, the ingest service and the CLI.
 * Every check is pure and deterministic; errors never echo uploaded content (it may be proprietary).
 */
import { isDependencyFile } from '../dependency-files.js';

export interface UploadLimits {
  /** Max bytes of one uploaded SBOM document. */
  maxSbomBytes: number;
  /** Max components an uploaded SBOM may list. */
  maxComponents: number;
  /** Max bytes of one dependency file. */
  maxFileBytes: number;
  /** Max bytes of all dependency files of one upload. */
  maxTotalBytes: number;
  /** Max number of dependency files of one upload. */
  maxFiles: number;
  /** Max length of a repo-relative path. */
  maxPathLength: number;
}

const MB = 1024 * 1024;
export const DEFAULT_UPLOAD_LIMITS: Readonly<UploadLimits> = Object.freeze({
  maxSbomBytes: 50 * MB,
  maxComponents: 200_000,
  maxFileBytes: 20 * MB,
  maxTotalBytes: 200 * MB,
  maxFiles: 10_000,
  maxPathLength: 1024,
});

export function uploadLimits(over: Partial<UploadLimits> = {}): UploadLimits {
  return { ...DEFAULT_UPLOAD_LIMITS, ...over };
}

export type UploadRejectionCode =
  | 'invalid-path'
  | 'not-a-dependency-file'
  | 'duplicate-path'
  | 'file-too-large'
  | 'upload-too-large'
  | 'too-many-files'
  | 'empty-upload'
  | 'invalid-sbom'
  | 'unsupported-sbom-format'
  | 'sbom-too-large'
  | 'invalid-source-revision'
  | 'invalid-request';

/** A client error (HTTP 4xx). `message` and `path` never contain file content. */
export class UploadRejectedError extends Error {
  constructor(readonly code: UploadRejectionCode, message: string, readonly path?: string) {
    super(message);
    this.name = 'UploadRejectedError';
  }
  /** HTTP status for the API: 413 for size limits, 400 otherwise. */
  get status(): 400 | 413 {
    return this.code === 'file-too-large' || this.code === 'upload-too-large' || this.code === 'sbom-too-large' || this.code === 'too-many-files' ? 413 : 400;
  }
}

/**
 * Why a repo-relative upload path is unsafe, or null when it is safe. Rejects absolute paths (POSIX, UNC, drive
 * letters), backslashes, NUL / control characters, empty, "." and ".." segments, and over-long paths. The check is
 * syntactic: a safe path can never leave the directory it is joined to.
 */
export function unsafePathReason(path: string, maxLength = DEFAULT_UPLOAD_LIMITS.maxPathLength): string | null {
  if (typeof path !== 'string' || path.length === 0) return 'empty path';
  if (path.length > maxLength) return 'path too long';
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(path)) return 'control character in path';
  if (path.includes('\\')) return 'backslash in path';
  if (path.startsWith('/') || /^[A-Za-z]:/.test(path) || path.startsWith('~')) return 'absolute path';
  for (const seg of path.split('/')) {
    if (seg === '') return 'empty path segment';
    if (seg === '.' || seg === '..') return 'relative path segment';
  }
  return null;
}

/** Throws UploadRejectedError unless `path` is a safe repo-relative path that isDependencyFile accepts. */
export function assertUploadablePath(path: string, limits: Pick<UploadLimits, 'maxPathLength'> = DEFAULT_UPLOAD_LIMITS): void {
  const why = unsafePathReason(path, limits.maxPathLength);
  // The path itself is echoed only when it is safe to print (no control characters).
  if (why) throw new UploadRejectedError('invalid-path', `rejected path: ${why}`, why.startsWith('control') ? undefined : path);
  if (!isDependencyFile(path)) throw new UploadRejectedError('not-a-dependency-file', 'only manifests, lockfiles and build files can be uploaded', path);
}

/** A git commit SHA (SHA-1 or SHA-256), lower-cased; throws UploadRejectedError otherwise. */
export function validCommitSha(raw: string): string {
  const v = raw.trim().toLowerCase();
  if (!/^([0-9a-f]{40}|[0-9a-f]{64})$/.test(v)) throw new UploadRejectedError('invalid-source-revision', 'sourceRevision must be a full 40- or 64-character commit SHA');
  return v;
}
