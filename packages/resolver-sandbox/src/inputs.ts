/**
 * Which repository files may enter the sandbox, and in what form.
 *
 * Only dependency/build files, per tool (docs/security/resolver-sandbox.md "Source code leaving the tenant"). Credential
 * files are never sent; credential keys inside gradle.properties are removed. Pure functions.
 */
import type { DependencyFile, ResolutionUnit, ResolverTool } from './types.js';

const base = (p: string) => p.slice(p.lastIndexOf('/') + 1);

/** Directories never sent (and never planned): installs, caches, VCS. */
export const SKIP_DIRS: ReadonlySet<string> = new Set(['node_modules', '.git', 'vendor', 'dist', 'target', 'build', '.venv', 'venv', '__pycache__', '.gradle', '.idea', '.tox', '.nox', 'site-packages']);

/** Files that hold credentials: never sent, whatever the tool. */
const NEVER: readonly RegExp[] = [/(^|\/)\.netrc$/, /(^|\/)settings(-security)?\.xml$/, /(^|\/)\.npmrc$/, /(^|\/)pip\.conf$/, /(^|\/)\.pypirc$/, /(^|\/)local\.properties$/, /(^|\/)\.env(\..*)?$/, /\.(pem|key|p12|jks|keystore)$/i];

export const PIP_REQUIREMENTS = /(^|\/)([^/]*requirements[^/]*|[^/]*constraints[^/]*)\.(txt|in)$|(^|\/)requirements\/[^/]+\.(txt|in)$/;
const PIP_INPUT: readonly RegExp[] = [PIP_REQUIREMENTS, /(^|\/)(pyproject\.toml|setup\.py|setup\.cfg)$/];

const MAVEN_INPUT: readonly RegExp[] = [/(^|\/)pom\.xml$/, /(^|\/)\.mvn\/(extensions\.xml|maven\.config|jvm\.config)$/];

/** Gradle needs its scripts, catalogs, properties and the convention-plugin sources it compiles to configure the build. */
const GRADLE_INPUT: readonly RegExp[] = [
  /\.gradle(\.kts)?$/,
  /(^|\/)gradle\.properties$/,
  /(^|\/)gradle\/[^/]+\.versions\.toml$/,
  /(^|\/)gradle\/wrapper\/gradle-wrapper\.properties$/,
  /(^|\/)(buildSrc|build-logic)\/(.+\/)?src\/main\/(kotlin|groovy|java)\/.+\.(kt|kts|groovy|java)$/,
];

const PATTERNS: Record<ResolverTool, readonly RegExp[]> = { pip: PIP_INPUT, maven: MAVEN_INPUT, gradle: GRADLE_INPUT };

export interface InputCaps {
  maxFileBytes: number;
  maxTotalBytes: number;
  maxFiles: number;
}
export const DEFAULT_INPUT_CAPS: InputCaps = { maxFileBytes: 2 * 1024 * 1024, maxTotalBytes: 16 * 1024 * 1024, maxFiles: 4000 };

export function inSkippedDir(path: string): boolean {
  return path.split('/').slice(0, -1).some((d) => SKIP_DIRS.has(d));
}

/** Repo-relative, no '..', no absolute paths, no NUL/backslash: anything else is refused before it reaches the sandbox. */
export function isSafeRelativePath(path: string): boolean {
  if (!path || path.length > 512 || path.startsWith('/') || /[\0\\]/.test(path)) return false;
  return path.split('/').every((s) => s !== '' && s !== '.' && s !== '..');
}

/** True when `path` may be an input of `tool` (before the root and size checks). */
export function isToolInput(tool: ResolverTool, path: string): boolean {
  if (!isSafeRelativePath(path) || inSkippedDir(path) || NEVER.some((r) => r.test(path))) return false;
  return PATTERNS[tool].some((r) => r.test(path));
}

const CREDENTIAL_KEY = /(pass(word|wd)?|token|secret|api[_.-]?key|credential|auth|private[_.-]?key|signing)/i;

/** gradle.properties without credential lines (`mavenPassword=...`, `systemProp.gradle.wrapperPassword`). */
export function stripCredentialProperties(content: string): string {
  return content
    .split('\n')
    .filter((line) => {
      const m = /^\s*([^#!\s][^=:\s]*)\s*[=:]/.exec(line);
      return !(m && CREDENTIAL_KEY.test(m[1] ?? ''));
    })
    .join('\n');
}

export type InputSelection = { ok: true; files: DependencyFile[] } | { ok: false; detail: string };

const within = (root: string, path: string) => root === '' || path === root || path.startsWith(`${root}/`);

/**
 * The files of `unit` that may enter its sandbox, paths relative to the repository root (the sandbox recreates them under
 * /work). Sorted. Fails (never truncates silently) when the caps are exceeded.
 */
export function selectInputs(unit: ResolutionUnit, files: readonly DependencyFile[], caps: InputCaps = DEFAULT_INPUT_CAPS): InputSelection {
  const out: DependencyFile[] = [];
  let total = 0;
  for (const f of [...files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))) {
    if (!within(unit.root, f.path) || !isToolInput(unit.tool, f.path)) continue;
    const content = base(f.path) === 'gradle.properties' ? stripCredentialProperties(f.content) : f.content;
    const bytes = Buffer.byteLength(content, 'utf8');
    if (bytes > caps.maxFileBytes) return { ok: false, detail: `${f.path} is larger than ${caps.maxFileBytes} bytes` };
    total += bytes;
    out.push({ path: f.path, content });
  }
  if (out.length > caps.maxFiles) return { ok: false, detail: `${out.length} input files (more than ${caps.maxFiles})` };
  if (total > caps.maxTotalBytes) return { ok: false, detail: `input files total ${total} bytes (more than ${caps.maxTotalBytes})` };
  if (!out.some((f) => f.path === unit.manifest)) return { ok: false, detail: `${unit.manifest} is not an allowed input` };
  return { ok: true, files: out };
}
