/**
 * Glob matching used by CODEOWNERS (gitignore-style) and ownership.yaml rules.
 * Pure and deterministic; no dependencies.
 *
 * Supported syntax:
 *   `*`     any run of characters except `/`
 *   `?`     one character except `/`
 *   `**`    any run of characters including `/` (`**\/` at a segment start = zero or more directories,
 *           trailing `/**` = everything inside)
 *   `\x`    literal x
 * Character classes (`[abc]`) and negation (`!`) are not supported, matching GitHub's CODEOWNERS rules.
 */

const REGEX_SPECIAL = /[.+^${}()|[\]\\]/;

/** Translates a glob body (no leading `/`) into a regex source string. */
export function globBodyToRegexSource(glob: string): string {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i]!;
    if (ch === '\\' && i + 1 < glob.length) {
      const next = glob[++i]!;
      re += REGEX_SPECIAL.test(next) || next === '*' || next === '?' ? `\\${next}` : next;
      continue;
    }
    if (glob.startsWith('**/', i) && (i === 0 || glob[i - 1] === '/')) {
      re += '(?:.*/)?';
      i += 2;
      continue;
    }
    if (glob.startsWith('/**', i) && i + 3 === glob.length) {
      re += '/.*';
      i += 2;
      continue;
    }
    if (glob.startsWith('**', i)) {
      re += '.*';
      i += 1;
      continue;
    }
    if (ch === '*') re += '[^/]*';
    else if (ch === '?') re += '[^/]';
    else if (REGEX_SPECIAL.test(ch)) re += `\\${ch}`;
    else re += ch;
  }
  return re;
}

/** Full-string glob match (ownership.yaml `repo`, `image`, `vendor`, `path`, `department`). */
export function globToRegExp(glob: string, opts: { caseInsensitive?: boolean } = {}): RegExp {
  return new RegExp(`^${globBodyToRegexSource(glob)}$`, opts.caseInsensitive ? 'i' : '');
}

/** Normalizes a repo-relative path: no leading `./` or `/`, forward slashes, no duplicate slashes. */
export function normalizeRepoPath(path: string): string {
  return path.replace(/\\/g, '/').replace(/^(\.\/)+/, '').replace(/^\/+/, '').replace(/\/{2,}/g, '/');
}

/** A compiled CODEOWNERS / gitignore-style pattern. */
export interface PathPattern {
  readonly source: string;
  matches(path: string): boolean;
}

/**
 * gitignore semantics as used by GitHub CODEOWNERS:
 * - A leading `/`, or a `/` anywhere except at the end, anchors the pattern to the repo root;
 *   otherwise it matches at any depth.
 * - A trailing `/` matches directories only, i.e. everything beneath a matching directory.
 * - A pattern that matches a directory also matches everything inside it.
 */
export function compileCodeownersPattern(pattern: string): PathPattern {
  let p = pattern;
  const dirOnly = p.length > 1 && p.endsWith('/');
  if (dirOnly) p = p.slice(0, -1);
  const anchored = p.startsWith('/') || p.includes('/');
  if (p.startsWith('/')) p = p.slice(1);
  const body = globBodyToRegexSource(p);
  const re = new RegExp(anchored ? `^${body}$` : `^(?:.*/)?${body}$`);
  return {
    source: pattern,
    matches(path: string): boolean {
      const norm = normalizeRepoPath(path);
      if (!norm) return false;
      if (!dirOnly && re.test(norm)) return true;
      // Any ancestor directory matching means the file lives inside an owned directory.
      const segs = norm.split('/');
      for (let i = 1; i < segs.length; i++) {
        if (re.test(segs.slice(0, i).join('/'))) return true;
      }
      return false;
    },
  };
}
