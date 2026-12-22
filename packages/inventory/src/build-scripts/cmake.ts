/**
 * CMake downloads at configure time: FetchContent_Declare / ExternalProject_Add (GIT_REPOSITORY + GIT_TAG, or URL),
 * and CPM.cmake's CPMAddPackage ("gh:owner/repo@1.2.3" or NAME/VERSION/GITHUB_REPOSITORY/GIT_TAG). `set(VAR value)`
 * in the same file is substituted. Pure.
 */
import { purlSegment } from '../vendored/components.js';
import { COMMIT, downloadRef, gitRef, plainVersion, ruleForName, type BuildInstall, type BuildScriptReader, type UpstreamRef } from './common.js';

export function isCmakeScript(path: string): boolean {
  const b = path.slice(path.lastIndexOf('/') + 1);
  return b === 'CMakeLists.txt' || /\.cmake$/i.test(b);
}

interface Call { name: string; line: number; args: string[] }

/** `#[[ ... ]]` / `#[==[ ... ]==]` comments replaced by spaces (newlines kept), in one linear pass. */
function blankBracketComments(content: string): string {
  let out = '';
  let from = 0;
  const open = /#\[(=*)\[/g;
  for (let m = open.exec(content); m; m = open.exec(content)) {
    const close = content.indexOf(`]${m[1]}]`, open.lastIndex);
    if (close < 0) break; // unterminated: the rest stays as is (as before), without rescanning per opener
    const end = close + m[1]!.length + 2;
    out += content.slice(from, m.index) + content.slice(m.index, end).replace(/[^\n]/g, ' ');
    from = end;
    open.lastIndex = end;
  }
  return out + content.slice(from);
}

/** Command invocations with their (unquoted) arguments; comments removed. */
export function cmakeCalls(content: string): Call[] {
  const out: Call[] = [];
  const text = blankBracketComments(content);
  // Line numbers by counting newlines incrementally (linear, not a re-split of the prefix per call).
  let lineAt = 0, line = 1;
  const lineOf = (pos: number) => {
    for (; lineAt < pos; lineAt++) if (text.charCodeAt(lineAt) === 10) line++;
    return line;
  };
  const rx = /^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(/gm;
  for (let m = rx.exec(text); m; m = rx.exec(text)) {
    let depth = 1, i = rx.lastIndex, cur = '';
    const args: string[] = [];
    let inQuote = false;
    const push = () => { if (cur !== '') args.push(cur); cur = ''; };
    for (; i < text.length && depth > 0; i++) {
      const ch = text[i]!;
      if (inQuote) {
        if (ch === '\\' && i + 1 < text.length) { cur += text[++i]; continue; }
        if (ch === '"') { inQuote = false; args.push(cur); cur = ''; continue; }
        cur += ch;
        continue;
      }
      if (ch === '#') { while (i < text.length && text[i] !== '\n') i++; push(); continue; }
      if (ch === '"') { push(); inQuote = true; continue; }
      if (ch === '(') { depth++; cur += ch; continue; }
      if (ch === ')') { depth--; if (depth === 0) break; cur += ch; continue; }
      if (/\s/.test(ch)) { push(); continue; }
      cur += ch;
    }
    push();
    out.push({ name: m[1]!.toLowerCase(), line: lineOf(m.index), args });
    rx.lastIndex = i + 1;
  }
  return out;
}

const KEYWORDS = new Set(['GIT_REPOSITORY', 'GIT_TAG', 'URL', 'URL_HASH', 'URL_MD5', 'SOURCE_DIR', 'BINARY_DIR', 'GIT_SHALLOW', 'GIT_PROGRESS', 'GIT_SUBMODULES', 'PATCH_COMMAND', 'CONFIGURE_COMMAND', 'BUILD_COMMAND', 'INSTALL_COMMAND', 'CMAKE_ARGS', 'PREFIX', 'DOWNLOAD_EXTRACT_TIMESTAMP', 'FIND_PACKAGE_ARGS', 'OVERRIDE_FIND_PACKAGE', 'EXCLUDE_FROM_ALL', 'SYSTEM', 'NAME', 'VERSION', 'GITHUB_REPOSITORY', 'GITLAB_REPOSITORY', 'OPTIONS', 'DOWNLOAD_ONLY', 'SOURCE_SUBDIR', 'UPDATE_COMMAND', 'TEST_COMMAND', 'LOG_DOWNLOAD', 'DEPENDS']);

function keyed(args: readonly string[]): Map<string, string> {
  const out = new Map<string, string>();
  for (let i = 0; i < args.length; i++) if (KEYWORDS.has(args[i]!) && i + 1 < args.length && !KEYWORDS.has(args[i + 1]!)) out.set(args[i]!, args[i + 1]!);
  return out;
}

const unresolved = (s: string) => /\$\{/.test(s);

export function readCmake(file: string, content: string): { installs: BuildInstall[]; gaps: string[] } {
  const installs: BuildInstall[] = [];
  const gaps: string[] = [];
  const vars = new Map<string, string>();
  const sub = (s: string) => s.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (all, k: string) => vars.get(k) ?? all);
  const emit = (line: number, how: string, r: UpstreamRef, declaredName: string) => {
    const matchable = plainVersion(r.version);
    installs.push({
      file, line, how, ecosystem: 'generic', name: r.name || declaredName, version: r.version, certainty: r.certainty, matchable,
      ...(matchable ? {} : { versionStatus: 'unresolved' as const }), purl: r.purl,
      ...(r.cpe ? { cpe: r.cpe } : {}), ...(r.repo ? { repo: r.repo } : {}), ...(r.commit ? { commit: r.commit } : {}),
    });
  };
  for (const call of cmakeCalls(content)) {
    if (call.name === 'set' && call.args.length >= 2 && /^[A-Za-z_]\w*$/.test(call.args[0]!) && !unresolved(call.args[1]!)) {
      if (call.args.length === 2 || call.args[2] === 'CACHE') vars.set(call.args[0]!, call.args[1]!);
      continue;
    }
    const args = call.args.map(sub);
    if (call.name === 'fetchcontent_declare' || call.name === 'externalproject_add') {
      const how = call.name === 'fetchcontent_declare' ? 'cmake:FetchContent' : 'cmake:ExternalProject';
      const name = args[0] ?? '(unnamed)';
      const k = keyed(args.slice(1));
      const repo = k.get('GIT_REPOSITORY'), tag = k.get('GIT_TAG'), url = k.get('URL');
      if (repo && !unresolved(repo)) {
        if (!tag || unresolved(tag)) { gaps.push(`build-script: ${file}:${call.line} ${how} ${name} (${repo}) has no resolvable GIT_TAG; not inventoried`); continue; }
        const r = gitRef(repo, tag, name);
        if (!r.version && !r.commit) { gaps.push(`build-script: ${file}:${call.line} ${how} ${name} follows ${tag} of ${repo} (a branch); the commit is decided at build time`); continue; }
        emit(call.line, how, r, name);
      } else if (url && !unresolved(url)) {
        const r = downloadRef(url);
        if (r) emit(call.line, how, r, name);
        else gaps.push(`build-script: ${file}:${call.line} ${how} ${name} downloads ${url.replace(/[?#].*$/, '')} with no version in the URL; not inventoried`);
      } else if (repo || url) {
        gaps.push(`build-script: ${file}:${call.line} ${how} ${name}: download location uses variables defined elsewhere; not inventoried`);
      }
      continue;
    }
    if (call.name === 'cpmaddpackage' || call.name === 'cpmfindpackage') {
      if (args.length === 1) {
        // "gh:owner/repo@1.2.3", "gh:owner/repo#tag", "uri@version"
        const m = /^(gh|gl|bb):([^/@#\s]+)\/([^@#\s]+)(?:@([^#\s]+))?(?:#(\S+))?$/.exec(args[0]!);
        if (!m) continue;
        if (m[1] !== 'gh') { gaps.push(`build-script: ${file}:${call.line} CPM package ${args[0]} is not on GitHub; not inventoried`); continue; }
        const ref = m[5] ?? (m[4] ? (COMMIT.test(m[4]) ? m[4] : `v${m[4]}`) : undefined);
        const r = gitRef(`https://github.com/${m[2]}/${m[3]}`, ref);
        if (m[4] && !COMMIT.test(m[4]) && !m[5]) { r.version = m[4]; r.purl = r.purl.replace(/@[^@]*$/, `@${purlSegment(m[4])}`); }
        emit(call.line, 'cmake:CPM', r, m[3]!);
        continue;
      }
      const k = keyed(args);
      const name = k.get('NAME') ?? '(unnamed)';
      const gh = k.get('GITHUB_REPOSITORY'), repo = k.get('GIT_REPOSITORY'), tag = k.get('GIT_TAG'), version = k.get('VERSION'), url = k.get('URL');
      const loc = gh ? `https://github.com/${gh}` : repo;
      if (loc && !unresolved(loc)) {
        const r = gitRef(loc, tag ?? (version ? `v${version}` : undefined), name);
        if (version && !unresolved(version) && (!tag || !COMMIT.test(tag))) r.version = version;
        if (!r.version && !r.commit) { gaps.push(`build-script: ${file}:${call.line} CPM package ${name} has no version or commit; not inventoried`); continue; }
        emit(call.line, 'cmake:CPM', r, name);
      } else if (url && !unresolved(url)) {
        const r = downloadRef(url);
        if (r) emit(call.line, 'cmake:CPM', r, name);
      } else if (version && ruleForName(name)) {
        const rule = ruleForName(name)!;
        emit(call.line, 'cmake:CPM', { name: rule.id, version, certainty: 'resolved', purl: `pkg:generic/${purlSegment(rule.id)}@${purlSegment(version)}`, ...(rule.cpes[0] ? { cpe: rule.cpes[0] } : {}) }, name);
      }
    }
  }
  return { installs, gaps };
}

export const CMAKE_READER: BuildScriptReader = { accepts: isCmakeScript, read: readCmake };
