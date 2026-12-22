/** Dockerfile FROM extraction with global-ARG substitution (pure). */
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { familiarName, parseImageReference } from './reference.js';

export interface FromLine {
  /** Image reference after ARG substitution. */
  image: string;
  stage?: string;
  platform?: string;
}

/** Logical instruction lines: handles the escape directive, line continuations and comments. */
export function dockerfileInstructions(content: string): string[] {
  const lines = content.split(/\r?\n/);
  let escape = '\\';
  // Parser directives must appear at the very top, before any instruction or blank line.
  for (const l of lines) {
    const d = /^#\s*([a-zA-Z]+)\s*=\s*(\S+)\s*$/.exec(l);
    if (!d) break;
    if (d[1]!.toLowerCase() === 'escape' && (d[2] === '`' || d[2] === '\\')) escape = d[2];
  }
  const out: string[] = [];
  let cur = '';
  for (const raw of lines) {
    const trimmed = raw.trim();
    if (trimmed.startsWith('#')) continue; // comments (also inside continuations)
    if (cur === '' && trimmed === '') continue;
    const line = raw.trimEnd(); // Replace(/\s+$/) is quadratic on long whitespace runs
    if (line.endsWith(escape)) { cur += line.slice(0, -1) + ' '; continue; }
    cur += line;
    if (cur.trim()) out.push(cur.trim());
    cur = '';
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

function unquote(s: string): string {
  return /^".*"$|^'.*'$/.test(s) ? s.slice(1, -1) : s;
}

/** Shell-style substitution: $VAR, ${VAR}, ${VAR:-default}, ${VAR:+alt}. Unknown variables are left as written. */
export function substitute(s: string, vars: Map<string, string>): string {
  return s.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::([-+])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (m, braced: string | undefined, op: string | undefined, word: string | undefined, bare: string | undefined) => {
    const name = braced ?? bare!;
    const v = vars.get(name);
    if (op === '-') return v !== undefined && v !== '' ? v : word ?? '';
    if (op === '+') return v !== undefined && v !== '' ? word ?? '' : '';
    return v ?? m;
  });
}

/**
 * FROM lines with global ARGs (those before the first FROM) substituted, as Docker does.
 * `buildArgs` mirrors --build-arg and overrides ARG defaults.
 */
export function parseFromLines(content: string, buildArgs: Record<string, string> = {}): FromLine[] {
  const vars = new Map<string, string>();
  const out: FromLine[] = [];
  let seenFrom = false;
  for (const ins of dockerfileInstructions(content)) {
    const m = /^([A-Za-z]+)\s+(.*)$/.exec(ins);
    if (!m) continue;
    const kw = m[1]!.toUpperCase();
    const args = m[2]!.trim();
    if (kw === 'ARG' && !seenFrom) {
      for (const tok of args.split(/\s+/)) {
        const eq = tok.indexOf('=');
        const name = eq < 0 ? tok : tok.slice(0, eq);
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) continue;
        const val = buildArgs[name] ?? (eq < 0 ? undefined : substitute(unquote(tok.slice(eq + 1)), vars));
        if (val !== undefined) vars.set(name, val);
      }
    } else if (kw === 'FROM') {
      seenFrom = true;
      const toks = args.split(/\s+/);
      let platform: string | undefined;
      while (toks[0]?.startsWith('--')) {
        const flag = toks.shift()!;
        if (flag.startsWith('--platform=')) platform = flag.slice(11);
      }
      const image = toks[0];
      if (!image) continue;
      const line: FromLine = { image: substitute(image, vars) };
      if (toks.length >= 3 && toks[1]!.toUpperCase() === 'AS') line.stage = toks[2]!;
      if (platform !== undefined) line.platform = platform;
      out.push(line);
    }
  }
  return out;
}

/**
 * Base images declared by a Dockerfile. Stage references, `scratch` and references with unresolved
 * variables are skipped. name = familiar image name ("node", "ghcr.io/org/img"), constraint = tag
 * ("latest" if omitted, "" if pinned by digest only), resolved = tag when present.
 */
export function parseDockerfile(manifestPath: string, content: string, buildArgs?: Record<string, string>): ManifestDeclaration[] {
  const stages = new Set<string>();
  const out = new Map<string, ManifestDeclaration>();
  for (const f of parseFromLines(content, buildArgs)) {
    const lower = f.image.toLowerCase();
    if (lower !== 'scratch' && !stages.has(lower) && !f.image.includes('$')) {
      let ref;
      try { ref = parseImageReference(f.image); } catch { ref = undefined; }
      if (ref) {
        const name = familiarName(ref);
        const constraint = ref.tag ?? (ref.digest ? '' : 'latest');
        const key = `${name}\u0000${constraint}`;
        if (!out.has(key)) {
          const d: ManifestDeclaration = { name, constraint, direct: true, manifestPath };
          if (ref.tag !== undefined) d.resolved = ref.tag;
          out.set(key, d);
        }
      }
    }
    if (f.stage) stages.add(f.stage.toLowerCase());
  }
  return [...out.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.constraint < b.constraint ? -1 : a.constraint > b.constraint ? 1 : 0));
}
