/**
 * Dockerfile RUN installs: pip, npm/yarn global, gem, apk, apt-get/apt, go install, cargo install, and curl/wget
 * downloads (`curl -L https://.../zlib-1.3.1.tar.gz | tar xz`, GitHub release assets). ARG/ENV defaults are
 * substituted; each stage's distro comes from its FROM image (apk/deb packages need it). Pure: text in, installs out.
 * Unpinned installs are gaps ("version decided at build time"), never guessed.
 */
import type { Distro } from '@cvecatcher/contracts';
import { normalizeDistro } from '../syft.js';
import { purlSegment } from '../vendored/components.js';
import { downloadRef, plainVersion, type BuildInstall, type BuildScriptReader } from './common.js';

const enc = purlSegment;

export function isDockerfile(path: string): boolean {
  const b = path.slice(path.lastIndexOf('/') + 1);
  return /^(Dockerfile|Containerfile)(\.[\w.-]+)?$/i.test(b) || /\.(dockerfile|containerfile)$/i.test(b);
}

interface Instruction { line: number; op: string; args: string }

/** Logical instructions: continuation lines joined, comments dropped, heredoc bodies appended to RUN. */
export function dockerInstructions(content: string): Instruction[] {
  const lines = content.split(/\r?\n/);
  const escape = /^#\s*escape\s*=\s*`/im.test(lines.slice(0, 5).join('\n')) ? '`' : '\\';
  const out: Instruction[] = [];
  for (let i = 0; i < lines.length; i++) {
    const first = lines[i]!;
    if (/^\s*(#|$)/.test(first)) continue;
    const start = i + 1;
    let text = first;
    while (text.trimEnd().endsWith(escape) && i + 1 < lines.length) {
      text = text.trimEnd().slice(0, -1);
      i++;
      while (i < lines.length && /^\s*#/.test(lines[i]!)) i++;
      text += ` ${lines[i] ?? ''}`;
    }
    const m = /^\s*([A-Za-z]+)\s+([\s\S]*)$/.exec(text);
    if (!m) continue;
    let args = m[2]!;
    const here = /<<-?\s*["']?([A-Za-z_]\w*)["']?/.exec(args);
    if (m[1]!.toUpperCase() === 'RUN' && here) {
      const body: string[] = [];
      while (i + 1 < lines.length && lines[i + 1]!.trim() !== here[1]) body.push(lines[++i]!);
      i++;
      args = `${args.replace(here[0], '')} ; ${body.join(' ; ')}`;
    }
    out.push({ line: start, op: m[1]!.toUpperCase(), args });
  }
  return out;
}

const DEBIAN: Record<string, string> = { buster: '10', bullseye: '11', bookworm: '12', trixie: '13' };
const UBUNTU: Record<string, string> = { bionic: '18.04', focal: '20.04', jammy: '22.04', noble: '24.04', oracular: '24.10', plucky: '25.04' };

/** Distro of a base image reference, when its name or tag says it. */
export function distroOfImage(image: string): Distro | null {
  const ref = image.replace(/@sha256:[0-9a-f]+$/i, '');
  const colon = ref.lastIndexOf(':');
  const hasTag = colon > ref.lastIndexOf('/');
  const name = (hasTag ? ref.slice(0, colon) : ref).toLowerCase().split('/').pop()!;
  const tag = hasTag ? ref.slice(colon + 1).toLowerCase() : 'latest';
  if (name === 'alpine') return /^\d+\.\d+/.test(tag) ? normalizeDistro('alpine', tag) : null;
  if (name === 'debian') {
    const code = Object.keys(DEBIAN).find((c) => tag.startsWith(c));
    return code ? { name: 'debian', version: DEBIAN[code]! } : /^\d+/.test(tag) ? normalizeDistro('debian', tag) : null;
  }
  if (name === 'ubuntu') {
    const code = Object.keys(UBUNTU).find((c) => tag.startsWith(c));
    return code ? { name: 'ubuntu', version: UBUNTU[code]! } : /^\d+\.\d+/.test(tag) ? normalizeDistro('ubuntu', tag) : null;
  }
  const a = /alpine(\d+\.\d+)/.exec(tag);
  if (a) return normalizeDistro('alpine', a[1]!);
  const d = Object.keys(DEBIAN).find((c) => new RegExp(`(^|-)${c}($|-)`).test(tag));
  if (d) return { name: 'debian', version: DEBIAN[d]! };
  const u = Object.keys(UBUNTU).find((c) => new RegExp(`(^|-)${c}($|-)`).test(tag));
  if (u) return { name: 'ubuntu', version: UBUNTU[u]! };
  return null;
}

/** ${VAR}, ${VAR:-default}, $VAR with the given values; unknown variables stay as written. */
export function substitute(s: string, vars: ReadonlyMap<string, string>): string {
  return s.replace(/\$\{([A-Za-z_]\w*)(?::?[-=]([^}]*))?\}|\$([A-Za-z_]\w*)/g, (all, a: string | undefined, def: string | undefined, b: string | undefined) => {
    const k = (a ?? b)!;
    return vars.get(k) ?? def ?? all;
  });
}

/** Shell words of one command (quotes removed; no expansion). */
function words(cmd: string): string[] {
  const out: string[] = [];
  const rx = /"((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+)/g;
  for (let m = rx.exec(cmd); m; m = rx.exec(cmd)) out.push(m[1] ?? m[2] ?? m[3]!);
  return out;
}

/** Commands of a RUN line: split on && || ; | (pipes kept as separate commands). */
function commands(run: string): string[][] {
  return run.split(/&&|\|\||;|\|/).map((c) => words(c.trim())).filter((w) => w.length > 0);
}

const unresolvedVar = (s: string) => /\$\{?[A-Za-z_]/.test(s);

export interface DockerfileReadResult { installs: BuildInstall[]; gaps: string[] }

export function readDockerfile(file: string, content: string): DockerfileReadResult {
  const installs: BuildInstall[] = [];
  const gaps: string[] = [];
  const unpinned = new Map<string, string[]>();
  const vars = new Map<string, string>();
  const stageDistro = new Map<string, Distro | null>();
  let distro: Distro | null = null;
  const add = (i: Omit<BuildInstall, 'file'>) => installs.push({ file, ...i });
  const noteUnpinned = (tool: string, name: string) => { const l = unpinned.get(tool) ?? []; l.push(name); unpinned.set(tool, l); };

  for (const ins of dockerInstructions(content)) {
    if (ins.op === 'ARG' || ins.op === 'ENV') {
      const pairs = /^\s*[A-Za-z_]\w*\s*=/.test(ins.args) ? [...ins.args.matchAll(/([A-Za-z_]\w*)=("(?:[^"\\]|\\.)*"|'[^']*'|\S*)/g)].map((m) => [m[1]!, m[2]!.replace(/^["']|["']$/g, '')] as const)
        : ins.op === 'ENV' ? [/^\s*([A-Za-z_]\w*)\s+(.*)$/.exec(ins.args)].filter((m) => m !== null).map((m) => [m![1]!, m![2]!.trim()] as const) : [];
      for (const [k, v] of pairs) if (v !== '' && !unresolvedVar(v)) vars.set(k, substitute(v, vars));
      continue;
    }
    if (ins.op === 'FROM') {
      const w = words(substitute(ins.args, vars)).filter((x) => !x.startsWith('--'));
      const image = w[0] ?? '';
      distro = stageDistro.get(image.toLowerCase()) ?? distroOfImage(image);
      if (w[1]?.toLowerCase() === 'as' && w[2]) stageDistro.set(w[2].toLowerCase(), distro);
      continue;
    }
    if (ins.op !== 'RUN') continue;
    const run = substitute(ins.args.replace(/^(--\S+\s+)+/, ''), vars);
    for (const w of commands(run)) {
      let c = w;
      while (c.length && /^(sudo|env|\w+=\S*|-[A-Za-z-]+|exec|command|time|nice)$/.test(c[0]!)) c = c.slice(1);
      if (!c.length) continue;
      const bin = c[0]!.split('/').pop()!;
      const sub = c[1] ?? '';
      const rest = c.slice(2);
      // ---------------- pip
      const pipArgs = /^pip[\d.]*$/.test(bin) && sub === 'install' ? rest
        : /^python[\d.]*$/.test(bin) && sub === '-m' && /^pip[\d.]*$/.test(c[2] ?? '') && c[3] === 'install' ? c.slice(4)
          : /^(uv)$/.test(bin) && sub === 'pip' && c[2] === 'install' ? c.slice(3) : null;
      if (pipArgs) {
        for (let k = 0; k < pipArgs.length; k++) {
          const a = pipArgs[k]!;
          if (/^-(r|c|e|i|f)$|^--(requirement|constraint|editable|index-url|extra-index-url|find-links|target|prefix|root|platform|python-version|implementation|abi|trusted-host|only-binary|no-binary)$/.test(a)) { k++; continue; }
          if (a.startsWith('-') || a === '.' || a.includes('/') || unresolvedVar(a)) continue;
          const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(==|===|>=|~=|<=|>|<|!=)?\s*([^\s;,]+)?/.exec(a);
          if (!m) continue;
          const n = m[1]!.toLowerCase().replace(/[-_.]+/g, '-');
          if (m[3] === '==' || m[3] === '===') {
            add({ line: ins.line, how: 'dockerfile:pip', ecosystem: 'pypi', name: n, version: m[4]!, certainty: 'exact', matchable: true, purl: `pkg:pypi/${enc(n)}@${enc(m[4]!)}` });
          } else if (m[3]) {
            add({ line: ins.line, how: 'dockerfile:pip', ecosystem: 'pypi', name: n, version: m[4] ?? '', certainty: 'resolved', matchable: false, versionStatus: 'range', purl: `pkg:pypi/${enc(n)}` });
          } else noteUnpinned('pip', n);
        }
        continue;
      }
      // ---------------- npm / yarn global
      const npmArgs = bin === 'npm' && /^(install|i|add)$/.test(sub) && c.some((x) => x === '-g' || x === '--global') ? rest
        : bin === 'yarn' && sub === 'global' && c[2] === 'add' ? c.slice(3)
          : bin === 'pnpm' && /^(add|install|i)$/.test(sub) && c.some((x) => x === '-g' || x === '--global') ? rest : null;
      if (npmArgs) {
        for (const a of npmArgs) {
          if (a.startsWith('-') || unresolvedVar(a) || a.startsWith('.') || a.startsWith('/')) continue;
          const m = /^(@[^/@\s]+\/[^@\s]+|[^@\s]+)(?:@(.+))?$/.exec(a);
          if (!m) continue;
          const v = m[2];
          if (v && /^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(v)) {
            add({ line: ins.line, how: 'dockerfile:npm', ecosystem: 'npm', name: m[1]!, version: v, certainty: 'exact', matchable: true, purl: `pkg:npm/${m[1]!.startsWith('@') ? `%40${enc(m[1]!.slice(1).split('/')[0]!)}/${enc(m[1]!.split('/')[1]!)}` : enc(m[1]!)}@${enc(v)}` });
          } else noteUnpinned('npm', m[1]!);
        }
        continue;
      }
      // ---------------- gem
      if (bin === 'gem' && sub === 'install') {
        const vIdx = rest.findIndex((x) => x === '-v' || x === '--version');
        const ver = vIdx >= 0 ? rest[vIdx + 1]?.replace(/^=\s*/, '') : undefined;
        const names = rest.filter((x, k) => !x.startsWith('-') && !(vIdx >= 0 && k === vIdx + 1) && !unresolvedVar(x));
        for (const nm of names) {
          const m = /^([A-Za-z0-9_.-]+)(?::(\d[\w.]*))?$/.exec(nm);
          if (!m) continue;
          const v = m[2] ?? (names.length === 1 ? ver : undefined);
          if (v && /^\d+(\.\d+)*$/.test(v)) add({ line: ins.line, how: 'dockerfile:gem', ecosystem: 'rubygems', name: m[1]!, version: v, certainty: 'exact', matchable: true, purl: `pkg:gem/${enc(m[1]!)}@${enc(v)}` });
          else noteUnpinned('gem', m[1]!);
        }
        continue;
      }
      // ---------------- apk / apt
      const osPkgs = bin === 'apk' && sub === 'add' ? { eco: 'apk' as const, args: rest }
        : (bin === 'apt-get' || bin === 'apt') && sub === 'install' ? { eco: 'deb' as const, args: rest } : null;
      if (osPkgs) {
        for (const a of osPkgs.args) {
          if (a.startsWith('-') || unresolvedVar(a) || a.includes('/')) continue;
          const m = /^([a-z0-9][a-z0-9+._-]*)(?:=([^\s=]+))?$/.exec(a);
          if (!m) continue;
          if (!m[2]) { noteUnpinned(osPkgs.eco === 'apk' ? 'apk' : 'apt-get', m[1]!); continue; }
          const ns = osPkgs.eco === 'apk' ? 'alpine' : (distro?.name ?? 'debian');
          add({
            line: ins.line, how: `dockerfile:${osPkgs.eco === 'apk' ? 'apk' : 'apt-get'}`, ecosystem: osPkgs.eco, name: m[1]!, version: m[2], certainty: 'exact',
            matchable: distro !== null, ...(distro ? { distro } : { versionStatus: 'unresolved' as const }),
            purl: `pkg:${osPkgs.eco}/${ns}/${enc(m[1]!)}@${enc(m[2])}${distro ? `?distro=${distro.name}-${distro.version}` : ''}`,
          });
          if (!distro) gaps.push(`build-script: ${file}:${ins.line} pins ${m[1]}=${m[2]} but the base image's distro is unknown; not matched`);
        }
        continue;
      }
      // ---------------- go install / cargo install
      if (bin === 'go' && sub === 'install') {
        for (const a of rest) {
          const m = /^([a-z0-9.-]+\.[a-z]{2,}\/[^@\s]+)@(v\d[^\s]*)$/i.exec(a);
          if (m) add({ line: ins.line, how: 'dockerfile:go-install', ecosystem: 'go', name: m[1]!, version: m[2]!, certainty: 'exact', matchable: true, purl: `pkg:golang/${m[1]!.split('/').map(enc).join('/')}@${enc(m[2]!)}`, scope: 'build' });
          else if (/@latest$/.test(a)) noteUnpinned('go install', a.replace(/@latest$/, ''));
        }
        continue;
      }
      if (bin === 'cargo' && sub === 'install') {
        const vIdx = rest.findIndex((x) => x === '--version');
        for (const a of rest.filter((x, k) => !x.startsWith('-') && k !== vIdx + 1)) {
          const m = /^([A-Za-z0-9_-]+)(?:@(\d[\w.+-]*))?$/.exec(a);
          if (!m) continue;
          const v = m[2] ?? (vIdx >= 0 ? rest[vIdx + 1]?.replace(/^=/, '') : undefined);
          if (v && /^\d+\.\d+\.\d+/.test(v)) add({ line: ins.line, how: 'dockerfile:cargo-install', ecosystem: 'cargo', name: m[1]!, version: v, certainty: 'exact', matchable: true, purl: `pkg:cargo/${enc(m[1]!)}@${enc(v)}`, scope: 'build' });
          else noteUnpinned('cargo install', m[1]!);
        }
        continue;
      }
      // ---------------- curl / wget / ADD-like downloads
      if (bin === 'curl' || bin === 'wget') {
        for (const a of c.slice(1)) {
          if (!/^https?:\/\//.test(a) || unresolvedVar(a)) continue;
          const r = downloadRef(a);
          if (!r) continue;
          add({
            line: ins.line, how: `dockerfile:${bin}`, ecosystem: 'generic', name: r.name, version: r.version, certainty: r.certainty, matchable: plainVersion(r.version),
            ...(plainVersion(r.version) ? {} : { versionStatus: 'unresolved' as const }), purl: r.purl, ...(r.cpe ? { cpe: r.cpe } : {}), ...(r.repo ? { repo: r.repo } : {}), ...(r.commit ? { commit: r.commit } : {}),
          });
        }
      }
    }
  }
  for (const [tool, names] of [...unpinned.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const u = [...new Set(names)].sort();
    gaps.push(`build-script: ${file} installs ${u.length} unpinned ${tool} package(s) (${u.slice(0, 5).join(', ')}${u.length > 5 ? ', ...' : ''}); the version is decided at build time, so they are not inventoried`);
  }
  return { installs, gaps };
}

export const DOCKERFILE_READER: BuildScriptReader = { accepts: isDockerfile, read: readDockerfile };
