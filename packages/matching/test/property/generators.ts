/**
 * Realistic version generators per ecosystem, equivalence-preserving rewrites ("the same version spelled
 * differently"), arbitrary strings and near-miss mutations. Every generator is a pure function of the Rng.
 */
import type { Ecosystem } from '@cvecatcher/contracts';
import type { Gen, Rng } from './rng.js';

const n = (r: Rng): string => String(r.num());
const dotted = (r: Rng, min: number, max: number): string => Array.from({ length: r.int(min, max) }, () => n(r)).join('.');
const hex = (r: Rng, len: number): string => Array.from({ length: len }, () => r.pick([...'0123456789abcdef'])).join('');
const word = (r: Rng, words: readonly string[]): string => r.pick(words);

// ---------------------------------------------------------------- SemVer family
const SEMVER_PRE_IDS = ['alpha', 'beta', 'rc', 'pre', 'dev', 'next', 'canary', 'x-y', 'a', 'b', 'A', 'Beta', '0', '1', '2', '10', '11', 'alpha1', 'rc1', '0a', 'z'];

function semverPre(r: Rng): string {
  return Array.from({ length: r.int(1, 3) }, () => (r.bool(0.35) ? n(r) : word(r, SEMVER_PRE_IDS))).join('.');
}
function semverBuild(r: Rng): string {
  return Array.from({ length: r.int(1, 2) }, () => r.pick(['build', 'sha', '001', 'exp', hex(r, 7), n(r), '20240101'])).join('.');
}
/** Strict SemVer 2.0.0 core (no prefix): the canonical spelling shared by npm, cargo, hex, swift, pub and nuget. */
export function semverCore(r: Rng, opts: { build?: boolean; pre?: number } = {}): string {
  let v = `${n(r)}.${n(r)}.${n(r)}`;
  if (r.bool(opts.pre ?? 0.4)) v += `-${semverPre(r)}`;
  if (opts.build && r.bool(0.15)) v += `+${semverBuild(r)}`;
  return v;
}

// ---------------------------------------------------------------- per ecosystem
function goVersion(r: Rng): string {
  const k = r.next();
  const maj = r.int(0, 5), min = r.num(), pat = r.num();
  const ts = `20${r.int(10, 29)}${String(r.int(1, 12)).padStart(2, '0')}${String(r.int(1, 28)).padStart(2, '0')}${String(r.int(0, 235959)).padStart(6, '0')}`;
  const sha = hex(r, 12);
  if (k < 0.12) return `v${maj}.0.0-${ts}-${sha}`; // no base tag
  if (k < 0.22) return `v${maj}.${min}.${pat + 1}-0.${ts}-${sha}`; // after a release
  if (k < 0.3) return `v${maj}.${min}.${pat}-rc.1.0.${ts}-${sha}`; // after a pre-release
  if (k < 0.38) return `v${r.int(2, 9)}.${min}.${pat}+incompatible`;
  return `v${semverCore(r)}`;
}

function pypiVersion(r: Rng): string {
  let v = '';
  if (r.bool(0.08)) v += `${r.int(1, 3)}!`;
  v += dotted(r, 1, 4);
  if (r.bool(0.35)) v += `${r.pick(['a', 'b', 'rc', 'alpha', 'beta', 'c', 'pre', 'preview', '.a', '-rc', '_b'])}${r.bool(0.85) ? n(r) : ''}`;
  if (r.bool(0.2)) v += r.pick(['.post', '-post', 'post', '.r', '.rev', '-'] as const) + n(r);
  if (r.bool(0.2)) v += `${r.pick(['.dev', 'dev', '-dev'])}${r.bool(0.8) ? n(r) : ''}`;
  if (r.bool(0.12)) v += `+${Array.from({ length: r.int(1, 3) }, () => (r.bool() ? n(r) : r.pick(['ubuntu', 'cpu', 'cu118', 'abc', 'g1234', 'local']))).join(r.pick(['.', '-', '_']))}`;
  if (r.bool(0.05)) v = `v${v}`;
  return v;
}

const MAVEN_QUALIFIERS = ['alpha', 'beta', 'milestone', 'rc', 'cr', 'snapshot', 'SNAPSHOT', 'ga', 'final', 'FINAL', 'release', 'RELEASE', 'sp', 'jre', 'android', 'Final', 'GA', 'M', 'RC', 'empty', 'incubating', 'redhat'];
function mavenVersion(r: Rng): string {
  let v = dotted(r, 1, 4);
  const parts = r.int(0, 3);
  for (let i = 0; i < parts; i++) {
    const sep = r.pick(['-', '.', '-', '']);
    const q = r.next();
    if (q < 0.15) v += `${sep === '' ? '-' : sep}${r.pick(['a', 'b', 'm'])}${n(r)}`;
    else if (q < 0.65) v += `${sep === '' ? '-' : sep}${word(r, MAVEN_QUALIFIERS)}${r.bool(0.3) ? n(r) : ''}`;
    else v += `${sep === '' ? '.' : sep}${n(r)}`;
  }
  return v;
}

function debVersion(r: Rng): string {
  let up = dotted(r, 1, 4);
  if (r.bool(0.25)) up += `~${r.pick(['rc', 'beta', 'alpha', 'dfsg', 'pre', 'git'])}${n(r)}`;
  if (r.bool(0.2)) up += `+${r.pick(['dfsg', 'ds', 'really', 'git20200101', 'b1'])}${r.bool() ? n(r) : ''}`;
  if (r.bool(0.1)) up += r.pick(['a', 'b', 'p1', 'z']);
  let v = r.bool(0.15) ? `${r.int(0, 3)}:${up}` : up;
  if (r.bool(0.8)) {
    let rev = n(r);
    if (r.bool(0.4)) rev += r.pick(['ubuntu', 'build', 'deb', '+deb', 'ubuntu0.', '+b', '~']) + n(r);
    if (r.bool(0.2)) rev += `~${r.pick(['20.04', '22.04', 'bpo11', 'exp'])}${r.bool() ? `.${n(r)}` : ''}`;
    v += `-${rev}`;
  }
  return v;
}

function rpmVersion(r: Rng): string {
  let ver = dotted(r, 1, 4);
  if (r.bool(0.15)) ver += `~${r.pick(['rc', 'beta', 'alpha'])}${n(r)}`;
  if (r.bool(0.1)) ver += `^${r.pick(['20200101git', 'post1', '1'])}`;
  if (r.bool(0.1)) ver += r.pick(['a', 'b', 'p1', '_1', 'git1234']);
  let v = r.bool(0.15) ? `${r.int(0, 3)}:${ver}` : ver;
  if (r.bool(0.85)) {
    let rel = n(r);
    if (r.bool(0.6)) rel += r.pick(['.el8', '.el9_2', '.fc38', '.amzn2', '.el7_9.1', '.module+el8.4.0+1234', '.cm2', '.azl3']);
    v += `-${rel}`;
  }
  return v;
}

function apkVersion(r: Rng): string {
  let v = dotted(r, 1, 4);
  if (r.bool(0.1)) v += r.pick(['a', 'b', 'c', 'z']);
  const sufs = r.int(0, 2);
  for (let i = 0; i < sufs; i++) v += `_${r.pick(['alpha', 'beta', 'pre', 'rc', 'cvs', 'svn', 'git', 'hg', 'p'])}${r.bool(0.7) ? n(r) : ''}`;
  if (r.bool(0.8)) v += `-r${n(r)}`;
  return v;
}

function rubygemsVersion(r: Rng): string {
  let v = dotted(r, 1, 4);
  if (r.bool(0.35)) {
    const sep = r.pick(['.', '-', '']);
    v += `${sep === '' ? '.' : sep}${r.pick(['pre', 'rc', 'beta', 'alpha', 'a', 'b', 'dev'])}${r.bool(0.6) ? r.pick(['', '.']) + n(r) : ''}`;
    if (r.bool(0.2)) v += `.${n(r)}`;
  }
  return v;
}

function composerVersion(r: Rng): string {
  // composer accepts at most 5 digits in the first component (longer ones only as dates)
  let v = (r.bool(0.1) ? 'v' : '') + [String(r.num() % 100000), ...dotted(r, 0, 3).split('.').filter(Boolean)].join('.');
  if (r.bool(0.4)) v += `${r.pick(['-', '', '.', '_'])}${r.pick(['alpha', 'beta', 'RC', 'rc', 'a', 'b', 'p', 'pl', 'patch', 'stable'])}${r.bool(0.7) ? n(r) : ''}`;
  if (r.bool(0.1)) v += r.pick(['-dev', '.dev', 'dev']); // Composer's dev flag takes no number
  return v;
}

function nugetVersion(r: Rng): string {
  let v = dotted(r, 3, 4);
  if (r.bool(0.08)) v = dotted(r, 1, 2);
  if (r.bool(0.35)) v += `-${semverPre(r)}`;
  if (r.bool(0.1)) v += `+${semverBuild(r)}`;
  return v;
}

function hackageVersion(r: Rng): string {
  return dotted(r, 1, 5);
}

function cranVersion(r: Rng): string {
  const parts = Array.from({ length: r.int(2, 4) }, () => n(r));
  return parts.map((p, i) => (i === 0 ? p : `${r.pick(['.', '-'])}${p}`)).join('');
}

function genericVersion(r: Rng): string {
  let v = (r.bool(0.05) ? 'v' : '') + dotted(r, 1, 4);
  const k = r.next();
  if (k < 0.15) v += r.pick(['a', 'b', 'k', 'w', 'za']); // OpenSSL style
  else if (k < 0.35) v += `${r.pick(['-', '.', '_', ''])}${r.pick(['rc', 'beta', 'alpha', 'pre', 'dev', 'snapshot', 'ea', 'preview'])}${r.bool(0.7) ? n(r) : ''}`;
  else if (k < 0.5) v += `${r.pick(['_p', '-p', 'sp', '-', '.', '+'])}${n(r)}`;
  else if (k < 0.55) v += `${r.pick(['-', '.'])}${r.pick(['update', 'build', 'r', 'patch'])}${n(r)}`;
  return v;
}

/** A realistic, valid version for the ecosystem's scheme. */
export const REALISTIC: Partial<Record<Ecosystem, Gen<string>>> = {
  npm: (r) => semverCore(r, { build: true }),
  cargo: (r) => semverCore(r, { build: true }),
  hex: (r) => semverCore(r, { build: true }),
  swift: (r) => semverCore(r, { build: true }),
  pub: (r) => semverCore(r, { build: true }),
  go: goVersion,
  pypi: pypiVersion,
  maven: mavenVersion,
  deb: debVersion,
  rpm: rpmVersion,
  apk: apkVersion,
  rubygems: rubygemsVersion,
  composer: composerVersion,
  nuget: nugetVersion,
  hackage: hackageVersion,
  cran: cranVersion,
  generic: genericVersion,
  oci: genericVersion,
};

/**
 * Rewrites that the ecosystem's spec says denote the SAME version (so `compare` must return 0). Each returns the
 * rewritten string, or null when the rewrite does not apply to `v`.
 */
export const EQUIVALENT: Partial<Record<Ecosystem, ((v: string, r: Rng) => string | null)[]>> = {
  npm: [
    (v) => `v${v}`,
    (v) => `=${v}`,
    (v, r) => (v.includes('+') ? v.replace(/\+.*$/, '') : `${v}+${semverBuild(r)}`),
  ],
  cargo: [(v, r) => (v.includes('+') ? v.replace(/\+.*$/, '') : `${v}+${semverBuild(r)}`)],
  hex: [(v, r) => (v.includes('+') ? v.replace(/\+.*$/, '') : `${v}+${semverBuild(r)}`)],
  swift: [(v, r) => (v.includes('+') ? v.replace(/\+.*$/, '') : `${v}+${semverBuild(r)}`)],
  go: [
    (v) => (v.startsWith('v') ? v.slice(1) : `v${v}`),
    (v) => (v.endsWith('+incompatible') ? v.slice(0, -'+incompatible'.length) : null),
  ],
  pypi: [
    (v) => v.toUpperCase(),
    (v) => (/^v/i.test(v) ? v.slice(1) : `v${v}`),
    (v) => (v.includes('+') ? null : v.replace(/^((?:\d+!)?\d+(?:\.\d+)*)/, '$1.0')), // trailing zero release
    (v) => {
      const [pub, local] = v.split('+', 2) as [string, string | undefined]; // local labels are not normalised
      const p = pub.replace(/alpha/g, 'a').replace(/beta/g, 'b').replace(/(?<![a-z])c(?=\d|$|[._-])/g, 'rc');
      return local === undefined ? p : `${p}+${local}`;
    },
    (v) => ` ${v}\n`, // surrounding whitespace is ignored
  ],
  maven: [
    (v) => v.toUpperCase(),
    (v) => (/^\d+(\.\d+)*$/.test(v) ? `${v}.0` : null),
    (v) => (/^\d+(\.\d+)*$/.test(v) ? `${v}-ga` : null),
    (v) => (/^\d+(\.\d+)*$/.test(v) ? `${v}.final` : null),
    (v) => (/^\d+(\.\d+)*$/.test(v) ? `${v}-RELEASE` : null),
  ],
  deb: [(v) => (/^\d+:/.test(v) ? null : `0:${v}`)],
  rpm: [(v) => (/^\d+:/.test(v) ? null : `0:${v}`)],
  nuget: [
    (v) => v.toUpperCase(),
    (v, r) => (v.includes('+') ? v.replace(/\+.*$/, '') : `${v}+${semverBuild(r)}`),
    (v) => (/^\d+\.\d+\.\d+(?=$|[-+])/.test(v) ? v.replace(/^(\d+\.\d+\.\d+)/, '$1.0') : null),
  ],
  rubygems: [(v) => (/^\d+(\.\d+)*$/.test(v) ? `${v}.0` : null)],
  composer: [(v) => (v.startsWith('v') ? v.slice(1) : `v${v}`)],
  cran: [(v) => v.replace(/-/g, '.')],
  generic: [(v) => (v.startsWith('v') ? null : `v${v}`)],
};

// ---------------------------------------------------------------- arbitrary input
const ALPHABET = [...'0123456789.-+_~:^!*=<>v ,|/@abcrdefpxyzABRCSNAPSHOT', '\t', '\n', '\u0000', 'é', '\u{1F600}', '١', '​'];

/** Anything at all: empty, whitespace, control characters, non-ASCII digits, very long, version-ish punctuation. */
export function arbitraryString(r: Rng): string {
  const k = r.next();
  if (k < 0.03) return '';
  if (k < 0.06) return '9'.repeat(r.int(16, 400)); // overflow-sized numbers
  if (k < 0.08) return `${'1.'.repeat(r.int(100, 3000))}1`; // pathological length
  if (k < 0.1) return r.pick(['0', '*', 'latest', 'v', '.', '-', '+', ':', '~', 'NaN', 'Infinity', '1e9', '0x10', '__proto__', 'constructor', '0:', '-1', '1..2', '1.2.', '.1']);
  return Array.from({ length: r.int(1, 24) }, () => r.pick(ALPHABET)).join('');
}

/** A realistic version with 1-3 random single-character edits: the near misses parsers mishandle most. */
export function mutate(base: Gen<string>): Gen<string> {
  return (r) => {
    let s = base(r);
    for (let i = r.int(1, 3); i > 0; i--) {
      const at = r.int(0, s.length);
      const c = r.pick([...'0123456789.-+_~:^!abcrvpz ', '']);
      const op = r.int(0, 2);
      if (op === 0) s = s.slice(0, at) + c + s.slice(at);
      else if (op === 1) s = s.slice(0, at) + s.slice(at + 1);
      else s = s.slice(0, at) + c + s.slice(at + 1);
    }
    return s;
  };
}
