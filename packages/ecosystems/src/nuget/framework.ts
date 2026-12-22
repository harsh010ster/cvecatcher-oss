/**
 * Target framework monikers and NuGet's "nearest framework" choice of a package dependency group
 * (a simplified NuGet.Frameworks FrameworkReducer.GetNearest), enough for static dependency resolution:
 *  - .NET 5+ / .NET Core projects use the highest `netX.Y` / `netcoreappX.Y` group <= the project, else the
 *    highest compatible .NET Standard group, else the framework-agnostic group;
 *  - .NET Framework projects use the highest `netXY` group <= the project, else .NET Standard (2.0 from 4.6.1);
 *  - .NET Standard projects use the highest .NET Standard group <= the project.
 * Platform-specific groups (`net8.0-windows`) apply only to projects with the same platform. Portable profiles,
 * Xamarin, UWP, etc. are never chosen for these projects.
 */
export type FrameworkFamily = 'netcoreapp' | 'netstandard' | 'netframework' | 'any' | 'other';

export interface Framework {
  family: FrameworkFamily;
  version: number[];
  platform: string;
}

const NETSTANDARD_FOR_CORE = (v: number[]): number[] => (cmpVer(v, [3, 0]) >= 0 ? [2, 1] : cmpVer(v, [2, 0]) >= 0 ? [2, 0] : [1, 6]);

export function cmpVer(a: readonly number[], b: readonly number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}

const num = (s: string) => s.split('.').map((x) => Number.parseInt(x, 10)).filter((n) => Number.isFinite(n));

/** Parses short ("net8.0", "netstandard2.0", "net472", "netcoreapp3.1") and long (".NETStandard2.0") monikers. */
export function parseFramework(raw: string): Framework {
  const s = raw.trim().toLowerCase();
  if (!s || s === 'any' || s === 'agnostic') return { family: 'any', version: [], platform: '' };
  const [base, platform = ''] = s.split('-', 2) as [string, string?];
  let m: RegExpExecArray | null;
  if ((m = /^\.?netcoreapp,?(?:version=v)?(\d+(?:\.\d+)*)$/.exec(base))) return { family: 'netcoreapp', version: num(m[1]!), platform };
  if ((m = /^\.?netstandard,?(?:version=v)?(\d+(?:\.\d+)*)$/.exec(base))) return { family: 'netstandard', version: num(m[1]!), platform };
  if ((m = /^\.netframework,?(?:version=v)?(\d+(?:\.\d+)*)$/.exec(base))) {
    // ".NETFramework5.0" (written by older pack tools for net5.0) is .NET 5+, as in NuGet.Frameworks (Dapper 2.0.123).
    const v = num(m[1]!);
    return { family: (v[0] ?? 0) >= 5 ? 'netcoreapp' : 'netframework', version: v, platform };
  }
  if ((m = /^net(\d+)\.(\d+)$/.exec(base))) {
    const v = [Number(m[1]), Number(m[2])];
    return { family: v[0]! >= 5 ? 'netcoreapp' : 'netframework', version: v, platform };
  }
  if ((m = /^net(\d)(\d)(\d)?$/.exec(base))) return { family: 'netframework', version: [Number(m[1]), Number(m[2]), Number(m[3] ?? 0)], platform };
  return { family: 'other', version: [], platform };
}

/** Rank of a group for a project; null when incompatible. Higher is nearer. */
function rank(project: Framework, group: Framework): [number, number[]] | null {
  if (group.platform && group.platform.replace(/[\d.]+$/, '') !== project.platform.replace(/[\d.]+$/, '')) return null;
  const platformBonus = group.platform ? 1 : 0;
  if (group.family === 'any') return [0, []];
  switch (project.family) {
    case 'netcoreapp':
      if (group.family === 'netcoreapp' && cmpVer(group.version, project.version) <= 0) return [3 + platformBonus, group.version];
      if (group.family === 'netstandard' && cmpVer(group.version, NETSTANDARD_FOR_CORE(project.version)) <= 0) return [2, group.version];
      return null;
    case 'netframework':
      if (group.family === 'netframework' && cmpVer(group.version, project.version) <= 0) return [3, group.version];
      if (group.family === 'netstandard' && cmpVer(project.version, [4, 6, 1]) >= 0 && cmpVer(group.version, [2, 0]) <= 0) return [2, group.version];
      return null;
    case 'netstandard':
      if (group.family === 'netstandard' && cmpVer(group.version, project.version) <= 0) return [2, group.version];
      return null;
    default:
      return null;
  }
}

/**
 * Index of the nearest compatible group for the project framework, or -1 (no compatible group: the package
 * contributes no dependencies; restore itself would report NU1202).
 */
export function nearestGroup(projectTfm: string, groups: readonly { targetFramework: string }[]): number {
  const project = parseFramework(projectTfm);
  let best = -1;
  let bestRank: [number, number[]] | null = null;
  groups.forEach((g, i) => {
    const r = rank(project, parseFramework(g.targetFramework));
    if (!r) return;
    if (!bestRank || r[0] > bestRank[0] || (r[0] === bestRank[0] && cmpVer(r[1], bestRank[1]) > 0)) {
      best = i;
      bestRank = r;
    }
  });
  return best;
}
