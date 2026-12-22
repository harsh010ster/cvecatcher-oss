/**
 * Artifact relocations and renames: when an artifact stops being published under its old coordinates, no
 * same-artifact upgrade can ever fix it (e.g. org.bouncycastle:bcprov-jdk15on is frozen at 1.70; fixes
 * ship as bcprov-jdk18on). Watch proposes the new artifact instead of "no fix".
 */

/** Renames that are not declared through a POM <relocation> (or whose old POM predates it). */
export const KNOWN_RENAMES: Readonly<Record<string, string>> = Object.freeze(
  Object.fromEntries(
    [
      ...['bcprov', 'bcprov-ext', 'bcpkix', 'bcutil', 'bcpg', 'bcmail', 'bctls', 'bcjmail'].map((a) => [
        `org.bouncycastle:${a}-jdk15on`,
        `org.bouncycastle:${a}-jdk18on`,
      ]),
      ['mysql:mysql-connector-java', 'com.mysql:mysql-connector-j'],
      ['javax.activation:activation', 'jakarta.activation:jakarta.activation-api'],
    ].sort((a, b) => (a[0]! < b[0]! ? -1 : 1)),
  ),
);

export interface Relocation {
  name: string;
  /** Version named by the <relocation>, if any. */
  version?: string;
  source: 'pom' | 'known-rename';
}

/** <distributionManagement><relocation> of a POM: missing groupId/artifactId keep the original coordinate. */
export function parsePomRelocation(pom: string, original: string): Relocation | null {
  const dm = /<distributionManagement>([\s\S]*?)<\/distributionManagement>/.exec(pom)?.[1];
  const rel = dm ? /<relocation>([\s\S]*?)<\/relocation>/.exec(dm)?.[1] : undefined;
  if (rel === undefined) return null;
  const tag = (t: string) => new RegExp(`<${t}>\\s*([^<]*?)\\s*</${t}>`).exec(rel)?.[1];
  const [g0, a0] = original.split(':') as [string, string];
  const name = `${tag('groupId') ?? g0}:${tag('artifactId') ?? a0}`;
  const version = tag('version');
  if (name === original && !version) return null;
  return { name, ...(version ? { version } : {}), source: 'pom' };
}

export function knownRename(name: string): Relocation | null {
  const to = KNOWN_RENAMES[name];
  return to ? { name: to, source: 'known-rename' } : null;
}
