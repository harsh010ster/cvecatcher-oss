import { describe, expect, it } from 'vitest';
import { parseGradleVersionCatalog } from '../../src/maven/index.js';

const CATALOG = `
[versions]
jackson = "2.23.0"
netty = { strictly = "4.1.141.Final" }
dyn = "1.+"

[libraries]
jackson-databind = { module = "com.fasterxml.jackson.core:jackson-databind", version.ref = "jackson" }
netty-codec = { group = "io.netty", name = "netty-codec", version.ref = "netty" }
guava = "com.google.guava:guava:33.7.2-jre"
bc-bom = { module = "org.bouncycastle:bc-jdk18on-bom", version = "1.87" }
bc-prov = { module = "org.bouncycastle:bcprov-jdk18on" }
dynamic = { module = "org.example:dyn", version.ref = "dyn" }

[plugins]
shadow = { id = "com.gradleup.shadow", version = "9.6.1" }
`;

describe('parseGradleVersionCatalog', () => {
  it('resolves version.ref, strictly, inline coordinates, BOM platforms and managed entries; skips plugins', () => {
    const p = 'gradle/libs.versions.toml';
    expect(parseGradleVersionCatalog(p, CATALOG).map((d) => [d.name, d.constraint, d.resolved ?? null, d.role ?? null])).toEqual([
      ['com.fasterxml.jackson.core:jackson-databind', '2.23.0', '2.23.0', null],
      ['com.google.guava:guava', '33.7.2-jre', '33.7.2-jre', null],
      ['io.netty:netty-codec', '4.1.141.Final', '4.1.141.Final', null],
      ['org.bouncycastle:bc-jdk18on-bom', '1.87', '1.87', 'constraint'],
      ['org.bouncycastle:bcprov-jdk18on', '', null, null],
      ['org.example:dyn', '1.+', null, null],
    ]);
  });
  it('is reachable through MavenAdapter.parseManifest for *.versions.toml', async () => {
    const { MavenAdapter } = await import('../../src/maven/index.js');
    const a = new MavenAdapter({ http: { request: async () => { throw new Error('no network'); } } as never, scheme: {} as never });
    expect(a.parseManifest('gradle/libs.versions.toml', CATALOG)).toHaveLength(6);
  });
  it('rejects invalid TOML with the path in the message', () => {
    expect(() => parseGradleVersionCatalog('gradle/libs.versions.toml', '[versions\nx=')).toThrow(/libs\.versions\.toml/);
  });
});

describe('mavenVariant (dogfood D5: guava -jre was "upgraded" to -android)', () => {
  it('keeps build variants apart and ignores pre-release / release markers', async () => {
    const { mavenVariant } = await import('../../src/maven/index.js');
    expect(['30.1.1-jre', '33.7.2-android', '1.18.17-jdk5', '4.1.65.Final', '3.33.0-GA', '2.0.0-RC1', '1.0-SNAPSHOT', '2.12.4'].map(mavenVariant))
      .toEqual(['jre', 'android', 'jdk5', '', '', '', '', '']);
  });
});
