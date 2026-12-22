/** Package-registry data for the fixture ecosystems (what EcosystemAdapter.listVersions would return). */
import type { Ecosystem, PackageVersion } from '@cvecatcher/contracts';

const v = (version: string, publishedAt: string, extra: Partial<PackageVersion> = {}): PackageVersion => ({ version, publishedAt, ...extra });

const VERSIONS: Partial<Record<Ecosystem, Record<string, PackageVersion[]>>> = {
  npm: {
    lodash: [v('4.17.15', '2019-07-19T02:28:46.584Z'), v('4.17.19', '2020-07-08T17:14:40.866Z'), v('4.17.20', '2020-08-13T16:53:54.152Z'), v('4.17.21', '2021-02-20T15:42:16.891Z')],
    uuid: [v('9.0.0', '2022-09-05T19:09:34.165Z'), v('9.0.1', '2023-09-12T00:38:19.546Z')],
    ms: [v('2.1.2', '2019-06-06T17:31:55.859Z'), v('2.1.3', '2020-12-08T13:54:35.223Z')],
  },
  pypi: {
    requests: [
      v('2.25.0', '2020-11-11T19:28:33Z'), v('2.25.1', '2020-12-16T18:31:52Z'), v('2.26.0', '2021-07-13T14:55:06Z'),
      v('2.27.0', '2022-01-03T15:22:51Z'), v('2.27.1', '2022-01-05T15:40:49Z'), v('2.28.0', '2022-06-09T14:44:04Z'),
      v('2.28.1', '2022-06-29T15:13:51Z'), v('2.28.2', '2023-01-12T16:24:52Z'), v('2.29.0', '2023-04-26T15:31:13Z'),
      v('2.30.0', '2023-05-03T15:39:31Z'), v('2.31.0', '2023-05-22T15:12:42Z'), v('2.32.0', '2024-05-20T15:24:08Z', { yanked: true }),
      v('2.32.3', '2024-05-29T15:37:47Z'),
    ],
    urllib3: [v('1.26.2', '2020-11-12T15:39:57Z'), v('1.26.5', '2021-05-26T15:44:00Z')],
  },
  maven: {
    'org.apache.logging.log4j:log4j-core': [
      v('2.14.0', '2020-11-06T21:12:00Z'), v('2.14.1', '2021-03-12T00:20:00Z'), v('2.15.0', '2021-12-10T03:06:00Z'),
      v('2.16.0', '2021-12-13T19:37:00Z'), v('2.17.0', '2021-12-18T01:10:00Z'), v('2.17.1', '2021-12-28T00:36:00Z'),
    ],
    'org.apache.logging.log4j:log4j-api': [v('2.14.1', '2021-03-12T00:20:00Z'), v('2.15.0', '2021-12-10T03:06:00Z')],
  },
  go: {
    'golang.org/x/text': [v('0.3.6', '2021-04-07T00:00:00Z'), v('0.3.7', '2021-08-11T00:00:00Z'), v('0.3.8', '2022-10-10T00:00:00Z'), v('0.4.0', '2022-10-10T00:00:00Z')],
  },
};

/** Keys are "name@from..to", matching FakeEcosystemAdapter.releaseNotes. */
const NOTES: Record<string, string> = {
  'lodash@4.17.20..4.17.21':
    '## 4.17.21\n- Sanitize the `variable` option of _.template (CVE-2021-23337)\n- Fixed ReDoS in toNumber, trim and trimEnd on large inputs (CVE-2020-28500)',
  'requests@2.25.0..2.31.0':
    '## 2.31.0\n**Security**\n- Versions of Requests between v2.3.0 and v2.30.0 are vulnerable to potential forwarding of Proxy-Authorization headers to destination servers when following HTTPS redirects (CVE-2023-32681).\n\n## 2.26.0\n- Requests now supports Brotli compression.\n- Dropped support for Python 3.5.\n- `chardet` replaced by `charset_normalizer` for Python 3.',
  'org.apache.logging.log4j:log4j-core@2.14.1..2.15.0':
    '## 2.15.0\n- LOG4J2-3201: Limit the protocols JNDI can use by default; message lookups disabled by default (CVE-2021-44228).\n- LOG4J2-3198: Pattern layout no longer formats lookups in messages.\n- Minimum Java version is now Java 8.',
  'golang.org/x/text@0.3.7..0.3.8': 'language: parse Accept-Language headers in linear time (CVE-2022-32149).',
};

export function fixtureRegistryVersions(ecosystem: Ecosystem): Record<string, PackageVersion[]> {
  return structuredClone(VERSIONS[ecosystem] ?? {});
}

export function fixtureReleaseNotes(): Record<string, string> {
  return { ...NOTES };
}

export const FIXTURE_ECOSYSTEMS: readonly Ecosystem[] = ['npm', 'pypi', 'maven', 'go'];
