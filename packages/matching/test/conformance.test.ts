import { versionSchemeConformance } from '@cvecatcher/contracts/conformance';
import { GenericVersionScheme, GoVersionScheme, MavenVersionScheme, NpmVersionScheme, PypiVersionScheme } from '../src/index.js';

versionSchemeConformance('npm', () => new NpmVersionScheme(), {
  lower: '1.2.3', higher: '1.10.0', patchOf: '1.2.9', minorOf: '1.3.0', majorOf: '2.0.0',
});
versionSchemeConformance('npm (prerelease)', () => new NpmVersionScheme(), {
  lower: '2.0.0-rc.1', higher: '2.0.0', patchOf: '2.0.1', minorOf: '2.1.0', majorOf: '3.0.0-alpha.0',
});
versionSchemeConformance('pypi', () => new PypiVersionScheme(), {
  lower: '2.0rc1', higher: '2.0', patchOf: '2.0.1', minorOf: '2.1', majorOf: '3.0',
});
versionSchemeConformance('pypi (epoch/post/dev)', () => new PypiVersionScheme(), {
  lower: '1.4.post1', higher: '1!0.1', patchOf: '1.4.2.dev3', minorOf: '1.5', majorOf: '1!1.4',
});
versionSchemeConformance('maven', () => new MavenVersionScheme(), {
  lower: '2.14.1', higher: '2.15.0-rc1', patchOf: '2.14.2', minorOf: '2.15.0', majorOf: '3.0',
});
versionSchemeConformance('maven (qualifiers)', () => new MavenVersionScheme(), {
  lower: '5.3.0-SNAPSHOT', higher: '5.3.0.RELEASE', patchOf: '5.3.1', minorOf: '5.4', majorOf: '6.0.0-M1',
});
versionSchemeConformance('go', () => new GoVersionScheme(), {
  lower: 'v1.2.3', higher: 'v1.2.4-0.20191109021931-daa7c04131f5', patchOf: 'v1.2.4', minorOf: 'v1.3.0', majorOf: 'v2.0.0+incompatible',
});
versionSchemeConformance('go (no v prefix, as in OSV)', () => new GoVersionScheme(), {
  lower: '1.2.4-0.20191109021931-daa7c04131f5', higher: '1.2.4', patchOf: '1.2.5', minorOf: '1.3.0', majorOf: '2.0.0',
});
versionSchemeConformance('generic', () => new GenericVersionScheme(), {
  lower: '2.4.49', higher: '2.4.50', patchOf: '2.4.51', minorOf: '2.5.0', majorOf: '3.0',
});
versionSchemeConformance('generic (openssl letters)', () => new GenericVersionScheme(), {
  lower: '1.1.1k', higher: '1.1.1l', patchOf: '1.1.2', minorOf: '1.2.0', majorOf: '3.0.0',
});
// The generic scheme as the SemVer-ecosystem fallback (cargo / nuget) orders every "-" suffix as a pre-release.
versionSchemeConformance('generic (cargo fallback, SemVer pre-releases)', () => new GenericVersionScheme('cargo'), {
  lower: '0.8.7-0', higher: '0.8.7', patchOf: '0.8.8', minorOf: '0.9.0', majorOf: '1.0.0-rc.1',
});
