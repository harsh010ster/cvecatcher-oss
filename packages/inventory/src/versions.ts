/**
 * Pinned SBOM tool versions. The worker image (deploy/) installs exactly these, and the
 * sources record them as the SBOM generator version when the tool output does not say.
 * The source of truth is deploy/docker/TOOLS.md: bump a tool there, in the Dockerfiles and here in the same
 * commit; deploy/docker/tests/check-dockerfiles.mjs (run by test/sources-tool-versions.test.ts) fails on any drift.
 */
export const CDXGEN_VERSION = '12.9.3';
export const SYFT_VERSION = '1.57.2';

export const INVENTORY_TOOL_VERSIONS = {
  cdxgen: { package: '@cyclonedx/cdxgen', version: CDXGEN_VERSION },
  syft: { module: 'github.com/anchore/syft', version: SYFT_VERSION },
} as const;
