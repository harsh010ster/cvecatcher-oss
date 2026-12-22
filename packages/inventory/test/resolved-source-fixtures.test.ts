/** The resolver's dependency-file fetch leaves test fixtures out before fetching, like the inventory's own fetch. */
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { GitHubClient, Sbom } from '@cvecatcher/contracts';
import { FakeGitHubClient, T, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { ResolvedInventorySource } from '../src/resolved-source.js';

const PATHS = ['build.gradle', 'apps/cli/test/golden/grafana/repo/build.gradle', 'packages/x/test/fixtures/pom.xml', 'packages/x/test/pom.xml'];

async function fetched(includeTestFixtures?: boolean): Promise<string[]> {
  const fake = new FakeGitHubClient();
  const seen: string[] = [];
  const github: GitHubClient = {
    readFile: fake.readFile.bind(fake), checkout: fake.checkout.bind(fake), listRepoTeams: fake.listRepoTeams.bind(fake), mergePullRequest: fake.mergePullRequest.bind(fake),
    async checkoutFiles(_c, _r, _ref, match) {
      seen.push(...PATHS.filter(match));
      const dir = await mkdtemp(join(tmpdir(), 'vc-wp141-'));
      return { path: dir, commit: 'a'.repeat(40), files: [], cleanup: () => rm(dir, { recursive: true, force: true }) };
    },
  };
  const target = sampleTarget();
  const sbom = { id: 'sb-1', tenantId: T, targetId: target.id, components: [], sourceRevision: 'a'.repeat(40) } as unknown as Sbom;
  const src = new ResolvedInventorySource({
    inner: { key: 'cdxgen-repo', supports: () => true, generateSbom: async () => sbom },
    port: { resolveAll: async () => [] } as never,
    github, enabled: () => true,
  });
  await src.generateSbom(tenantContext(T), target, includeTestFixtures === undefined ? {} : { includeTestFixtures });
  return seen.sort();
}

describe('ResolvedInventorySource fixture exclusion', () => {
  it('never fetches files under test-fixture directories unless the repository includes them', async () => {
    expect(await fetched()).toEqual(['build.gradle', 'packages/x/test/pom.xml']);
    expect(await fetched(true)).toEqual([...PATHS].sort());
  });
});
