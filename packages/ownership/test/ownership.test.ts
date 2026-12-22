import { describe, expect, it } from 'vitest';
import type { Asset, GitHubClient, OwnershipSource, Target } from '@cvecatcher/contracts';
import {
  FakeGitHubClient, InMemoryTeamRepository, OrderedOwnershipResolver, RecordingLogger, StaticOwnershipSource,
  fixedClock, sampleAsset, sampleTarget, tenantContext,
} from '@cvecatcher/contracts/fakes';
import { FactoryRegistry } from '@cvecatcher/contracts';
import {
  CodeownersSource, DefaultOwnershipResolver, GitHubTeamsSource, OwnershipYamlSource, loadOwnershipConfig, isTeamsRefused,
  mapGithubTeam, repoConfigProvider, staticConfigProvider,
} from '../src/index.js';
import { EXAMPLE } from './fixtures.js';

const ctx = tenantContext();
const config = loadOwnershipConfig(EXAMPLE);
const configProvider = staticConfigProvider(config);

const monorepo = sampleTarget({ id: 'tgt-mono', ref: 'acme/monorepo' });
const paymentsRepo = sampleTarget({ id: 'tgt-pay', ref: 'acme/payments-api' });
const baseImage = sampleTarget({ id: 'tgt-img', kind: 'image', ref: 'ghcr.io/acme/base-node:20', defaultBranch: undefined });
const orphanRepo = sampleTarget({ id: 'tgt-orphan', ref: 'acme/orphan' });

const at = (path: string | undefined, over: Partial<Asset> = {}) =>
  sampleAsset('lodash', '4.17.20', 'npm', { location: { targetId: 'tgt-mono', manifestPath: path, direct: true }, ...over });

const CODEOWNERS = `
# Default for the monorepo
*                          @acme/platform
/services/payments/        @acme/payments @alice
/services/search/          @acme/search-team
/services/search/vendor/   bob@example.com
`;

function github(): FakeGitHubClient {
  return new FakeGitHubClient(
    {
      'acme/monorepo:.github/CODEOWNERS': CODEOWNERS,
      'acme/other:docs/CODEOWNERS': '/lib/ @acme/lib\n',
      'acme/both:CODEOWNERS': '* @acme/root\n',
      'acme/both:docs/CODEOWNERS': '* @acme/docs\n',
    },
    {
      'acme/orphan': [{ slug: 'readers', permission: 'pull' }],
      'acme/admin-only': [{ slug: 'zeta', permission: 'admin' }, { slug: 'alpha', permission: 'admin' }, { slug: 'writers', permission: 'push' }],
      'acme/admin-mapped': [{ slug: 'alpha', permission: 'admin' }, { slug: 'payments', permission: 'admin' }],
    },
  );
}

describe('CodeownersSource', () => {
  const src = new CodeownersSource({ github: github(), config: configProvider });

  it('monorepo: two services resolve to different teams by manifest path', async () => {
    const pay = await src.resolve(ctx, at('services/payments/package.json'), monorepo);
    const search = await src.resolve(ctx, at('services/search/package.json'), monorepo);
    expect(pay).toEqual({ teamId: 'payments', resolvedBy: 'codeowners', matchedRule: 'CODEOWNERS:/services/payments/ @acme/payments' });
    // @acme/search-team is not mapped in ownership.yaml -> the slug is the team id.
    expect(search).toEqual({ teamId: 'search-team', resolvedBy: 'codeowners', matchedRule: 'CODEOWNERS:/services/search/ @acme/search-team' });
  });

  it('last match wins; the catch-all applies elsewhere and maps through github_team', async () => {
    const root = await src.resolve(ctx, at('package.json'), monorepo);
    expect(root).toEqual({ teamId: 'platform', resolvedBy: 'codeowners', matchedRule: 'CODEOWNERS:* @acme/platform' });
  });

  it('a winning entry with only individual owners yields no opinion (people are never routed to)', async () => {
    const m = await src.resolve(ctx, at('services/search/vendor/go.mod'), monorepo);
    expect(m).toBeNull();
    const logged = JSON.stringify((ctx.logger as RecordingLogger).lines);
    expect(logged).not.toContain('bob@example.com');
    expect(logged).not.toContain('alice');
  });

  it('no manifest path, non-repo target, or no CODEOWNERS file -> null', async () => {
    expect(await src.resolve(ctx, at(undefined), monorepo)).toBeNull();
    expect(await src.resolve(ctx, at('package.json'), baseImage)).toBeNull();
    expect(await src.resolve(ctx, at('package.json'), orphanRepo)).toBeNull();
  });

  it('finds docs/CODEOWNERS and prefers root CODEOWNERS over docs/', async () => {
    const other = await src.resolve(ctx, at('lib/package.json'), sampleTarget({ ref: 'acme/other' }));
    expect(other?.teamId).toBe('lib');
    const both = await src.resolve(ctx, at('package.json'), sampleTarget({ ref: 'acme/both' }));
    expect(both?.teamId).toBe('root');
  });

  it('caches per repo and reloads after the TTL', async () => {
    let reads = 0;
    const gh = github();
    const counting: GitHubClient = { ...gh, readFile: async (c, repo, path) => { reads++; return gh.readFile(c, repo, path); }, listRepoTeams: gh.listRepoTeams.bind(gh), mergePullRequest: gh.mergePullRequest.bind(gh), checkout: gh.checkout.bind(gh) };
    const clock = fixedClock('2026-01-01T00:00:00Z');
    const cached = new CodeownersSource({ github: counting, clock, cacheTtlMs: 60_000 });
    await cached.resolve(ctx, at('services/payments/package.json'), monorepo);
    await cached.resolve(ctx, at('services/search/package.json'), monorepo);
    expect(reads).toBe(1);
    clock.set('2026-01-01T00:02:00Z');
    await cached.resolve(ctx, at('package.json'), monorepo);
    expect(reads).toBe(2);
  });
});

describe('OwnershipYamlSource', () => {
  const src = new OwnershipYamlSource({ config: configProvider });

  it('matches repo, image and vendor rules', async () => {
    expect(await src.resolve(ctx, at('package.json'), paymentsRepo)).toEqual({
      teamId: 'payments', resolvedBy: 'ownership-yaml', matchedRule: 'ownership.yaml:rules[0] {repo: acme/payments-*} -> payments',
    });
    expect((await src.resolve(ctx, at(undefined), baseImage))?.teamId).toBe('platform');
    expect((await src.resolve(ctx, at(undefined, { kind: 'saas', vendor: 'Atlassian' }), orphanRepo))?.teamId).toBe('it-ops');
    expect(await src.resolve(ctx, at('package.json'), orphanRepo)).toBeNull();
  });

  it('rules are evaluated in order: first match wins', async () => {
    const c = loadOwnershipConfig(`
rules:
  - match: { repo: "acme/monorepo", path: "services/payments/**" }
    team: payments
  - match: { repo: "acme/*" }
    team: catch-all
  - match: { repo: "acme/monorepo" }
    team: never
`);
    const s = new OwnershipYamlSource({ config: staticConfigProvider(c) });
    expect((await s.resolve(ctx, at('services/payments/package.json'), monorepo))?.teamId).toBe('payments');
    expect((await s.resolve(ctx, at('services/search/package.json'), monorepo))?.matchedRule).toBe('ownership.yaml:rules[1] {repo: acme/*} -> catch-all');
  });

  it('department rules need a departmentOf hook (not in contracts yet)', async () => {
    const c = loadOwnershipConfig('rules:\n  - match: { department: finance }\n    team: fin-it\n');
    expect(await new OwnershipYamlSource({ config: staticConfigProvider(c) }).resolve(ctx, at('a'), orphanRepo)).toBeNull();
    const s = new OwnershipYamlSource({ config: staticConfigProvider(c), departmentOf: () => 'Finance' });
    expect((await s.resolve(ctx, at('a'), orphanRepo))?.teamId).toBe('fin-it');
  });

  it('no config -> null', async () => {
    expect(await new OwnershipYamlSource({ config: staticConfigProvider(null) }).resolve(ctx, at('a'), paymentsRepo)).toBeNull();
  });

  it('repoConfigProvider reads ownership.yaml through GitHubClient and fails loudly on invalid files', async () => {
    const gh = new FakeGitHubClient({ 'acme/vc-config:ownership.yaml': EXAMPLE, 'acme/bad:ownership.yaml': 'rules: nope' });
    const ok = new OwnershipYamlSource({ config: repoConfigProvider({ github: gh, repo: 'acme/vc-config' }) });
    expect((await ok.resolve(ctx, at('a'), paymentsRepo))?.teamId).toBe('payments');
    const missing = new OwnershipYamlSource({ config: repoConfigProvider({ github: gh, repo: 'acme/none' }) });
    expect(await missing.resolve(ctx, at('a'), paymentsRepo)).toBeNull();
    const bad = new OwnershipYamlSource({ config: repoConfigProvider({ github: gh, repo: 'acme/bad' }) });
    await expect(bad.resolve(ctx, at('a'), paymentsRepo)).rejects.toThrow(/rules must be a list/);
  });
});

describe('GitHubTeamsSource', () => {
  const src = new GitHubTeamsSource({ github: github(), config: configProvider });

  it('picks an admin team, deterministically', async () => {
    expect(await src.resolve(ctx, at('a'), sampleTarget({ ref: 'acme/admin-only' }))).toEqual({
      teamId: 'alpha', resolvedBy: 'github-teams', matchedRule: 'github-teams:@acme/alpha (admin on acme/admin-only)',
    });
  });

  it('prefers admin teams mapped in ownership.yaml', async () => {
    expect((await src.resolve(ctx, at('a'), sampleTarget({ ref: 'acme/admin-mapped' })))?.teamId).toBe('payments');
  });

  it('no admin team or non-repo target -> null', async () => {
    expect(await src.resolve(ctx, at('a'), orphanRepo)).toBeNull();
    expect(await src.resolve(ctx, at('a'), baseImage)).toBeNull();
  });

  it('a refused team list (403, 404) falls through without retrying, and the host is asked once per repository', async () => {
    let calls = 0;
    const refusing = {
      readFile: async () => null,
      listRepoTeams: async () => {
        calls++;
        throw Object.assign(new Error('GitHub API list repo teams failed with HTTP 403'), { name: 'GitHubApiError', status: 403 });
      },
    } as unknown as GitHubClient;
    const s = new GitHubTeamsSource({ github: refusing });
    const repo = sampleTarget({ ref: 'someone/personal' });
    expect(await s.resolve(ctx, at('a'), repo)).toBeNull();
    expect(await s.resolve(ctx, at('b'), repo)).toBeNull();
    expect(calls).toBe(1);
    expect(isTeamsRefused(Object.assign(new Error('x'), { status: 404 }))).toBe(true);
    expect(isTeamsRefused(Object.assign(new Error('x'), { status: 500 }))).toBe(false);
  });
});

describe('mapGithubTeam', () => {
  it('maps via github_team with or without org, else uses the slug', () => {
    const c = loadOwnershipConfig('teams:\n  pay: { github_team: acme/payments }\n  web: { github_team: frontend }\n');
    expect(mapGithubTeam('@ACME/Payments', c)).toBe('pay');
    expect(mapGithubTeam('@other/payments', c)).toBe('payments');
    expect(mapGithubTeam('@acme/frontend', c)).toBe('web');
    expect(mapGithubTeam('@acme/unknown', null)).toBe('unknown');
  });
});

describe('DefaultOwnershipResolver', () => {
  const teams = new InMemoryTeamRepository('security-triage');
  const gh = github();
  // Repo with all three sources available: CODEOWNERS (monorepo file), a yaml rule, and an admin team.
  const busyGh = new FakeGitHubClient(
    { 'acme/payments-api:.github/CODEOWNERS': '/services/billing/ @acme/billing\n' },
    { 'acme/payments-api': [{ slug: 'platform', permission: 'admin' }] },
  );
  const sources = (g: GitHubClient): OwnershipSource[] => [
    // Deliberately registered out of order: the resolver enforces precedence.
    new GitHubTeamsSource({ github: g, config: configProvider }),
    new OwnershipYamlSource({ config: configProvider }),
    new CodeownersSource({ github: g, config: configProvider }),
  ];

  it('enforces codeowners -> ownership-yaml -> github-teams order', () => {
    expect(new DefaultOwnershipResolver(sources(gh), teams).order).toEqual(['codeowners', 'ownership-yaml', 'github-teams']);
  });

  it('rule precedence: CODEOWNERS beats ownership.yaml beats GitHub teams', async () => {
    const r = new DefaultOwnershipResolver(sources(busyGh), teams);
    const billing = sampleAsset('a', '1.0.0', 'npm', { location: { targetId: paymentsRepo.id, manifestPath: 'services/billing/package.json', direct: true } });
    const other = sampleAsset('a', '1.0.0', 'npm', { location: { targetId: paymentsRepo.id, manifestPath: 'services/ledger/package.json', direct: true } });
    expect(await r.resolve(ctx, billing, paymentsRepo)).toMatchObject({ teamId: 'billing', resolvedBy: 'codeowners' });
    expect(await r.resolve(ctx, other, paymentsRepo)).toMatchObject({ teamId: 'payments', resolvedBy: 'ownership-yaml' });
    const adminOnly: Target = sampleTarget({ ref: 'acme/admin-only' });
    expect(await r.resolve(ctx, other, adminOnly)).toMatchObject({ teamId: 'security-triage', resolvedBy: 'default' });
    const r2 = new DefaultOwnershipResolver(sources(gh), teams);
    expect(await r2.resolve(ctx, other, adminOnly)).toMatchObject({ teamId: 'alpha', resolvedBy: 'github-teams' });
  });

  it('unowned assets fall back to the default team', async () => {
    const r = new DefaultOwnershipResolver(sources(gh), teams);
    expect(await r.resolve(ctx, at(undefined, { vendor: 'nobody' }), orphanRepo)).toEqual({
      teamId: 'security-triage', resolvedBy: 'default', matchedRule: 'default team',
    });
  });

  it('behaves like the reference OrderedOwnershipResolver when sources are given in precedence order', async () => {
    const ordered = [...sources(gh)].reverse();
    const ref = new OrderedOwnershipResolver(ordered, teams);
    const ours = new DefaultOwnershipResolver(ordered, teams);
    const cases: [Asset, Target][] = [
      [at('services/payments/package.json'), monorepo],
      [at('services/search/vendor/go.mod'), monorepo],
      [at('package.json'), paymentsRepo],
      [at(undefined), baseImage],
      [at('a'), sampleTarget({ ref: 'acme/admin-only' })],
      [at('a'), orphanRepo],
    ];
    for (const [a, t] of cases) expect(await ours.resolve(ctx, a, t)).toEqual(await ref.resolve(ctx, a, t));
  });

  it('accepts a FactoryRegistry and rejects duplicate or "default" sources', () => {
    const reg = new FactoryRegistry<OwnershipSource['key'], OwnershipSource>('ownership');
    for (const s of sources(gh)) reg.register(s);
    expect(new DefaultOwnershipResolver(reg, teams).order).toEqual(['codeowners', 'ownership-yaml', 'github-teams']);
    expect(() => new DefaultOwnershipResolver([new StaticOwnershipSource('default', () => null)], teams)).toThrow(/default team/);
    const s = new StaticOwnershipSource('codeowners', () => null);
    expect(() => new DefaultOwnershipResolver([s, s], teams)).toThrow(/duplicate/);
  });

  it('propagates source errors instead of silently mis-routing', async () => {
    const failing = new StaticOwnershipSource('codeowners', () => { throw new Error('github down'); });
    const r = new DefaultOwnershipResolver([failing, new OwnershipYamlSource({ config: configProvider })], teams);
    await expect(r.resolve(ctx, at('a'), paymentsRepo)).rejects.toThrow('github down');
  });
});
