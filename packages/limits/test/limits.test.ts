import { describe, expect, it } from 'vitest';
import { LimitError, type AccountsStore, type Product, type TargetRepository, type TenantId } from '@cvecatcher/contracts';
import { T, tenantContext } from '@cvecatcher/contracts/fakes';
import { DEFAULT_LIMITS, limitsFromEnv, LimitsService } from '../src/index.js';

describe('limitsFromEnv', () => {
  it('nothing is limited by default', () => {
    expect(limitsFromEnv({})).toEqual(DEFAULT_LIMITS);
    expect(limitsFromEnv({ VC_LIMITS: '  ' })).toMatchObject({ privateRepos: null, publicRepos: null, members: null });
  });

  it('VC_LIMITS changes only what it names', () => {
    expect(limitsFromEnv({ VC_LIMITS: '{"privateRepos": 5, "slack": false}' })).toEqual({ ...DEFAULT_LIMITS, privateRepos: 5, slack: false });
  });

  it.each([
    ['not json', /JSON object/],
    ['[1]', /JSON object/],
    ['{"repos": 5}', /unknown fields: repos/],
    ['{"members": -1}', /VC_LIMITS\.members/],
    ['{"historyDays": 0}', /VC_LIMITS\.historyDays/],
    ['{"slack": "yes"}', /VC_LIMITS\.slack/],
    ['{"entitlements": ["everything"]}', /VC_LIMITS\.entitlements/],
  ])('refuses %s', (raw, problem) => {
    expect(() => limitsFromEnv({ VC_LIMITS: raw })).toThrow(problem);
  });
});

describe('LimitsService', () => {
  function world(over: Partial<typeof DEFAULT_LIMITS> = {}, held: Product[] = []) {
    const repo = (over2: object) => ({ tenantId: T, kind: 'repo', ...over2 });
    const targets = [repo({ private: true }), repo({ private: false }), repo({}), { ...repo({ private: true }), kind: 'image' }, { ...repo({ private: true }), tenantId: 't-other' }];
    const granted: Product[] = [];
    const service = new LimitsService({
      limits: { ...DEFAULT_LIMITS, ...over },
      targets: { list: async () => targets } as unknown as Pick<TargetRepository, 'list'>,
      accounts: { members: async () => [{}, {}] } as unknown as Pick<AccountsStore, 'members'>,
      contextFor: (t: TenantId) => tenantContext(t),
      entitlements: { list: async () => held.map((product) => ({ product })) as never, grant: async (_t: TenantId, e: { product: Product }) => { granted.push(e.product); return undefined as never; } } as never,
    });
    return { service, granted };
  }

  it('counts repositories by visibility; unknown visibility counts as private', async () => {
    const { service } = world({ privateRepos: 3, publicRepos: 1 });
    await expect(service.assertCanAdd(T, 'privateRepos', 1)).resolves.toBeUndefined();
    await expect(service.assertCanAdd(T, 'privateRepos', 2)).rejects.toMatchObject({ resource: 'privateRepos', limit: 3 });
    await expect(service.assertCanAdd(T, 'publicRepos', 1)).rejects.toBeInstanceOf(LimitError);
  });

  it('adding nothing never fails, even over a lowered limit; no limit never counts', async () => {
    await expect(world({ members: 1 }).service.assertCanAdd(T, 'members', 0)).resolves.toBeUndefined();
    await expect(world({ members: 1 }).service.assertCanAdd(T, 'members', 1)).rejects.toBeInstanceOf(LimitError);
    await expect(world().service.assertCanAdd(T, 'members', 10_000)).resolves.toBeUndefined();
    await expect(world().service.assertCanAdd(T, 'members', -1)).rejects.toBeInstanceOf(RangeError);
  });

  it('grants the products a workspace does not have yet and takes none away', async () => {
    const { service, granted } = world({ entitlements: ['detect', 'watch'] }, ['detect', 'comply']);
    await service.grantProducts(T);
    expect(granted).toEqual(['watch']);
  });
});
