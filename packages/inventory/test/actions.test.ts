/**
 * GitHub Actions `uses:` references as inventory. Fixtures are real lines from the golden corpus repositories
 * (grafana, immich, prometheus, containerd workflows at their pinned commits), trimmed to the `uses:` steps.
 */
import { describe, expect, it } from 'vitest';
import { T } from '@cvecatcher/contracts/fakes';
import { actionAssets, actionPurl, dockerStepAssets, classifyActionRef, discoverActionReferences, parseActionUses } from '../src/actions.js';

const SHA = '3d3c42e5aac5ba805825da76410c181273ba90b1';
const GRAFANA_CI = `name: CI
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@${SHA} # v7.0.1
      - uses: actions/github-script@ed597411d8f924073f98dfc5c65a23a2325f34cd # v8.0.0
      - name: token
        uses: grafana/shared-workflows/actions/create-github-app-token@46f48da11e78ebdba7a8747ae456b11062fac83e # create-github-app-token/v0.3.1
      - uses: ./.github/actions/setup-node
      - uses: actions/setup-go@v5
      - uses: "actions/cache@v4.2.0"
      - uses: docker://alpine:3.18
      - uses: some-org/some-action@main
      - uses: other/thing@\${{ inputs.ref }}
      - uses: actions/upload-artifact@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: |
          echo "uses: not/a-step@v1"
  reuse:
    uses: octo-org/shared/.github/workflows/build.yml@v2.1.0
`;

describe('classifyActionRef', () => {
  it('SHA pin with a version comment is that version, exact', () => {
    expect(classifyActionRef(SHA, '# v7.0.1')).toEqual({ refKind: 'sha', version: 'v7.0.1', versionStatus: 'exact' });
    expect(classifyActionRef(SHA, '# tag=v4.1.7')).toEqual({ refKind: 'sha', version: 'v4.1.7', versionStatus: 'exact' });
  });
  it('SHA pin with a major-only comment is a moving line (range); without a comment it is unresolved', () => {
    expect(classifyActionRef(SHA, '# v4').versionStatus).toBe('range');
    expect(classifyActionRef(SHA)).toEqual({ refKind: 'sha', versionStatus: 'unresolved' });
  });
  it('monorepo tag comments (create-github-app-token/v0.3.1) are not guessed', () => {
    expect(classifyActionRef(SHA, '# create-github-app-token/v0.3.1').versionStatus).toBe('unresolved');
  });
  it('full tag exact, moving tag range, branch and expression unresolved', () => {
    expect(classifyActionRef('v4.2.0')).toEqual({ refKind: 'tag', version: 'v4.2.0', versionStatus: 'exact' });
    expect(classifyActionRef('v5')).toEqual({ refKind: 'moving-tag', version: 'v5', versionStatus: 'range' });
    expect(classifyActionRef('v5.1').versionStatus).toBe('range');
    expect(classifyActionRef('main')).toEqual({ refKind: 'branch', versionStatus: 'unresolved' });
    expect(classifyActionRef('release/v1').refKind).toBe('branch');
    expect(classifyActionRef('${{ inputs.ref }}').refKind).toBe('expression');
  });
});

describe('parseActionUses', () => {
  const r = parseActionUses('.github/workflows/ci.yml', GRAFANA_CI);

  it('reads every remote action and reusable workflow, not local actions or run scripts', () => {
    expect(r.references.map((x) => `${x.owner}/${x.repo}${x.subpath ? `/${x.subpath}` : ''}@${x.ref}`)).toEqual([
      `actions/checkout@${SHA}`,
      'actions/github-script@ed597411d8f924073f98dfc5c65a23a2325f34cd',
      'grafana/shared-workflows/actions/create-github-app-token@46f48da11e78ebdba7a8747ae456b11062fac83e',
      'actions/setup-go@v5',
      'actions/cache@v4.2.0',
      'some-org/some-action@main',
      'other/thing@${{ inputs.ref }}',
      'actions/upload-artifact@11bd71901bbe5b1630ceea73d27597364c9af683',
      'octo-org/shared/.github/workflows/build.yml@v2.1.0',
    ]);
  });

  it('records line, version and status of each', () => {
    const checkout = r.references[0]!;
    expect(checkout).toMatchObject({ line: 7, version: 'v7.0.1', versionStatus: 'exact', refKind: 'sha', reusableWorkflow: false });
    expect(r.references.find((x) => x.repo === 'cache')).toMatchObject({ version: 'v4.2.0', versionStatus: 'exact' });
    expect(r.references.find((x) => x.repo === 'upload-artifact')).toMatchObject({ versionStatus: 'unresolved' });
    expect(r.references.find((x) => x.repo === 'shared')).toMatchObject({ reusableWorkflow: true, version: 'v2.1.0' });
  });

  it('docker:// references go to the image inventory', () => {
    expect(r.dockerImages).toEqual([{ path: '.github/workflows/ci.yml', line: 14, image: 'alpine:3.18' }]);
  });

  it('rejects look-alikes: no ref, bad names, comments', () => {
    const x = parseActionUses('a.yml', '  - uses: actions/checkout\n  # uses: a/b@v1\n  - uses: a b/c@v1\n');
    expect(x.references).toEqual([]);
  });
});

describe('discoverActionReferences', () => {
  it('reads workflows and composite actions, skips YAML that only shares a name', () => {
    const d = discoverActionReferences([
      { path: '.github/workflows/ci.yml', content: '    steps:\n      - uses: actions/checkout@v4\n' },
      { path: '.github/actions/setup/action.yml', content: 'name: setup\nruns:\n  using: composite\n  steps:\n    - uses: actions/setup-node@v4.0.2\n' },
      { path: 'docs/action.yaml', content: 'title: not an action\nsteps:\n  - uses: x/y@v1\n' },
      { path: 'ci/workflows/ci.yml', content: '  - uses: actions/checkout@v4\n' }, // not a workflow directory
      { path: '.gitea/workflows/build.yaml', content: '  - uses: actions/checkout@v3.6.0\n' },
    ]);
    expect(d.files).toEqual(['.gitea/workflows/build.yaml', '.github/actions/setup/action.yml', '.github/workflows/ci.yml']);
    expect(d.references.map((x) => `${x.path}:${x.repo}@${x.ref}`)).toEqual([
      '.gitea/workflows/build.yaml:checkout@v3.6.0', '.github/actions/setup/action.yml:setup-node@v4.0.2', '.github/workflows/ci.yml:checkout@v4',
    ]);
  });
});

describe('actionAssets', () => {
  it('one asset per file and ref, purl pkg:github, scope build, deterministic', () => {
    const d = discoverActionReferences([{ path: '.github/workflows/ci.yml', content: GRAFANA_CI }]);
    const a = actionAssets(d, { tenantId: T, targetId: 't1' });
    expect(a).toHaveLength(9);
    const checkout = a.find((x) => x.name === 'actions/checkout')!;
    expect(checkout).toMatchObject({ purl: `pkg:github/actions/checkout@${SHA}`, version: 'v7.0.1', versionStatus: 'exact', location: { manifestPath: '.github/workflows/ci.yml', direct: true, scope: 'build' } });
    expect(checkout.ecosystem).toBeUndefined();
    expect(actionPurl({ owner: 'github', repo: 'codeql-action', ref: 'v3', subpath: 'init' })).toBe('pkg:github/github/codeql-action@v3#init');
    expect(actionAssets(discoverActionReferences([{ path: '.github/workflows/ci.yml', content: GRAFANA_CI }]), { tenantId: T, targetId: 't1' })).toEqual(a);
  });
});

describe('dockerStepAssets (prometheus prombench.yml)', () => {
  it('docker:// step images are oci assets on the workflow; a moving tag is unresolved', () => {
    const d = discoverActionReferences([{ path: '.github/workflows/prombench.yml', content: '      - uses: docker://prominfra/prombench:master\n      - uses: docker://alpine:3.18\n' }]);
    const a = dockerStepAssets(d, { tenantId: T, targetId: 't' });
    expect(a.map((x) => `${x.name}:${x.version}:${x.versionStatus}`).sort()).toEqual(['alpine:3.18:exact', 'prominfra/prombench:master:unresolved']);
    expect(a.every((x) => x.ecosystem === 'oci' && x.location.manifestPath === '.github/workflows/prombench.yml')).toBe(true);
  });
});
