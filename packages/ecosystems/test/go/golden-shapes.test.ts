/**
 * The go.mod shapes of the golden cases (apps/cli/test/golden/{prometheus,grafana}), each pinned in isolation.
 * The excerpts keep the upstream module paths and versions so a regression points at the real-world line it breaks.
 */
import { describe, expect, it } from 'vitest';
import type { ManifestDeclaration } from '@cvecatcher/contracts';
import { goModLines, GO_STDLIB, isToolOnlyModule, parseGoMod } from '../../src/go/index.js';

const byName = (ds: ManifestDeclaration[]) => new Map(ds.map((d) => [d.name, d]));

// grafana ec29813 go.mod (excerpt): workspace modules at v0.0.0 with local replaces, owner comments on require lines,
// fork replaces to a different module, a same-module version replace and an exclude.
const GRAFANA_ROOT = `module github.com/grafana/grafana

go 1.27.4

replace (
	github.com/grafana/grafana/apps/advisor => ./apps/advisor
	github.com/grafana/grafana/pkg/apimachinery => ./pkg/apimachinery
)

require (
	github.com/grafana/grafana/apps/advisor v0.0.0 // @grafana/grafana-catalog
	github.com/grafana/grafana/pkg/apimachinery v0.0.0 // @grafana/grafana-app-platform-squad
	github.com/grafana/tempo v1.5.1-0.20260427112133-525d1bab07e0 // @grafana/data-sources-plugins
	github.com/prometheus/alertmanager v0.33.0 // @grafana/alerting-backend
	github.com/dolthub/go-mysql-server v0.20.1 // @grafana/grafana-datasources-core-services
	github.com/coreos/go-systemd/v22 v22.5.0 // indirect; @grafana/grafana-backend-group
	github.com/aws/aws-sdk-go v1.55.8 // indirect
	k8s.io/client-go v0.34.2 // @grafana/grafana-app-platform-squad
)

replace (
	github.com/coreos/go-systemd/v22 => github.com/coreos/go-systemd/v22 v22.6.0
	github.com/dolthub/go-mysql-server => github.com/grafana/go-mysql-server v0.20.2-grafana-4
	github.com/prometheus/alertmanager => github.com/grafana/prometheus-alertmanager v0.25.1-0.20261120195026-a99cad413f34
)

exclude k8s.io/client-go v12.0.0+incompatible
`;

describe('golden grafana: root go.mod', () => {
  const decls = byName(parseGoMod('go.mod', GRAFANA_ROOT));

  it('lists workspace modules (v0.0.0 => ./dir) without a resolved version: never matched', () => {
    for (const m of ['github.com/grafana/grafana/apps/advisor', 'github.com/grafana/grafana/pkg/apimachinery']) {
      expect(decls.get(m)).toMatchObject({ constraint: 'v0.0.0', direct: true });
      expect(decls.get(m)!.resolved).toBeUndefined();
    }
  });

  it('reports fork replaces under the replacement module (what is compiled), keeping the required version as constraint', () => {
    expect(decls.has('github.com/prometheus/alertmanager')).toBe(false);
    expect(decls.get('github.com/grafana/prometheus-alertmanager')).toMatchObject({
      constraint: 'v0.33.0', resolved: 'v0.25.1-0.20261120195026-a99cad413f34', direct: true,
    });
    expect(decls.get('github.com/grafana/go-mysql-server')).toMatchObject({ constraint: 'v0.20.1', resolved: 'v0.20.2-grafana-4' });
  });

  it('applies a same-module version replace and reads "indirect; @team" comments as indirect', () => {
    expect(decls.get('github.com/coreos/go-systemd/v22')).toMatchObject({ constraint: 'v22.5.0', resolved: 'v22.6.0', direct: false });
    expect(decls.get('github.com/aws/aws-sdk-go')).toMatchObject({ resolved: 'v1.55.8', direct: false });
  });

  it('keeps a pseudo-version as the resolved version (matching compares it; tempo is a known false positive, see NOTES)', () => {
    expect(decls.get('github.com/grafana/tempo')?.resolved).toBe('v1.5.1-0.20260427112133-525d1bab07e0');
  });

  it('ignores exclude lines (go.mod already lists the MVS result) and lists stdlib as a minimum only', () => {
    expect(decls.get('k8s.io/client-go')?.resolved).toBe('v0.34.2');
    expect(decls.get(GO_STDLIB)).toEqual({ name: GO_STDLIB, constraint: '>=v1.27.4', direct: false, manifestPath: 'go.mod' });
  });

  it('is independent of directive order (replace before or after require) and sorted by name', () => {
    const swapped = GRAFANA_ROOT.replace(/replace \(\n\tgithub.com\/grafana\/grafana\/apps[\s\S]*?\n\)\n/, '') +
      '\nreplace (\n\tgithub.com/grafana/grafana/pkg/apimachinery => ./pkg/apimachinery\n\tgithub.com/grafana/grafana/apps/advisor => ./apps/advisor\n)\n';
    expect(parseGoMod('go.mod', swapped)).toEqual(parseGoMod('go.mod', GRAFANA_ROOT));
    const names = parseGoMod('go.mod', GRAFANA_ROOT).map((d) => d.name);
    expect(names).toEqual([...names].sort());
  });
});

describe('golden grafana and prometheus: a member module that requires the repo itself', () => {
  // grafana apps/iam/go.mod and prometheus documentation/examples/remote_storage/go.mod.
  const MEMBER = `module github.com/grafana/grafana/apps/iam

go 1.27.4

replace (
	github.com/grafana/grafana => ../..
	github.com/grafana/grafana/apps/advisor => ../advisor
)

require (
	github.com/grafana/grafana v0.0.0-00010101000000-000000000000 // @grafana/identity-access-team
	github.com/grafana/grafana/apps/advisor v0.0.0 // indirect
	github.com/aws/aws-sdk-go v1.55.8 // indirect
)
`;
  it('never resolves the zero pseudo-version self-replace (dogfood grafana: 150 false positives incl. 3 KEV)', () => {
    const d = byName(parseGoMod('apps/iam/go.mod', MEMBER));
    expect(d.get('github.com/grafana/grafana')).toMatchObject({ constraint: 'v0.0.0-00010101000000-000000000000', direct: true });
    expect(d.get('github.com/grafana/grafana')!.resolved).toBeUndefined();
    expect(d.get('github.com/grafana/grafana/apps/advisor')!.resolved).toBeUndefined();
    expect(d.get('github.com/aws/aws-sdk-go')!.resolved).toBe('v1.55.8');
  });

  it('a version-specific replace applies only to the required version', () => {
    const text = 'module x\n\ngo 1.26\n\nrequire example.com/a v1.2.0\n\nreplace example.com/a v1.1.0 => example.com/a v1.9.9\n';
    expect(byName(parseGoMod('go.mod', text)).get('example.com/a')?.resolved).toBe('v1.2.0');
    expect(byName(parseGoMod('go.mod', text.replace('v1.1.0 =>', 'v1.2.0 =>'))).get('example.com/a')?.resolved).toBe('v1.9.9');
  });
});

describe('golden grafana: tool-only modules (.citools/src/*/go.mod) are development scope', () => {
  // grafana .citools/src/govulncheck/go.mod (excerpt): Go writes the tool's own module as indirect too.
  const TOOLS = `module govulncheck

go 1.27.4

tool golang.org/x/vuln/cmd/govulncheck

require (
	github.com/google/go-cmp v0.7.0 // indirect
	golang.org/x/mod v0.31.0 // indirect
	golang.org/x/vuln v1.1.4 // indirect
)
`;
  it('marks every declaration, stdlib included, as development', () => {
    const ds = parseGoMod('.citools/src/govulncheck/go.mod', TOOLS);
    expect(ds.map((d) => d.name)).toEqual(['github.com/google/go-cmp', 'golang.org/x/mod', 'golang.org/x/vuln', GO_STDLIB]);
    expect(ds.every((d) => d.scope === 'development')).toBe(true);
    expect(isToolOnlyModule(goModLines(TOOLS))).toBe(true);
  });

  it('keeps the default scope for a program that also declares tools (its graph mixes both)', () => {
    const program = TOOLS.replace('github.com/google/go-cmp v0.7.0 // indirect', 'github.com/google/go-cmp v0.7.0');
    expect(parseGoMod('go.mod', program).every((d) => d.scope === undefined)).toBe(true);
    expect(parseGoMod('go.mod', TOOLS.replace(/^tool .*$/m, '')).every((d) => d.scope === undefined)).toBe(true);
  });

  it('a tool block with no requirement at all yields only the stdlib minimum, as development', () => {
    const ds = parseGoMod('tools/go.mod', 'module t\n\ngo 1.26.10\n\ntool (\n\tgolang.org/x/tools/cmd/stringer\n)\n');
    expect(ds).toEqual([{ name: GO_STDLIB, constraint: '>=v1.26.10', direct: false, manifestPath: 'tools/go.mod', scope: 'development' }]);
  });
});
