import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  canonicalImageRef,
  collectImageRefFiles,
  discoverImageReferences,
  imageRefDeclarations,
  imageRefFileKind,
  imageRefPurl,
  imageTargetSeeds,
  parseImageRef,
  parseYamlDocuments,
  type DiscoveredImageReference,
  type ImageRefDiscovery,
  type RepoFile,
  type YNode,
} from '../src/image-refs.js';
import { COMPOSE, DOCKERFILE, K8S, KUBE_PROMETHEUS_STACK, NODE_EXPORTER, ODD_SCHEMAS } from './image-refs.fixtures.js';

const byRef = (d: ImageRefDiscovery, ref: string): DiscoveredImageReference => {
  const r = d.references.find((x) => x.ref === ref);
  if (!r) throw new Error(`missing ${ref}; have:\n${d.references.map((x) => x.ref).join('\n')}`);
  return r;
};
const refs = (d: ImageRefDiscovery) => d.references.map((r) => r.ref);

function toPlain(n: YNode | undefined): unknown {
  if (!n) return undefined;
  if (n.kind === 'scalar') return n.isNull ? null : n.value;
  if (n.kind === 'seq') return n.items.map(toPlain);
  return Object.fromEntries([...n.entries.values()].map((e) => [e.key, toPlain(e.value)]));
}

describe('parseYamlDocuments (minimal block YAML with lines)', () => {
  it('reads mappings, sequences, scalars, flow collections, block scalars and documents', () => {
    const docs = parseYamlDocuments(`# c
a: 1
b: "two # not a comment"
c: 'it''s'   # comment
d:
  - x
  - k: v
    k2: [1, "2"]
  -
    nested: yes
e: |
  image: not-an-image:1
  more
f: {g: h, i: j}
empty:
seq_same_indent:
- p
- q
anchor: &x !!str value
---
second: doc
`);
    expect(docs).toHaveLength(2);
    expect(toPlain(docs[0])).toEqual({
      a: '1', b: 'two # not a comment', c: "it's", d: ['x', { k: 'v', k2: ['1', '2'] }, { nested: 'yes' }], e: '', f: { g: 'h', i: 'j' },
      empty: null, seq_same_indent: ['p', 'q'], anchor: 'value',
    });
    expect(toPlain(docs[1])).toEqual({ second: 'doc' });
  });

  it('keeps 1-based line numbers and never throws on malformed input', () => {
    const [doc] = parseYamlDocuments('a:\n  b:\n    c: deep\n', 'x.yaml');
    const b = doc!.kind === 'map' ? doc!.entries.get('a')!.value : undefined;
    const c = b?.kind === 'map' ? b.entries.get('b')!.value : undefined;
    expect(c?.kind === 'map' ? c.entries.get('c')!.line : 0).toBe(3);
    expect(() => parseYamlDocuments('a: [unclosed\n  - : :\n\t\tb: {\n"x\n')).not.toThrow();
  });
});

describe('image references', () => {
  it('parses and canonicalises references', () => {
    expect(parseImageRef('busybox')).toEqual({ registry: 'docker.io', repository: 'library/busybox' });
    expect(parseImageRef('index.docker.io/bitnami/redis:7')).toEqual({ registry: 'docker.io', repository: 'bitnami/redis', tag: '7' });
    expect(parseImageRef('localhost:5000/app:1@sha256:' + 'b'.repeat(64))).toMatchObject({ registry: 'localhost:5000', repository: 'app', tag: '1' });
    for (const bad of ['', 'https://charts.example.com', '{{ .Values.x }}', 'UPPER/case', 'a b', '${X}']) expect(parseImageRef(bad)).toBeNull();
    expect(canonicalImageRef(parseImageRef('quay.io/prometheus/node-exporter:v1.13.1')!)).toBe('quay.io/prometheus/node-exporter:v1.13.1');
    expect(imageRefPurl({ registry: 'docker.io', repository: 'library/node', tag: '22-alpine' })).toBe('pkg:docker/library/node@22-alpine');
    expect(imageRefPurl({ registry: 'quay.io', repository: 'prometheus/node-exporter', tag: 'v1.13.1' })).toBe('pkg:docker/prometheus/node-exporter@v1.13.1?repository_url=quay.io');
  });

  it('classifies files', () => {
    expect(imageRefFileKind('Dockerfile')).toBe('dockerfile');
    expect(imageRefFileKind('build/api.Dockerfile')).toBe('dockerfile');
    expect(imageRefFileKind('Containerfile.dev')).toBe('dockerfile');
    expect(imageRefFileKind('docker-compose.prod.yaml')).toBe('compose');
    expect(imageRefFileKind('compose.yml')).toBe('compose');
    expect(imageRefFileKind('charts/x/Chart.yaml')).toBe('chart');
    expect(imageRefFileKind('k8s/a.yml')).toBe('yaml');
    expect(imageRefFileKind('README.md')).toBeNull();
  });
});

describe('Dockerfile FROM', () => {
  const d = discoverImageReferences([DOCKERFILE]);
  it('substitutes global ARG defaults, skips stages and scratch, keeps digests and platforms', () => {
    expect(refs(d)).toEqual([
      'docker.io/library/node:22.10.0-alpine3.20',
      `gcr.io/distroless/nodejs22-debian12@sha256:${'a'.repeat(64)}`,
    ]);
    expect(byRef(d, 'docker.io/library/node:22.10.0-alpine3.20').origins).toEqual([
      { path: 'services/api/Dockerfile', line: 4, kind: 'dockerfile-from', tagFrom: 'arg-default', stage: 'build', platform: '$BUILDPLATFORM' },
    ]);
    expect(byRef(d, `gcr.io/distroless/nodejs22-debian12@sha256:${'a'.repeat(64)}`).origins[0]).toMatchObject({ line: 8, tagFrom: 'digest', stage: 'runtime' });
    expect(d.problems).toEqual([{ path: 'services/api/Dockerfile', line: 10, reason: 'FROM ${UNSET_IMAGE}: build argument without a default' }]);
  });
  it('applies build args over defaults', () => {
    const o = discoverImageReferences([DOCKERFILE], { buildArgs: { NODE_VERSION: '22.11.0' } });
    expect(refs(o)[0]).toBe('docker.io/library/node:22.11.0-alpine3.20');
  });
});

describe('docker-compose and Kubernetes manifests', () => {
  it('reads services.*.image with ${VAR:-default}', () => {
    const d = discoverImageReferences([COMPOSE]);
    expect(refs(d)).toEqual(['docker.io/library/postgres:16.4-alpine', 'docker.io/library/redis:7.4.1']);
    expect(byRef(d, 'docker.io/library/redis:7.4.1').origins).toEqual([{ path: 'deploy/docker-compose.yml', line: 7, kind: 'compose', tagFrom: 'arg-default' }]);
    expect(d.problems).toEqual([{ path: 'deploy/docker-compose.yml', line: 11, reason: 'image ${PROXY_IMAGE}: variable without a default' }]);
    expect(refs(discoverImageReferences([COMPOSE], { composeEnv: { PROXY_IMAGE: 'nginx:1.27' } }))).toContain('docker.io/library/nginx:1.27');
  });
  it('reads containers, initContainers, CronJobs and CRD spec.image across documents', () => {
    const d = discoverImageReferences([K8S]);
    expect(refs(d)).toEqual([
      'docker.io/envoyproxy/envoy:v1.31.2',
      'docker.io/library/busybox:1.36',
      'ghcr.io/acme/api:2.3.1',
      'ghcr.io/acme/migrate:1.4.0',
      'quay.io/prometheus/prometheus:v3.16.0',
    ]);
    expect(byRef(d, 'ghcr.io/acme/migrate:1.4.0').origins).toEqual([{ path: 'k8s/app.yaml', line: 10, kind: 'k8s-manifest', tagFrom: 'literal' }]);
    expect(byRef(d, 'docker.io/library/busybox:1.36').origins[0]!.line).toBe(30);
    expect(byRef(d, 'quay.io/prometheus/prometheus:v3.16.0').origins[0]!.line).toBe(37);
  });
});

describe('Helm charts (dogfood helm-charts idioms)', () => {
  it('node-exporter: appVersion with the template "v", -distroless from ci values, helm-test busybox', () => {
    const d = discoverImageReferences(NODE_EXPORTER);
    expect(refs(d)).toEqual([
      'docker.io/library/busybox:latest',
      'quay.io/brancz/kube-rbac-proxy:v0.23.1',
      'quay.io/prometheus/node-exporter:v1.13.1',
      'quay.io/prometheus/node-exporter:v1.13.1-distroless',
    ]);
    expect(byRef(d, 'quay.io/prometheus/node-exporter:v1.13.1').origins).toEqual([{
      path: 'charts/prometheus-node-exporter/Chart.yaml', line: 6, kind: 'values-block', tagFrom: 'appVersion+v', yamlPath: 'image',
      chart: 'charts/prometheus-node-exporter', refPath: 'charts/prometheus-node-exporter/values.yaml', refLine: 4,
    }]);
    expect(byRef(d, 'quay.io/prometheus/node-exporter:v1.13.1-distroless').origins).toEqual([expect.objectContaining({
      kind: 'ci-values', tagFrom: 'appVersion+v', valuesFile: 'charts/prometheus-node-exporter/ci/distroless-values.yaml',
    })]);
    expect(byRef(d, 'docker.io/library/busybox:latest').origins).toEqual([{
      path: 'charts/prometheus-node-exporter/templates/tests/test-connection.yaml', line: 10, kind: 'template-literal', tagFrom: 'implicit-latest', chart: 'charts/prometheus-node-exporter',
    }]);
    // Disabled by default (`kubeRBACProxy.enabled: false`): reported, flagged optional.
    expect(byRef(d, 'quay.io/brancz/kube-rbac-proxy:v0.23.1').origins[0]).toMatchObject({ tagFrom: 'values', line: 22, optional: true });
    expect(d.problems).toEqual([]);
  });

  it('kube-prometheus-stack: subchart overrides, cluster-derived kubectl tag, thanosImage, missing remote subchart', () => {
    const d = discoverImageReferences([...KUBE_PROMETHEUS_STACK, ...NODE_EXPORTER]);
    expect(refs(d)).toEqual([
      'docker.io/library/busybox:latest',
      'quay.io/brancz/kube-rbac-proxy:v0.23.1',
      'quay.io/prometheus-operator/prometheus-operator:v0.95.2',
      'quay.io/prometheus/node-exporter:v1.13.1',
      'quay.io/prometheus/node-exporter:v1.13.1-distroless',
      'quay.io/prometheus/prometheus:v3.16.0-distroless',
      'quay.io/thanos/thanos:v0.42.5',
      'registry.k8s.io/kubectl',
    ]);
    // appVersion is already "v0.95.2"; the operator template adds nothing.
    expect(byRef(d, 'quay.io/prometheus-operator/prometheus-operator:v0.95.2').origins).toEqual([expect.objectContaining({
      path: 'charts/kube-prometheus-stack/Chart.yaml', line: 5, tagFrom: 'appVersion', yamlPath: 'prometheusOperator.image',
    })]);
    // The tag is the cluster's Kubernetes version: no tag is invented.
    const kubectl = byRef(d, 'registry.k8s.io/kubectl');
    expect(kubectl.tagStatus).toBe('unresolved');
    expect(kubectl.tag).toBeUndefined();
    expect(kubectl.origins[0]).toMatchObject({ kind: 'subchart', tagFrom: 'cluster', optional: true, chart: 'charts/kube-prometheus-stack/charts/crds', path: 'charts/kube-prometheus-stack/values.yaml', line: 13 });
    // No tag to edit: the origin points at the repository line.
    // The parent's `prometheus-node-exporter.image.distroless: true` reaches the in-repo subchart (same version).
    expect(byRef(d, 'quay.io/prometheus/node-exporter:v1.13.1-distroless').origins.map((o) => o.kind)).toEqual(['ci-values', 'subchart']);
    expect(byRef(d, 'docker.io/library/busybox:latest').origins.map((o) => `${o.kind}:${o.path}:${o.line}`)).toEqual([
      'subchart:charts/kube-prometheus-stack/values.yaml:9',
      'template-literal:charts/prometheus-node-exporter/templates/tests/test-connection.yaml:10',
    ]);
    expect(d.problems).toEqual([{
      path: 'charts/kube-prometheus-stack/Chart.yaml',
      reason: 'subchart grafana@14.6.1 from oci://ghcr.io/grafana-community/helm-charts is not in the repository; its images are not discovered',
    }]);
  });

  it('druid image.name, mysql repo + appVersion default, modbus date tag', () => {
    const d = discoverImageReferences(ODD_SCHEMAS);
    expect(refs(d)).toEqual([
      'docker.io/openenergyprojects/modbus_exporter:20230617_a144551',
      'gcr.io/cloud-sql-connectors/cloud-sql-proxy:2.14.0',
      'quay.io/opstree/druid-exporter:v0.11',
      'quay.io/prometheus/mysqld-exporter:v0.21.0',
    ]);
    expect(byRef(d, 'quay.io/opstree/druid-exporter:v0.11').origins[0]).toMatchObject({ path: 'charts/prometheus-druid-exporter/values.yaml', line: 3, tagFrom: 'values' });
    expect(byRef(d, 'gcr.io/cloud-sql-connectors/cloud-sql-proxy:2.14.0').origins[0]).toMatchObject({ yamlPath: 'cloudsqlproxy.image', optional: true });
    expect(byRef(d, 'quay.io/prometheus/mysqld-exporter:v0.21.0').origins[0]).toMatchObject({ path: 'charts/prometheus-mysql-exporter/Chart.yaml', line: 4, tagFrom: 'appVersion' });
  });

  it('reports an image block whose name is built by a template instead of staying silent', () => {
    const d = discoverImageReferences([
      { path: 'deploy/helm/app/Chart.yaml', content: 'apiVersion: v2\nname: app\nversion: 0.1.0\nappVersion: 0.1.0\n' },
      { path: 'deploy/helm/app/values.yaml', content: 'image:\n  registry: ghcr.io/acme\n  prefix: app-\n  tag: ""\n' },
    ]);
    expect(d.references).toEqual([]);
    expect(d.problems).toEqual([{ path: 'deploy/helm/app/values.yaml', line: 2, reason: 'image: image block without a repository; the template builds the name, so these images are not discovered' }]);
  });

  it('global.imageRegistry overrides every block registry', () => {
    const files = NODE_EXPORTER.map((f) => (f.path.endsWith('values.yaml') ? { ...f, content: f.content.replace('imageRegistry: ""', 'imageRegistry: "mirror.example.com"') } : f));
    expect(refs(discoverImageReferences(files))).toContain('mirror.example.com/prometheus/node-exporter:v1.13.1');
  });
});

describe('determinism and consumers', () => {
  const all: RepoFile[] = [DOCKERFILE, COMPOSE, K8S, ...KUBE_PROMETHEUS_STACK, ...NODE_EXPORTER, ...ODD_SCHEMAS];
  it('gives byte-identical output for any input order', () => {
    const a = JSON.stringify(discoverImageReferences(all));
    const b = JSON.stringify(discoverImageReferences([...all].reverse()));
    expect(b).toBe(a);
  });

  it('declarations: one per (file, image), no unresolved tags, ci excluded unless asked', () => {
    const d = discoverImageReferences(all);
    const decls = imageRefDeclarations(d);
    expect(decls.find((x) => x.name === 'registry.k8s.io/kubectl')).toBeUndefined();
    expect(decls.find((x) => x.name === 'node' && x.manifestPath === 'services/api/Dockerfile')).toEqual({
      name: 'node', constraint: '22.10.0-alpine3.20', resolved: '22.10.0-alpine3.20', direct: true, manifestPath: 'services/api/Dockerfile',
    });
    expect(decls.find((x) => x.name === 'quay.io/prometheus/node-exporter' && x.constraint === 'v1.13.1')?.manifestPath).toBe('charts/prometheus-node-exporter/values.yaml');
    // A subchart image is declared where the subchart names its repository.
    expect(decls.filter((x) => x.constraint === 'v1.13.1-distroless').map((x) => x.manifestPath)).toEqual(['charts/prometheus-node-exporter/values.yaml']);
    const ne = discoverImageReferences(NODE_EXPORTER);
    expect(imageRefDeclarations(ne).some((x) => x.constraint === 'v1.13.1-distroless')).toBe(false);
    expect(imageRefDeclarations(ne, { includeCi: true }).some((x) => x.constraint === 'v1.13.1-distroless')).toBe(true);
    const sorted = [...decls].sort((x, y) => (x.manifestPath < y.manifestPath ? -1 : x.manifestPath > y.manifestPath ? 1 : 0));
    expect(decls.map((x) => x.manifestPath)).toEqual(sorted.map((x) => x.manifestPath));
  });

  it('target seeds: exact refs only, Dockerfile path carried; implicit latest, optional-only and ci-only skipped by default', () => {
    const seeds = imageTargetSeeds(discoverImageReferences(all), 'acme/platform');
    const ref = seeds.map((s) => s.ref);
    expect(ref).not.toContain('registry.k8s.io/kubectl');
    expect(ref).not.toContain('docker.io/library/busybox:latest');
    expect(seeds.find((s) => s.ref === 'docker.io/library/node:22.10.0-alpine3.20')).toMatchObject({ sourceRepo: 'acme/platform', dockerfilePath: 'services/api/Dockerfile' });
    expect(ref).not.toContain('gcr.io/cloud-sql-connectors/cloud-sql-proxy:2.14.0'); // cloudsqlproxy.enabled: false
    expect(ref).toContain('quay.io/prometheus/node-exporter:v1.13.1-distroless'); // via the kube-prometheus-stack subchart
    const wide = imageTargetSeeds(discoverImageReferences(all), 'acme/platform', { includeOptional: true, includeLatest: true, includeCi: true }).map((s) => s.ref);
    expect(wide).toEqual(expect.arrayContaining(['docker.io/library/busybox:latest', 'gcr.io/cloud-sql-connectors/cloud-sql-proxy:2.14.0']));
  });

  it('collects IaC files from a checkout, skipping vendored trees and big files', () => {
    const root = mkdtempSync(join(tmpdir(), 'vc-image-refs-'));
    try {
      const put = (p: string, c: string) => { mkdirSync(dirname(join(root, p)), { recursive: true }); writeFileSync(join(root, p), c); };
      for (const f of [DOCKERFILE, K8S, ...NODE_EXPORTER]) put(f.path, f.content);
      put('node_modules/x/Dockerfile', 'FROM evil:1\n');
      put('docs/readme.md', '# not iac');
      put('big.yaml', `apiVersion: v1\nkind: Pod\n${'#'.repeat(2048)}\n`);
      const files = collectImageRefFiles(root, { maxFileBytes: 1024 });
      expect(files.map((f) => f.path)).toEqual([
        'charts/prometheus-node-exporter/Chart.yaml',
        'charts/prometheus-node-exporter/ci/distroless-values.yaml',
        'charts/prometheus-node-exporter/templates/_helpers.tpl',
        'charts/prometheus-node-exporter/templates/tests/test-connection.yaml',
        'charts/prometheus-node-exporter/values.yaml',
        'k8s/app.yaml',
        'services/api/Dockerfile',
      ]);
      expect(refs(discoverImageReferences(files))).toContain('quay.io/prometheus/node-exporter:v1.13.1');
      expect(collectImageRefFiles(root, { maxFileBytes: 1024, exclude: (p) => p.startsWith('charts/') }).map((f) => f.path)).toEqual(['k8s/app.yaml', 'services/api/Dockerfile']);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
