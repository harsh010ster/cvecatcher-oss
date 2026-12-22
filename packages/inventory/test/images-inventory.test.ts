/**
 * Dockerfile / compose base images as inventory, with end-of-life flags. Fixtures are real FROM lines from the
 * golden corpus repositories (containerd contrib/Dockerfile.test: ARG-based image and tag, multi-stage; superset,
 * metabase and paperless-ngx style node/python images).
 */
import { afterAll, describe, expect, it } from 'vitest';
import { T } from '@cvecatcher/contracts/fakes';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { collectBaseImageFiles, discoverBaseImages, endOfLifeGapLines, endOfLifeImages, imageAssets, imageTargetsOf, isImageInventoryFile, IMAGE_EOL } from '../src/images.js';

const CONTAINERD = `# syntax=docker/dockerfile:1
ARG GOLANG_VERSION=1.27.4
ARG GOLANG_IMAGE=golang

FROM \${GOLANG_IMAGE}:\${GOLANG_VERSION} AS golang

FROM golang AS runc
ARG RUNC_VERSION
RUN echo build

FROM golang AS build-env
FROM build-env AS integration
`;
const LEGACY = `FROM python:3.7 as build-python
RUN pip install -r requirements.txt
FROM node:10 as build-nodejs
FROM python:3.7-slim
COPY --from=build-python /x /x
`;
const UNRESOLVED = 'ARG BASE\nFROM ${BASE}\n';
const COMPOSE = `services:
  db:
    image: postgres:13
  cache:
    image: "\${REDIS_IMAGE:-redis:7.2}"
  app:
    build: .
`;

describe('discoverBaseImages', () => {
  it('reads Dockerfiles and compose files only', () => {
    expect(isImageInventoryFile('Dockerfile')).toBe(true);
    expect(isImageInventoryFile('contrib/Dockerfile.test')).toBe(true);
    expect(isImageInventoryFile('deploy/docker-compose.prod.yml')).toBe(true);
    expect(isImageInventoryFile('k8s/deployment.yaml')).toBe(false);
    expect(isImageInventoryFile('docs/Dockerfile.md')).toBe(false); // documentation about a Dockerfile
  });

  it('multi-stage with ARG-based image and tag: one image, stage references are not images', () => {
    const d = discoverBaseImages([{ path: 'contrib/Dockerfile.test', content: CONTAINERD }]);
    expect(d.references.map((r) => `${r.name}:${r.tag}`)).toEqual(['golang:1.27.4']);
    const a = imageAssets(d, { tenantId: T, targetId: 't' });
    expect(a).toHaveLength(1);
    expect(a[0]).toMatchObject({ ecosystem: 'oci', name: 'golang', version: '1.27.4', versionStatus: 'exact', location: { manifestPath: 'contrib/Dockerfile.test' } });
  });

  it('compose images, with ${VAR:-default}', () => {
    const d = discoverBaseImages([{ path: 'docker-compose.yml', content: COMPOSE }]);
    expect(d.references.map((r) => `${r.name}:${r.tag}`).sort()).toEqual(['postgres:13', 'redis:7.2']);
    expect(imageTargetsOf(d)).toEqual(['docker.io/library/postgres:13', 'docker.io/library/redis:7.2']);
  });

  it('FROM ${BASE} without a default yields no asset (the census keeps naming the file)', () => {
    const d = discoverBaseImages([{ path: 'Dockerfile', content: UNRESOLVED }]);
    expect(imageAssets(d, { tenantId: T, targetId: 't' }).filter((x) => x.versionStatus === 'exact')).toEqual([]);
  });

  it('a builder stage is build scope', () => {
    const d = discoverBaseImages([{ path: 'Dockerfile', content: LEGACY }]);
    const a = imageAssets(d, { tenantId: T, targetId: 't' });
    expect(a.find((x) => x.name === 'node')!.location.scope).toBeUndefined(); // "build-nodejs" is not a builder name
    expect(a.map((x) => `${x.name}:${x.version}`).sort()).toEqual(['node:10', 'python:3.7', 'python:3.7-slim']);
  });
});

describe('end of life', () => {
  const d = discoverBaseImages([{ path: 'Dockerfile', content: LEGACY }, { path: 'docker-compose.yml', content: COMPOSE }, { path: 'contrib/Dockerfile.test', content: CONTAINERD }]);

  it('flags node:10, python:3.7(-slim), postgres:13 on 2026-11-30; not golang 1.27 or redis', () => {
    const eol = endOfLifeImages(d, '2026-11-30T00:00:00.000Z');
    expect(eol.map((e) => `${e.image} ${e.eol}`)).toEqual(['node:10 2021-04-30', 'postgres:13 2025-11-13', 'python:3.7 2023-06-27', 'python:3.7-slim 2023-06-27']);
  });

  it('is dated: before the end-of-life date the same tag is not flagged', () => {
    expect(endOfLifeImages(d, '2025-01-01').map((e) => e.image)).toEqual(['node:10', 'python:3.7', 'python:3.7-slim']);
  });

  it('longest cycle wins and look-alike tags are not matched (python:3.10 is not 3.1, node:100 is not 10)', () => {
    const x = discoverBaseImages([{ path: 'Dockerfile', content: 'FROM python:3.10-slim\nFROM node:100\nFROM mongo:4.4.29\nFROM myorg/node:10\n' }]);
    expect(endOfLifeImages(x, '2026-11-30').map((e) => `${e.image} ${e.cycle}`)).toEqual(['mongo:4.4.29 4.4', 'python:3.10-slim 3.10']);
  });

  it('gap lines name the file, the line and the end date, one per image', () => {
    const lines = endOfLifeGapLines(endOfLifeImages(d, '2026-11-30'));
    expect(lines).toContain('Dockerfile: base image node:10 is end of life (Node.js 10, security support ended 2021-04-30); its packages get no fixes');
    expect(lines).toHaveLength(4);
  });

  it('the table has ISO dates and no duplicate cycles per image', () => {
    const seen = new Set<string>();
    for (const e of IMAGE_EOL) {
      expect(e.eol).toMatch(/^\d{4}-\d{2}-\d{2}$/);
      for (const i of e.images) { expect(seen.has(`${i}:${e.cycle}`)).toBe(false); seen.add(`${i}:${e.cycle}`); }
    }
  });
});

describe('real-world compose shapes (superset, grafana devenv)', () => {
  it('scalar anchors: `image: *superset-image` resolves to the anchored reference', () => {
    const c = 'x-superset-image: &superset-image apache/superset:${TAG:-4.1.1}\nservices:\n  redis:\n    image: redis:7\n  app:\n    image: *superset-image\n';
    const d = discoverBaseImages([{ path: 'docker-compose-image-tag.yml', content: c }]);
    expect(d.references.map((r) => `${r.name}:${r.tag}`).sort()).toEqual(['apache/superset:4.1.1', 'redis:7']);
    expect(d.problems).toEqual([]);
  });

  it('compose file format v1 / fragments: services at the top level', () => {
    const d = discoverBaseImages([{ path: 'devenv/docker/blocks/redis/docker-compose.yaml', content: '  redis:\n    image: redis:7.4.1\n    ports:\n      - "6379:6379"\n' }]);
    expect(d.references.map((r) => `${r.name}:${r.tag}`)).toEqual(['redis:7.4.1']);
  });

  it('a YAML file that is not compose is not read as compose', () => {
    expect(isImageInventoryFile('config/composer.yml')).toBe(false);
    expect(isImageInventoryFile('docker-compose-image-tag.yml')).toBe(true);
  });

  const dirs: string[] = [];
  afterAll(async () => { await Promise.all(dirs.map((x) => rm(x, { recursive: true, force: true }))); });
  it('collects Dockerfiles under build/ (the census names them too), not under node_modules', async () => {
    const root = await mkdtemp(join(tmpdir(), 'vc-img-'));
    dirs.push(root);
    for (const p of ['devenv/blocks/mssql/build/Dockerfile', 'node_modules/x/Dockerfile', 'docs/Dockerfile.md']) {
      await mkdir(dirname(join(root, p)), { recursive: true });
      await writeFile(join(root, p), 'FROM mcr.microsoft.com/mssql/server:2019-latest\n');
    }
    expect(collectBaseImageFiles(root).map((f) => f.path)).toEqual(['devenv/blocks/mssql/build/Dockerfile']);
  });
});
