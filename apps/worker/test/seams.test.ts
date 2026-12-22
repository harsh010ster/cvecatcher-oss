import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { describeWorkerExtraEnv, parseWorkerExtraEnv } from '../src/extra-env.js';
import { PRODUCT_MODULES } from '../src/products.js';
import { aiProvidersConfig } from '../src/registries.js';
import { config } from './helpers.js';

describe('products.ts (real product modules since Wave 2 integration)', () => {
  it('exposes the documented module shape for detect, watch and fix', () => {
    for (const m of Object.values(PRODUCT_MODULES)) {
      expect(existsSync(m.workflowsPath)).toBe(true);
      expect(typeof m.createActivities).toBe('function');
    }
  });

  it('everything reachable from each workflow bundle entry obeys the determinism import rule', () => {
    for (const [name, m] of Object.entries(PRODUCT_MODULES)) {
      const seen = new Set<string>();
      const queue = [m.workflowsPath];
      while (queue.length) {
        const file = queue.pop()!;
        if (seen.has(file)) continue;
        seen.add(file);
        const src = readFileSync(file, 'utf8');
        for (const spec of [...src.matchAll(/(?:from|import)\s*'([^']+)'/g)].map((x) => x[1]!)) {
          if (spec.startsWith('.')) {
            const resolved = join(dirname(file), spec.replace(/\.js$/, '.ts'));
            queue.push(existsSync(resolved) ? resolved : join(dirname(file), spec, 'index.ts'));
          } else {
            expect(spec === '@temporalio/workflow' || spec.startsWith('@cvecatcher/contracts'), `${name}: ${file} imports ${spec}`).toBe(true);
          }
        }
      }
      expect(seen.size, name).toBeGreaterThan(0);
    }
  });
});

describe('extra env (not yet in the Helm contract)', () => {
  it('parses optional integrations and describes them without values', () => {
    const x = parseWorkerExtraEnv({ GITHUB_APP_ID: '42', GITHUB_APP_PRIVATE_KEY: '-----BEGIN KEY-----', NVD_API_KEY: ' k ', VC_DEPENDENCY_TRACK_URL: 'https://dt' });
    expect(x).toEqual({ githubApp: { appId: '42', privateKeyPem: '-----BEGIN KEY-----' }, nvdApiKey: 'k', dependencyTrackUrl: 'https://dt' });
    const d = describeWorkerExtraEnv(x);
    expect(d).toEqual({ githubApp: true, githubToken: false, nvdApiKey: true, dependencyTrack: true, ownershipConfigRepo: false, inventoryExclude: false, transitiveResolver: false, devLocalRepos: false, devNotifyFile: false, hosted: false, hostedEmail: false });
    expect(parseWorkerExtraEnv({ VC_DEV_LOCAL_REPOS: 'acme/a=/src/a', VC_DEV_NOTIFY_FILE: '/tmp/n.jsonl', VC_INVENTORY_EXCLUDE: 'a/**, b/** ,' })).toEqual({ inventoryExclude: ['a/**', 'b/**'], devLocalRepos: { 'acme/a': '/src/a' }, devNotifyFile: '/tmp/n.jsonl' });
    expect(JSON.stringify(d)).not.toContain('BEGIN');
    expect(parseWorkerExtraEnv({ GITHUB_APP_ID: '42' })).toEqual({});
  });
});

describe('aiProvidersConfig', () => {
  it('maps the deployment AI config to the provider factory config', () => {
    expect(aiProvidersConfig(config().ai)).toEqual({});
    expect(aiProvidersConfig(config({ VC_AI_PROVIDER: 'bedrock-eu', VC_AI_BEDROCK_REGION: 'eu-west-1' }).ai)).toEqual({ bedrockEu: { awsRegion: 'eu-west-1' } });
    expect(aiProvidersConfig(config({ VC_AI_PROVIDER: 'vertex-eu', VC_AI_VERTEX_PROJECT_ID: 'p', VC_AI_VERTEX_LOCATION: 'europe-west1' }).ai)).toEqual({ vertexEu: { projectId: 'p', region: 'europe-west1' } });
    expect(aiProvidersConfig(config({ VC_AI_PROVIDER: 'anthropic-api', ANTHROPIC_API_KEY: 'k' }).ai)).toEqual({ anthropicApi: { apiKey: 'k' } });
  });
});
