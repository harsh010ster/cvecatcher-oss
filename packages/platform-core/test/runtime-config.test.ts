import { describe, expect, it } from 'vitest';
import { DeploymentConfigError, describeDeploymentConfig, parseDeploymentConfig } from '../src/runtime/config.js';

const KEY = Buffer.alloc(32, 7).toString('base64');
const worker = {
  VC_COMPONENT: 'worker', VC_TENANT_ID: 't-acme', VC_REGION: 'eu', VC_TEMPORAL_ADDRESS: 'temporal:7233', VC_TEMPORAL_NAMESPACE: 't-acme',
  DATABASE_URL: 'postgres://u:secretpw@db/vc', VC_KMS_LOCAL_MASTER_KEY: KEY, VC_ENTITLEMENTS: '[{"product":"detect"},{"product":"watch"}]',
};

describe('parseDeploymentConfig', () => {
  it('parses a minimal worker config with defaults', () => {
    const c = parseDeploymentConfig(worker);
    expect(c.component).toBe('worker');
    expect(c.kms).toEqual({ mode: 'local', localMasterKey: KEY });
    expect(c.ai).toEqual({ provider: 'disabled', tokenBudget: 0 });
    expect(c.tenant.entitlements.map((e) => e.product)).toEqual(['detect', 'watch']);
    expect(c.worker.maxConcurrentActivities).toBe(20);
  });
  it('reports all problems at once', () => {
    try {
      parseDeploymentConfig({ VC_COMPONENT: 'worker', VC_REGION: 'mars', VC_KMS_LOCAL_MASTER_KEY: 'short', VC_ENTITLEMENTS: '{}' });
      throw new Error('should fail');
    } catch (e) {
      expect(e).toBeInstanceOf(DeploymentConfigError);
      const p = (e as DeploymentConfigError).problems.join('\n');
      for (const k of ['VC_REGION', 'VC_TENANT_ID', 'DATABASE_URL', 'VC_TEMPORAL_ADDRESS', 'VC_KMS_LOCAL_MASTER_KEY', 'VC_ENTITLEMENTS']) expect(p).toContain(k);
    }
  });
  it('requires provider-specific settings and forbids AI in air-gapped mode', () => {
    expect(() => parseDeploymentConfig({ ...worker, VC_AI_PROVIDER: 'vertex-eu' })).toThrow(/VC_AI_VERTEX_PROJECT_ID/);
    expect(() => parseDeploymentConfig({ ...worker, VC_AIRGAP: 'true', VC_FEED_MIRROR_DIR: '/feeds', VC_AI_PROVIDER: 'anthropic-api', ANTHROPIC_API_KEY: 'k' })).toThrow(/AIRGAP/);
  });
  it('web needs neither database nor Temporal', () => {
    expect(parseDeploymentConfig({ VC_COMPONENT: 'web', VC_TENANT_ID: 't', VC_REGION: 'us' }).kms).toEqual({ mode: 'none' });
  });
  it('describe() never contains secrets', () => {
    const s = JSON.stringify(describeDeploymentConfig(parseDeploymentConfig({ ...worker, VC_AI_PROVIDER: 'anthropic-api', ANTHROPIC_API_KEY: 'sk-ant-zzz' })));
    expect(s).not.toContain('secretpw');
    expect(s).not.toContain(KEY);
    expect(s).not.toContain('sk-ant-zzz');
  });
});
