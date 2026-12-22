import { describe, expect, it } from 'vitest';
import { RecordingMeter } from '@cvecatcher/contracts/fakes';
import type { AiCallLog, AiCallRecord, Meter } from '@cvecatcher/contracts';
import { RecordedHttpClient } from '../../src/runtime/http.js';
import {
  currentUsageScope,
  hostClass,
  MeteredAiCallLog,
  MeteredHttpClient,
  meteringActivityInterceptors,
  meteringWorkflowClientInterceptor,
  modelFamily,
  recordCheckoutBytes,
  runWithUsageScope,
  tenantFromArgs,
} from '../../src/metering/index.js';
import { InMemoryRegistryCacheStore, PersistentRegistryCache } from '../../src/registry-cache/index.js';
import { MutableClock } from '../registry-cache/helpers.js';

const throwingMeter: Meter = { record: () => { throw new Error('meter down'); }, flush: async () => {} };

/** Fake activity context: what the SDK passes to ActivityInterceptorsFactory. */
const activityCtx = (activityType: string) => ({ info: { activityType } });

describe('meteringActivityInterceptors', () => {
  const productOf = (name: string) => (name === 'checkPackageFixes' ? 'watch' : name === 'triageFinding' ? 'detect' : 'platform') as 'watch' | 'detect' | 'platform';

  it('counts the execution and its wall time per activity name, tenant from the first argument', async () => {
    const meter = new RecordingMeter();
    let t = 1000;
    const factory = meteringActivityInterceptors(meter, { productOf, nowMs: () => t });
    const { inbound } = factory(activityCtx('checkPackageFixes'));
    const out = await inbound.execute({ args: ['t-acme', { ecosystem: 'npm', name: 'lodash' }], headers: {} }, async () => {
      t += 250;
      expect(currentUsageScope()).toEqual({ tenantId: 't-acme', product: 'watch' });
      return 'done';
    });
    expect(out).toBe('done');
    expect(meter.records).toEqual([
      { tenantId: 't-acme', product: 'watch', kind: 'temporal_action', label: 'checkPackageFixes', amount: 1 },
      { tenantId: 't-acme', product: 'watch', kind: 'cpu_ms', label: 'checkPackageFixes', amount: 250 },
    ]);
    // No package names anywhere.
    expect(JSON.stringify(meter.records)).not.toContain('lodash');
  });

  it('reads tenantId from an object argument, falls back to "platform", and records failures too', async () => {
    const meter = new RecordingMeter();
    const factory = meteringActivityInterceptors(meter, { productOf });
    await factory(activityCtx('triageFinding')).inbound.execute({ args: [{ tenantId: 't-other', findingId: 'f1' }] }, async () => 1);
    await expect(factory(activityCtx('syncFeeds')).inbound.execute({ args: [] }, async () => { throw new Error('feed down'); })).rejects.toThrow('feed down');
    expect(meter.total({ tenantId: 't-other', product: 'detect', kind: 'temporal_action' })).toBe(1);
    expect(meter.total({ tenantId: 'platform', product: 'platform', kind: 'temporal_action', label: 'syncFeeds' })).toBe(1);
    expect(tenantFromArgs(['https://evil.example/x'])).toBe('platform');
    expect(tenantFromArgs([{ tenantId: 42 }])).toBe('platform');
  });

  it('never throws into the activity when the meter fails', async () => {
    const { inbound } = meteringActivityInterceptors(throwingMeter)(activityCtx('scan'));
    await expect(inbound.execute({ args: ['t-acme'] }, async () => 'ok')).resolves.toBe('ok');
  });
});

describe('meteringWorkflowClientInterceptor', () => {
  it('counts workflow starts and signals per tenant', async () => {
    const meter = new RecordingMeter();
    const i = meteringWorkflowClientInterceptor(meter, { productOf: (w) => (w === 'packageWatchWorkflow' ? 'watch' : 'platform') });
    await i.startWithDetails({ workflowType: 'packageWatchWorkflow', options: { args: [{ tenantId: 't-acme' }] } }, async () => ({ runId: 'r' }));
    await runWithUsageScope({ tenantId: 't-acme', product: 'watch' }, () => i.signal({ signalName: 'packagesReleased' }, async () => undefined));
    await i.signalWithStart({ workflowType: 'packageWatchWorkflow', signalName: 'packagesReleased', options: { args: ['t-other'] } }, async () => 'id');
    expect(meter.records).toEqual([
      { tenantId: 't-acme', product: 'watch', kind: 'temporal_action', label: 'packageWatchWorkflow', amount: 1 },
      { tenantId: 't-acme', product: 'watch', kind: 'temporal_action', label: 'signal.packagesReleased', amount: 1 },
      { tenantId: 't-other', product: 'watch', kind: 'temporal_action', label: 'packageWatchWorkflow', amount: 1 },
      { tenantId: 't-other', product: 'watch', kind: 'temporal_action', label: 'signal.packagesReleased', amount: 1 },
    ]);
  });
});

describe('MeteredHttpClient', () => {
  const npm = 'https://registry.npmjs.org/lodash';
  const gh = 'https://api.github.com/repos/acme/payments/pulls?state=open';

  it('records requests and bytes per host class for the current scope; never URLs or paths', async () => {
    const meter = new RecordingMeter();
    const http = new MeteredHttpClient(new RecordedHttpClient({ [`GET ${npm}`]: { body: 'abcdef' }, [`GET ${gh}`]: { body: '[]' } }), meter);
    await runWithUsageScope({ tenantId: 't-acme', product: 'watch' }, async () => {
      await http.request({ method: 'GET', url: npm });
      await http.request({ method: 'GET', url: gh });
    });
    await expect(http.request({ method: 'GET', url: 'https://nope.example/x' })).rejects.toThrow();
    expect(meter.records).toEqual([
      { tenantId: 't-acme', product: 'watch', kind: 'http_request', label: 'registry.npm', amount: 1 },
      { tenantId: 't-acme', product: 'watch', kind: 'bytes_fetched', label: 'registry.npm', amount: 6 },
      { tenantId: 't-acme', product: 'watch', kind: 'http_request', label: 'github.api', amount: 1 },
      { tenantId: 't-acme', product: 'watch', kind: 'bytes_fetched', label: 'github.api', amount: 2 },
      { tenantId: 'platform', product: 'platform', kind: 'http_request', label: 'other', amount: 1 },
    ]);
    expect(JSON.stringify(meter.records)).not.toMatch(/lodash|acme\/payments|nope/);
  });

  it('outside the shared cache: cache hits count as "<class>.cached" without bytes', async () => {
    const meter = new RecordingMeter();
    const cache = new PersistentRegistryCache(new RecordedHttpClient({ [`GET ${npm}`]: { body: 'abcdef' } }), { store: new InMemoryRegistryCacheStore(), clock: new MutableClock() });
    const http = new MeteredHttpClient(cache, meter, { scope: { tenantId: 't-acme', product: 'detect' } });
    await http.request({ method: 'GET', url: npm });
    await http.request({ method: 'GET', url: npm });
    expect(meter.total({ label: 'registry.npm', kind: 'http_request' })).toBe(1);
    expect(meter.total({ label: 'registry.npm.cached', kind: 'http_request' })).toBe(1);
    expect(meter.total({ kind: 'bytes_fetched' })).toBe(6);
  });

  it('never throws when the meter fails', async () => {
    const http = new MeteredHttpClient(new RecordedHttpClient({ [`GET ${npm}`]: { body: 'x' } }), throwingMeter);
    await expect(http.request({ method: 'GET', url: npm })).resolves.toMatchObject({ status: 200 });
  });

  it('hostClass knows the registries and never returns path data', () => {
    expect(hostClass('https://index.crates.io/se/rd/serde')).toBe('registry.crates');
    expect(hostClass('https://proxy.golang.org/golang.org/x/text/@v/list')).toBe('registry.go');
    expect(hostClass('https://api.osv.dev/v1/query')).toBe('osv.api');
    expect(hostClass('https://ghe.acme.internal/api/v3/repos')).toBe('other');
    expect(hostClass('not a url')).toBe('invalid');
  });
});

describe('AI tokens and checkout bytes', () => {
  const call = (over: Partial<AiCallRecord> = {}): AiCallRecord => ({
    tenantId: 't-acme', purpose: 'reachability', provider: 'anthropic' as AiCallRecord['provider'], modelId: 'claude-sonnet-4-5-20250929', promptVersion: 'v1',
    promptHash: 'p', inputHash: 'i', inputTokens: 1200, outputTokens: 300, cacheHit: false, at: '2026-11-28T12:00:00Z', ...over,
  });

  it('MeteredAiCallLog meters tokens by model family and product; cache hits are free', async () => {
    const meter = new RecordingMeter();
    const inner: AiCallLog & { calls: number } = { calls: 0, async record() { this.calls++; }, async tokensUsedThisMonth() { return 42; } };
    const log = new MeteredAiCallLog(inner, meter);
    await log.record(call());
    await log.record(call({ purpose: 'patch', modelId: 'us.anthropic.claude-3-5-haiku-20241022-v1:0', inputTokens: 10, outputTokens: 5 }));
    await log.record(call({ cacheHit: true, inputTokens: 0, outputTokens: 0 }));
    expect(inner.calls).toBe(3);
    expect(meter.records).toEqual([
      { tenantId: 't-acme', product: 'detect', kind: 'ai_tokens', label: 'anthropic.claude-sonnet', amount: 1500 },
      { tenantId: 't-acme', product: 'fix', kind: 'ai_tokens', label: 'anthropic.claude-haiku', amount: 15 },
    ]);
    expect(await log.tokensUsedThisMonth('t-acme', '2026-11-28T00:00:00Z')).toBe(42);
    expect(modelFamily('openai', 'gpt-4.1-mini')).toBe('openai.gpt-mini');
  });

  it('recordCheckoutBytes attributes to the current scope with a source class label', async () => {
    const meter = new RecordingMeter();
    await runWithUsageScope({ tenantId: 't-acme', product: 'detect' }, async () => recordCheckoutBytes(meter, { bytes: 1_048_576, source: 'github' }));
    recordCheckoutBytes(meter, { bytes: 0, source: 'github' });
    recordCheckoutBytes(meter, { bytes: 10, source: 'acme/secret-repo' });
    expect(meter.records).toEqual([
      { tenantId: 't-acme', product: 'detect', kind: 'bytes_fetched', label: 'checkout.github', amount: 1_048_576 },
      { tenantId: 'platform', product: 'platform', kind: 'bytes_fetched', label: 'invalid', amount: 10 },
    ]);
  });
});
