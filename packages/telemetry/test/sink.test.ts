import { describe, expect, it } from 'vitest';
import { RecordingLogger } from '@cvecatcher/contracts/fakes';
import type { ProductEvent } from '@cvecatcher/contracts';
import { BufferedEventSink, InMemoryTelemetryStore } from '../src/index.js';
import { NOW, ev } from './helpers.js';

function world(over: Partial<ConstructorParameters<typeof BufferedEventSink>[0]> = {}) {
  const store = new InMemoryTelemetryStore();
  const logger = new RecordingLogger();
  const sink = new BufferedEventSink({ store, logger, flushIntervalMs: 0, ...over });
  return { store, logger, sink };
}

describe('BufferedEventSink', () => {
  it('queues without touching the store, then writes on flush', async () => {
    const { store, sink } = world();
    await sink.record(ev('repo_added', 't-a', NOW));
    expect(store.events).toHaveLength(0);
    await sink.flush();
    expect(store.events).toHaveLength(1);
    expect(sink.stats).toMatchObject({ recorded: 1, written: 1 });
  });

  it('flushes on its own when the batch is full', async () => {
    const { store, sink } = world({ batchSize: 2 });
    await sink.record(ev('repo_added', 't-a', NOW));
    await sink.record(ev('repo_added', 't-a', NOW));
    await sink.flush();
    expect(store.events).toHaveLength(2);
  });

  it('drops invalid events with a log line naming the rule, never the value', async () => {
    const { store, sink, logger } = world();
    await sink.record({ ...ev('repo_added', 't-a', NOW), props: { ecosystem: 'jane@example.com' } });
    await sink.record({ name: 'nope', tenantId: 't-a', at: NOW } as unknown as ProductEvent);
    await sink.flush();
    expect(store.events).toHaveLength(0);
    expect(sink.stats.invalid).toBe(2);
    expect(JSON.stringify(logger.lines)).not.toContain('jane');
    expect(logger.lines[0]).toMatchObject({ level: 'warn', msg: 'product event rejected', fields: { event: 'repo_added', rule: 'value not in enumeration', key: 'ecosystem' } });
  });

  it('never throws when the store fails: logs and drops the batch', async () => {
    const { store, sink, logger } = world();
    store.failInserts = true;
    await expect(sink.record(ev('repo_added', 't-a', NOW))).resolves.toBeUndefined();
    await expect(sink.flush()).resolves.toBeUndefined();
    expect(sink.stats.failed).toBe(1);
    expect(logger.lines.some((l) => l.level === 'error' && l.fields.error === 'Error')).toBe(true);
    store.failInserts = false;
    await sink.record(ev('repo_added', 't-a', NOW));
    await sink.flush();
    expect(store.events).toHaveLength(1);
  });

  it('drops events of workspaces that opted out (cached, refreshable)', async () => {
    const { store, sink } = world();
    await store.setOptOut('t-a', true);
    await sink.record(ev('repo_added', 't-a', NOW));
    await sink.record(ev('repo_added', 't-b', NOW));
    await sink.flush();
    expect(store.events.map((e) => e.tenantId)).toEqual(['t-b']);
    expect(sink.stats.optedOut).toBe(1);
    await store.setOptOut('t-a', false);
    sink.forgetOptOut('t-a');
    await sink.record(ev('repo_added', 't-a', NOW));
    await sink.flush();
    expect(store.events.map((e) => e.tenantId)).toEqual(['t-b', 't-a']);
  });

  it('bounds the buffer while the store is slow and counts what it drops', async () => {
    const { store, sink } = world({ batchSize: 2, maxBuffer: 4 });
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    const insert = store.insertEvents.bind(store);
    store.insertEvents = async (e) => { await gate; return insert(e); };
    for (let i = 0; i < 10; i++) await sink.record(ev('repo_added', 't-a', NOW));
    expect(sink.stats.overflow).toBe(4);
    release();
    await sink.close();
    expect(store.events).toHaveLength(6);
  });

  it('records nothing when disabled', async () => {
    const { store, sink } = world({ enabled: false });
    await sink.record(ev('repo_added', 't-a', NOW));
    await sink.flush();
    expect(store.events).toHaveLength(0);
  });
});
