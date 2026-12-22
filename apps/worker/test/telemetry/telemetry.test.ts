import { describe, expect, it } from 'vitest';
import { FakeEventSink, RecordingLogger, fixedClock } from '@cvecatcher/contracts/fakes';
import { createWorkerTelemetry, ecosystemKey, scanFailureReason, scanProps } from '../../src/telemetry/index.js';

const NOW = '2026-11-30T12:00:00.000Z';
const flush = () => new Promise((r) => setImmediate(r));

describe('worker telemetry hooks', () => {
  it('maps purls and ecosystem names onto the enumeration', () => {
    expect(ecosystemKey('npm')).toBe('npm');
    expect(ecosystemKey('pkg:gem/rails@7.0.0')).toBe('rubygems');
    expect(ecosystemKey('pkg:golang/github.com/acme/secret@v1')).toBe('go');
    expect(ecosystemKey('pkg:conan/acme-internal@1.0')).toBe('other');
    expect(ecosystemKey('my-private-registry')).toBe('other');
    expect(ecosystemKey(null)).toBe('other');
  });

  it('counts components and gaps per ecosystem, nothing else', () => {
    expect(scanProps({
      components: ['pkg:npm/%40acme/secret@1.0.0', 'pkg:npm/lodash@4.17.21', { ecosystem: 'pypi' }, { purl: 'pkg:conan/x@1' }],
      coverageGaps: [{ kind: 'unread-manifest', ecosystem: undefined }, { kind: 'parse-error', ecosystem: 'npm' }],
    })).toEqual({ 'components.npm': 2, 'gaps.npm': 1, 'components.other': 1, 'gaps.other': 1, 'components.pypi': 1, 'gaps.pypi': 0 });
  });

  it('emits scan_completed (and first_scan_completed) with counts and duration only', async () => {
    const sink = new FakeEventSink();
    const t = createWorkerTelemetry({ sink, clock: fixedClock(NOW) });
    t.scanCompleted({
      tenantId: 't-a', durationMs: 4321.7, first: true, trigger: 'onboarding', findings: 3,
      components: ['pkg:npm/%40acme/secret-lib@1.0.0', 'pkg:pypi/requests@2.0.0'],
      coverageGaps: [{ kind: 'unread-manifest', ecosystem: undefined }],
    });
    await flush();
    expect(sink.events).toEqual([
      { name: 'scan_completed', tenantId: 't-a', at: NOW, props: { 'components.npm': 1, 'gaps.npm': 0, 'components.other': 0, 'gaps.other': 1, 'components.pypi': 1, 'gaps.pypi': 0, components: 2, gaps: 1, ecosystems: 3, durationMs: 4322, trigger: 'onboarding', findings: 3 } },
      { name: 'first_scan_completed', tenantId: 't-a', at: NOW, props: { components: 2, durationMs: 4322 } },
    ]);
    expect(JSON.stringify(sink.events)).not.toMatch(/acme|secret|requests/);
  });

  it('emits scan_failed and fix PR outcomes per ecosystem', async () => {
    const sink = new FakeEventSink();
    const t = createWorkerTelemetry({ sink, clock: fixedClock(NOW) });
    t.scanFailed({ tenantId: 't-a', reason: 'timeout', durationMs: 900_000, ecosystem: 'maven' });
    t.fixPrOpened({ tenantId: 't-a', ecosystem: 'npm' });
    t.fixPrMerged({ tenantId: 't-a', ecosystem: 'npm' });
    t.fixPrFailedCi({ tenantId: 't-a', ecosystem: 'unknown-thing' });
    await flush();
    expect(sink.events.map((e) => [e.name, e.props])).toEqual([
      ['scan_failed', { reason: 'timeout', ecosystem: 'maven', durationMs: 900_000 }],
      ['fix_pr_opened', { ecosystem: 'npm', source: 'worker' }],
      ['fix_pr_merged', { ecosystem: 'npm', source: 'worker' }],
      ['fix_pr_failed_ci', { ecosystem: 'other', source: 'worker' }],
    ]);
  });

  it('never throws into the workflow, whatever the sink does', async () => {
    const logger = new RecordingLogger();
    const t = createWorkerTelemetry({ sink: { record: () => Promise.reject(new Error('db down')) }, clock: fixedClock(NOW), logger });
    expect(() => t.scanCompleted({ tenantId: 't-a', durationMs: 1, components: [] })).not.toThrow();
    const sync = createWorkerTelemetry({ sink: { record: () => { throw new Error('boom'); } }, clock: fixedClock(NOW), logger });
    expect(() => sync.fixPrOpened({ tenantId: 't-a' })).not.toThrow();
    await flush();
    expect(logger.lines.filter((l) => l.msg === 'product event dropped')).toHaveLength(2);
  });

  it('classifies failures by error class, never by message', () => {
    expect(scanFailureReason(Object.assign(new Error('/home/x'), { name: 'TimeoutFailure' }))).toBe('timeout');
    expect(scanFailureReason(Object.assign(new Error('clone of acme/secret failed'), { name: 'GitCloneError' }))).toBe('clone-failed');
    expect(scanFailureReason(new Error('timeout talking to acme'))).toBe('other');
    expect(scanFailureReason(Object.assign(new Error('x'), { code: 'ENOENT' }))).toBe('tool-failed');
  });
});

describe('telemetry retention activity', () => {
  it('prunes with the clock time and logs counts only', async () => {
    const { createTelemetryRetentionActivity } = await import('../../src/telemetry/index.js');
    const seen: string[] = [];
    const logger = new RecordingLogger();
    const run = createTelemetryRetentionActivity({ store: { prune: async (now) => { seen.push(now); return { events: 3, feedback: 1, texts: 2 }; } }, clock: fixedClock(NOW), logger });
    expect(await run()).toEqual({ events: 3, feedback: 1, texts: 2 });
    expect(seen).toEqual([NOW]);
    expect(logger.lines.at(-1)).toMatchObject({ msg: 'product telemetry retention applied', fields: { events: 3, feedback: 1, texts: 2 } });
  });
});
