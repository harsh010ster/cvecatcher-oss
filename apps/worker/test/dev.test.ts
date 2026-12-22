import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { fixedClock, sampleFinding, sampleTeam, tenantContext } from '@cvecatcher/contracts/fakes';
import { FileNotifier } from '../src/dev.js';

describe('FileNotifier (dev)', () => {
  it('writes one JSON line per post and update, with a stable message id', async () => {
    const path = join(mkdtempSync(join(tmpdir(), 'vc-notify-')), 'n.jsonl');
    const n = new FileNotifier(path, fixedClock());
    const ctx = tenantContext('t-acme');
    const finding = sampleFinding();
    const event = { kind: 'affected', finding, aiDerived: false, mentionOnCall: false, actions: [] } as never;
    const ref = await n.notify(ctx, sampleTeam('payments', { channels: { slack: '#pay' } } as never), event);
    await n.update(ctx, ref, event);
    const lines = readFileSync(path, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    expect(lines.map((l) => [l.op, l.team, l.channel, l.messageId])).toEqual([
      ['post', 'payments', '#pay', ref.id],
      ['update', finding.owner.teamId, '#pay', ref.id],
    ]);
    expect(ref.id).toMatch(/^file-[0-9a-f]{16}$/);
  });
});
