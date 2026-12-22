import { describe, expect, it } from 'vitest';
import type { Advisory, AdvisoryStore, Asset } from '@cvecatcher/contracts';
import { candidateAdvisoryQueries, collectCandidateAdvisories } from '../src/index.js';

const asset = (over: Partial<Asset>): Asset => ({ id: 'x', tenantId: 't', kind: 'package', name: 'x', version: '1', location: { targetId: 'tg', direct: true }, ...over });

describe('shared candidate lookup (Wave 6 B: one for CLI and worker)', () => {
  it('asks for the OS source package too, but never for kernel headers', () => {
    const libssl = asset({ ecosystem: 'deb', name: 'libssl3', purl: 'pkg:deb/debian/libssl3@3.0.13-1?upstream=openssl%403.0.13-1&distro=debian-12' });
    expect(candidateAdvisoryQueries(libssl)).toEqual([{ ecosystem: 'deb', packageName: 'libssl3' }, { ecosystem: 'deb', packageName: 'openssl' }]);
    const headers = asset({ ecosystem: 'deb', name: 'linux-libc-dev', purl: 'pkg:deb/debian/linux-libc-dev@6.1.1?upstream=linux&distro=debian-12' });
    expect(candidateAdvisoryQueries(headers)).toEqual([{ ecosystem: 'deb', packageName: 'linux-libc-dev' }]);
    const vendored = asset({ cpe: 'cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*' });
    expect(candidateAdvisoryQueries(vendored)).toEqual([{ cpeVendor: 'openssl', cpeProduct: 'openssl' }]);
  });

  it('dedupes queries, honours skip, and returns advisories sorted by id', async () => {
    const asked: string[] = [];
    const store: Pick<AdvisoryStore, 'query'> = {
      async query(q) {
        asked.push(JSON.stringify(q));
        return 'packageName' in q && q.packageName === 'lodash' ? [{ id: 'B' } as Advisory, { id: 'A' } as Advisory] : [];
      },
    };
    const comps = [asset({ ecosystem: 'npm', name: 'lodash' }), asset({ ecosystem: 'npm', name: 'lodash' }), asset({ ecosystem: 'npm', name: 'left-pad' })];
    const out = await collectCandidateAdvisories(store, comps, { skip: (q) => 'packageName' in q && q.packageName === 'left-pad' });
    expect(out.map((a) => a.id)).toEqual(['A', 'B']);
    expect(asked).toEqual([JSON.stringify({ ecosystem: 'npm', packageName: 'lodash' })]);
  });
});
