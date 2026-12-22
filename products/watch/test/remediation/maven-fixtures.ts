/**
 * WP-65 test fixtures: recorded Maven Central / deps.dev responses and OSV records, served hermetically.
 *
 * Re-recording (network, once; never in CI): `VC_RECORD_MAVEN=1 NODE_USE_ENV_PROXY=1 pnpm --filter @cvecatcher/watch
 * test maven-parent`. Every request the tests make is fetched live and written to `fixtures/maven/<case>.http.json`;
 * every package the advisory store was asked about is looked up on OSV and written to `<case>.osv.json`
 * (converted to the Advisory shape). Without the variable an unrecorded request throws.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Advisory, AdvisoryStore, AffectedRange, HttpClient } from '@cvecatcher/contracts';
import { FetchHttpClient, RecordedHttpClient } from '@cvecatcher/platform-core';

export const RECORD = process.env.VC_RECORD_MAVEN === '1';
const path = (name: string) => fileURLToPath(new URL(`./fixtures/maven/${name}`, import.meta.url));

type Recording = { status?: number; body: string | object };

/** Text fixture (a pom.xml) of a case. */
export const fixtureText = (name: string): string => readFileSync(path(name), 'utf8');

/** Hermetic HttpClient for a case; in record mode, a live client that saves what it saw on `save()`. */
export function caseHttp(caseName: string): HttpClient & { requests: string[]; save(): void } {
  const file = path(`${caseName}.http.json`);
  if (!RECORD) {
    const recorded = JSON.parse(readFileSync(file, 'utf8')) as Record<string, Recording>;
    const inner = new RecordedHttpClient(recorded);
    return Object.assign(inner, { save: () => {} });
  }
  const live = new FetchHttpClient();
  const seen: Record<string, Recording> = existsSync(file) ? (JSON.parse(readFileSync(file, 'utf8')) as Record<string, Recording>) : {};
  const requests: string[] = [];
  return {
    requests,
    async request(req) {
      const key = `${req.method} ${req.url}`;
      requests.push(key);
      const res = await live.request(req);
      const text = new TextDecoder().decode(res.body);
      let body: string | object = text;
      try {
        if (text.trim().startsWith('{')) body = JSON.parse(text) as object;
      } catch {
        // keep text
      }
      seen[key] = { ...(res.status !== 200 ? { status: res.status } : {}), body };
      return res;
    },
    save() {
      const sorted = Object.fromEntries(Object.entries(seen).sort((a, b) => (a[0] < b[0] ? -1 : 1)));
      writeFileSync(file, `${JSON.stringify(sorted, null, 1)}\n`);
    },
  };
}

interface OsvRecord {
  id: string;
  aliases?: string[];
  summary?: string;
  published?: string;
  modified?: string;
  withdrawn?: string;
  affected?: { package?: { ecosystem?: string; name?: string }; ranges?: { type: string; events: Record<string, string>[] }[]; versions?: string[] }[];
}

/** OSV -> Advisory (the fields Watch reads: ids, Maven ranges). */
export function osvToAdvisory(o: OsvRecord): Advisory {
  const affected: AffectedRange[] = (o.affected ?? [])
    .filter((a) => a.package?.ecosystem === 'Maven' && a.package.name)
    .map((a) => ({
      ecosystem: 'maven' as const,
      packageName: a.package!.name!,
      ranges: (a.ranges ?? []).filter((r) => r.type === 'ECOSYSTEM').map((r) => ({ type: 'ECOSYSTEM' as const, events: r.events })),
      ...(a.versions?.length ? { versions: a.versions } : {}),
      origin: o.id,
    })) as AffectedRange[];
  return {
    id: o.id,
    aliases: [...(o.aliases ?? [])].sort(),
    sources: ['osv'],
    summary: o.summary ?? '',
    published: o.published ?? '',
    modified: o.modified ?? '',
    ...(o.withdrawn ? { withdrawn: o.withdrawn } : {}),
    cvss: [],
    affected,
    references: [],
  };
}

/**
 * Advisory store over the recorded OSV records of a case (query = every advisory with a range on the package).
 * In record mode, OSV is queried live per package name and the union is saved on `save()`.
 */
export function caseAdvisories(caseName: string): Pick<AdvisoryStore, 'query'> & { asked: string[]; all(): Advisory[]; ensure(id: string): Promise<void>; save(): Promise<void> } {
  const file = path(`${caseName}.osv.json`);
  const asked: string[] = [];
  let advisories: Advisory[] = existsSync(file) ? (JSON.parse(readFileSync(file, 'utf8')) as Advisory[]) : [];
  const store = {
    asked,
    all: () => advisories,
    /** Record mode: fetches the finding's own advisory by id when the snapshot does not have it yet. */
    async ensure(id: string) {
      if (!RECORD || advisories.some((a) => a.id === id)) return;
      const res = await new FetchHttpClient().request({ method: 'GET', url: `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, timeoutMs: 30_000 });
      advisories = [...advisories, osvToAdvisory(JSON.parse(new TextDecoder().decode(res.body)) as OsvRecord)];
    },
    async query(q: Parameters<AdvisoryStore['query']>[0]) {
      if (!('packageName' in q)) return [];
      asked.push(q.packageName);
      return advisories.filter((a) => a.affected.some((r) => r.packageName === q.packageName && r.ecosystem === q.ecosystem));
    },
    async save() {
      if (!RECORD) return;
      const http = new FetchHttpClient();
      const byId = new Map(advisories.map((a) => [a.id, a]));
      for (const name of [...new Set(asked)].sort()) {
        const res = await http.request({
          method: 'POST', url: 'https://api.osv.dev/v1/query', headers: { 'content-type': 'application/json' },
          body: new TextEncoder().encode(JSON.stringify({ package: { name, ecosystem: 'Maven' } })), timeoutMs: 30_000,
        });
        const body = JSON.parse(new TextDecoder().decode(res.body)) as { vulns?: OsvRecord[] };
        for (const v of body.vulns ?? []) byId.set(v.id, osvToAdvisory(v));
      }
      advisories = [...byId.values()].sort((a, b) => (a.id < b.id ? -1 : 1));
      writeFileSync(file, `${JSON.stringify(advisories, null, 1)}\n`);
    },
  };
  return store;
}
