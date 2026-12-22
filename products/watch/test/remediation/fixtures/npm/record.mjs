// Records the trimmed npm packuments used by the WP-64 tests (run by hand, needs network; never in CI):
//   node test/remediation/fixtures/npm/record.mjs
// Kept per version: dependencies, optionalDependencies, peerDependencies, peerDependenciesMeta (optional flags) and
// `deprecated` (as true). Versions below `full` keep only their key (version lists stay complete). No other data.
import { writeFileSync } from 'node:fs';

const PACKAGES = { vitest: '2.0.0', vite: '5.0.0', '@vitest/mocker': '2.0.0', 'vite-node': '2.0.0', tinypool: '1.0.0' };
const major = (v) => Number(/^(\d+)/.exec(v)?.[1] ?? 0);
const cmp = (a, b) => a.localeCompare(b, 'en', { numeric: true });
const out = {};
for (const [name, full] of Object.entries(PACKAGES)) {
  const url = `https://registry.npmjs.org/${name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name)}`;
  const res = await fetch(url, { headers: { accept: 'application/json' } });
  if (!res.ok) throw new Error(`${name}: HTTP ${res.status}`);
  const doc = await res.json();
  const versions = {};
  for (const v of Object.keys(doc.versions).sort(cmp)) {
    const m = doc.versions[v];
    if (cmp(v, full) < 0 && major(v) < major(full)) { versions[v] = {}; continue; }
    const e = {};
    for (const k of ['dependencies', 'optionalDependencies', 'peerDependencies']) if (m[k] && Object.keys(m[k]).length) e[k] = m[k];
    if (m.peerDependenciesMeta) e.peerDependenciesMeta = Object.fromEntries(Object.entries(m.peerDependenciesMeta).map(([p, x]) => [p, { optional: !!x?.optional }]));
    if (m.deprecated) e.deprecated = true;
    versions[v] = e;
  }
  out[name] = { name, versions };
}
const file = new URL('./pr51-packuments.json', import.meta.url);
writeFileSync(file, `${JSON.stringify({ recordedAt: new Date().toISOString().slice(0, 10), source: 'https://registry.npmjs.org', packuments: out })}\n`);
console.log('wrote', file.pathname);
