/**
 * Builds one golden image case. Run by hand, with network, never in CI:
 *
 *   cd apps/cli && npx tsx test/golden-images/build.mts <name> <image-ref@sha256:...> <osv-mirror-dir> [syft-bin]
 *   GOLDEN_UPDATE=1 npx vitest run test/golden-images.test.ts -t <name>
 *
 * 1. Runs the pinned syft (SYFT_VERSION; refuses another version) on the image, by digest, with exactly the arguments
 *    SyftImageSource uses, and records its output as syft.json, trimmed to what the converter reads (artifacts without
 *    file listings or package metadata other than epoch / Go main module / pom presence; dependency-of relationships;
 *    source identity and digests, distro, descriptor name/version). IMAGE records the reference and the syft version.
 * 2. Converts it with the real syftJsonToSbom and asks the advisory plane which OSV dumps and package names the scan
 *    needs (osvDumpsForAssets, osPackageNames: binary AND source package), then osv_subset.py writes osv/<dump>.zip
 *    with the records naming those packages for the image's release (Debian:12, Alpine:v3.18, Rocky Linux:9, npm ...).
 */
import { mkdir, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { ECOSYSTEM_INFO, osvNameOf, type Ecosystem } from '@cvecatcher/contracts';
import { osPackageNames, osvDumpsForAssets } from '@cvecatcher/advisory-plane';
import { SYFT_VERSION, syftImageArgs, syftJsonToSbom, parseSyftJson, type SyftJson } from '@cvecatcher/inventory';

const [name, ref, mirror, syftBin = 'syft'] = process.argv.slice(2);
if (!name || !ref || !mirror) throw new Error('usage: build.mts <name> <image-ref@sha256:...> <osv-mirror-dir> [syft-bin]');
if (!/@sha256:[0-9a-f]{64}$/.test(ref)) throw new Error('pin the image by digest: <ref>@sha256:<64 hex>');
const here = new URL('./', import.meta.url).pathname;
const caseDir = join(here, name);
await mkdir(caseDir, { recursive: true });

const version = /Version:\s+(\S+)/.exec(execFileSync(syftBin, ['version'], { encoding: 'utf8' }))?.[1];
if (version !== SYFT_VERSION) throw new Error(`syft ${version} found; the golden cases are recorded with the pinned ${SYFT_VERSION}`);
const raw = execFileSync(syftBin, syftImageArgs(ref), { encoding: 'utf8', maxBuffer: 1 << 30, env: { ...process.env, SYFT_CHECK_FOR_APP_UPDATE: 'false' } });
const doc = parseSyftJson(raw);

const KEEP_METADATA = ['epoch', 'mainModule'];
function pick<T extends object, K extends keyof T>(o: T, keys: K[]): Pick<T, K> {
  return Object.fromEntries(keys.filter((k) => o[k] !== undefined).map((k) => [k, o[k]])) as Pick<T, K>;
}
const trimmed: SyftJson = {
  artifacts: (doc.artifacts ?? []).map((a) => {
    const md = a.metadata ?? {};
    const keep: Record<string, unknown> = {};
    for (const k of KEEP_METADATA) if (md[k] !== undefined && md[k] !== null && md[k] !== '') keep[k] = md[k];
    if (md['pomProperties']) keep['pomProperties'] = true;
    if (md['pomProject']) keep['pomProject'] = true;
    const path = a.locations?.find((l) => l?.path)?.path;
    const cpe = (a.cpes ?? []).map((c) => (typeof c === 'string' ? c : c?.cpe)).find((c) => c?.startsWith('cpe:2.3:'));
    return {
      ...(a.id ? { id: a.id } : {}), ...(a.name ? { name: a.name } : {}), ...(a.version ? { version: a.version } : {}), ...(a.type ? { type: a.type } : {}),
      ...(a.foundBy ? { foundBy: a.foundBy } : {}), ...(path ? { locations: [{ path }] } : {}), ...(a.language ? { language: a.language } : {}),
      ...(a.purl ? { purl: a.purl } : {}), ...(cpe ? { cpes: [cpe] } : {}), ...(Object.keys(keep).length ? { metadata: keep } : {}),
    };
  }),
  artifactRelationships: (doc.artifactRelationships ?? []).filter((r) => r?.type === 'dependency-of'),
  // Only what the converter reads: never syft's configuration (local cache paths) or the image's base64 manifest/config.
  ...(doc.source ? { source: { ...pick(doc.source, ['type', 'name', 'version']), ...(doc.source.metadata ? { metadata: pick(doc.source.metadata, ['userInput', 'imageID', 'manifestDigest', 'repoDigests', 'tags', 'architecture', 'os']) } : {}) } } : {}),
  ...(doc.distro ? { distro: doc.distro } : {}),
  ...(doc.descriptor ? { descriptor: pick(doc.descriptor, ['name', 'version']) } : {}),
};
await writeFile(join(caseDir, 'syft.json'), `${JSON.stringify(trimmed, null, 1)}\n`);
await writeFile(join(caseDir, 'IMAGE'), `${ref} syft ${SYFT_VERSION}\n`);

// What the scan will import: per dump, the OSV ecosystem strings of the releases in use and the package names.
const sbom = syftJsonToSbom(trimmed, { tenantId: 'local', targetId: 'local-target', generatedAt: '2026-11-28T12:00:00.000Z', imageRef: ref });
const plan = osvDumpsForAssets(sbom.components);
const OSV_RELEASE: Record<string, (v: string) => string> = { Debian: (v) => `Debian:${v}`, Alpine: (v) => `Alpine:v${v}`, 'Rocky Linux': (v) => `Rocky Linux:${v}`, Ubuntu: (v) => `Ubuntu:${v}`, AlmaLinux: (v) => `AlmaLinux:${v}` };
const DUMP_OF: Record<string, string> = { debian: 'Debian', alpine: 'Alpine', rocky: 'Rocky Linux', ubuntu: 'Ubuntu', almalinux: 'AlmaLinux' };
const wanted: Record<string, { releases: string[] | null; names: string[] }> = {};
for (const c of sbom.components) {
  if (!c.ecosystem) continue;
  const os = c.ecosystem === 'deb' || c.ecosystem === 'apk' || c.ecosystem === 'rpm';
  if (os) {
    const dump = c.distro ? DUMP_OF[c.distro.name] : undefined;
    if (!dump || !plan.dumps.includes(dump)) continue;
    const w = (wanted[dump] ??= { releases: [], names: [] });
    const rel = OSV_RELEASE[dump]!(plan.distros.find((d) => d.name === c.distro!.name)!.version);
    if (!w.releases!.includes(rel)) w.releases!.push(rel);
    for (const n of osPackageNames(c)) if (!w.names.includes(n)) w.names.push(n);
  } else if (ECOSYSTEM_INFO[c.ecosystem as Ecosystem].osvBackfillDefault) {
    const dump = osvNameOf(c.ecosystem as Ecosystem)!;
    const w = (wanted[dump] ??= { releases: null, names: [] });
    if (!w.names.includes(c.name)) w.names.push(c.name);
  }
}
const wantedPath = join(caseDir, '.wanted.json');
await writeFile(wantedPath, JSON.stringify(wanted));
execFileSync('python3', ['-I', join(here, 'osv_subset.py'), caseDir, mirror, wantedPath], { stdio: 'inherit' });
await rm(wantedPath);
console.log(`${name}: ${sbom.components.length} components, digest ${sbom.sourceRevision}, dumps ${Object.keys(wanted).sort().join(', ')}`);
