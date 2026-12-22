/**
 * Archives whose metadata names what they contain:
 *  - jar/war/ear/aar/hpi: META-INF/maven/<g>/<a>/pom.properties (one per shaded artifact), MANIFEST.MF as fallback,
 *    nested jars (BOOT-INF/lib, WEB-INF/lib, lib/) one level deep, relocated (shaded) packages without metadata as gaps;
 *  - wheel (.whl): <name>.dist-info/METADATA; egg (.egg): EGG-INFO/PKG-INFO;
 *  - NuGet (.nupkg): <id>.nuspec.
 * Pure: bytes in, findings out.
 */
import { purlSegment } from '../vendored/components.js';
import type { BinaryFinding, BinaryIdentification } from './types.js';
import { DEFAULT_ZIP_TOTAL_BYTES, isZip, ZipReader } from './zip.js';

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const basename = (p: string) => p.slice(p.lastIndexOf('/') + 1);

export const JAR_EXT = /\.(jar|war|ear|aar|hpi|jpi|sar|rar)$/i;
export const WHEEL_EXT = /\.whl$/i;
export const EGG_EXT = /\.egg$/i;
export const NUPKG_EXT = /\.nupkg$/i;

/** java .properties (key=value / key: value, # comments, no continuation lines needed for pom.properties). */
export function parseProperties(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith('!')) continue;
    const m = /^([^=:\s]+)\s*[=:]\s*(.*)$/.exec(line);
    if (m) out.set(m[1]!, m[2]!.trim());
  }
  return out;
}

/** MANIFEST.MF main section (72-byte continuation lines joined). */
export function parseManifest(text: string): Map<string, string> {
  const out = new Map<string, string>();
  const lines = text.split(/\r?\n/);
  let last: string | null = null;
  for (const line of lines) {
    if (line === '') break; // end of main section
    if (line.startsWith(' ') && last) { out.set(last, out.get(last)! + line.slice(1)); continue; }
    const i = line.indexOf(':');
    if (i <= 0) continue;
    last = line.slice(0, i).trim();
    out.set(last, line.slice(i + 1).trim());
  }
  return out;
}

const MAVEN_VERSION = /^[0-9A-Za-z][0-9A-Za-z.+_-]*$/;
export function mavenPurl(group: string, artifact: string, version: string): string {
  return `pkg:maven/${purlSegment(group)}/${purlSegment(artifact)}@${purlSegment(version)}`;
}

/** Package prefixes typical of shading/relocation without metadata. */
const SHADED = /^((?:[a-z0-9_]+\/){1,4}?)(shaded|shade|repackaged|relocated|thirdparty|third_party|internal\/shaded)\/((?:[a-z0-9_]+\/){1,3})/;

/** Nested jars read per archive at most (each also draws from the shared inflate budget). */
const MAX_NESTED_JARS = 2000;

export function identifyJar(path: string, bytes: Uint8Array, depth = 0, budget: { remaining: number } = { remaining: DEFAULT_ZIP_TOTAL_BYTES }): BinaryIdentification {
  const findings: BinaryFinding[] = [];
  const gaps: string[] = [];
  let zip: ZipReader;
  try { zip = new ZipReader(bytes, { budget }); } catch (e) {
    return { findings, gaps: [`binary: ${path} is not a readable archive (${e instanceof Error ? e.message : 'error'})`] };
  }
  const poms = zip.entries.filter((e) => /^META-INF\/maven\/[^/]+\/[^/]+\/pom\.properties$/.test(e.name)).sort((a, b) => cmp(a.name, b.name));
  const stem = basename(path).replace(JAR_EXT, '');
  for (const e of poms) {
    const props = parseProperties(zip.readText(e) ?? '');
    const g = props.get('groupId'), a = props.get('artifactId'), v = props.get('version');
    if (!g || !a || !v || !MAVEN_VERSION.test(v) || v.includes('${')) continue;
    const self = stem === `${a}-${v}` || stem === a || stem.startsWith(`${a}-`);
    findings.push({
      ecosystem: 'maven', name: `${g}:${a}`, version: v, purl: mavenPurl(g, a, v), certainty: 'exact',
      how: poms.length > 1 && !self ? 'jar:shaded-pom.properties' : 'jar:pom.properties', inner: e.name, matchable: true,
    });
  }
  if (!findings.length) {
    const mf = zip.find('META-INF/MANIFEST.MF');
    const m = mf ? parseManifest(zip.readText(mf) ?? '') : new Map<string, string>();
    const version = m.get('Implementation-Version') ?? m.get('Bundle-Version');
    const group = m.get('Implementation-Vendor-Id');
    const title = m.get('Implementation-Title') ?? m.get('Bundle-SymbolicName')?.split(';')[0]?.trim();
    const fromName = /^(.+?)-(\d[0-9A-Za-z.+_-]*)$/.exec(stem);
    if (group && fromName && version && MAVEN_VERSION.test(version)) {
      // groupId from Implementation-Vendor-Id, artifactId from the file name: joined by us, and Vendor-Id is often not
      // the groupId (velocity-1.5.jar says "org.apache"). Listed, never version-matched.
      findings.push({ ecosystem: 'maven', name: `${group}:${fromName[1]}`, version, purl: mavenPurl(group, fromName[1]!, version), certainty: 'estimated', how: 'jar:manifest', inner: 'META-INF/MANIFEST.MF', matchable: false });
    } else if (version || fromName) {
      gaps.push(`binary: ${path} (${title ?? fromName?.[1] ?? stem}${version ? ` ${version}` : fromName ? ` ${fromName[2]}` : ''}) has no Maven coordinates (no pom.properties); not matched`);
    }
  }
  // relocated packages without their own pom.properties
  const relocated = new Set<string>();
  for (const e of zip.entries) {
    if (!e.name.endsWith('.class')) continue;
    const m = SHADED.exec(e.name);
    if (m) relocated.add(`${m[1]}${m[2]}/${m[3]}`.replace(/\/$/, '').replace(/\//g, '.'));
  }
  if (relocated.size && poms.length <= 1) {
    const list = [...relocated].sort(cmp);
    gaps.push(`binary: ${path} contains relocated (shaded) packages without metadata: ${list.slice(0, 5).join(', ')}${list.length > 5 ? `, +${list.length - 5}` : ''}`);
  }
  // nested jars (Spring Boot, WAR, uber-zip), one level
  if (depth === 0) {
    let nested = 0;
    for (const e of zip.entries) {
      if (!/^(BOOT-INF\/lib|WEB-INF\/lib|lib|libs)\/[^/]+\.jar$/i.test(e.name)) continue;
      if (++nested > MAX_NESTED_JARS) { gaps.push(`binary: ${path} has more than ${MAX_NESTED_JARS} nested jars; the rest were not read`); break; }
      const inner = zip.read(e);
      if (!inner) { gaps.push(`binary: ${path}!/${e.name} not read (too large or unsupported compression)`); continue; }
      const r = identifyJar(`${path}!/${e.name}`, inner, depth + 1, budget);
      for (const f of r.findings) findings.push({ ...f, inner: `${e.name}!/${f.inner ?? ''}` });
      gaps.push(...r.gaps);
    }
  }
  return { findings, gaps };
}

/** RFC 822 style metadata (wheel METADATA, PKG-INFO): header block only. */
export function parseMetadataHeaders(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    if (line === '') break;
    const m = /^([A-Za-z][A-Za-z0-9-]*):\s*(.*)$/.exec(line);
    if (m && !out.has(m[1]!.toLowerCase())) out.set(m[1]!.toLowerCase(), m[2]!.trim());
  }
  return out;
}

/** PEP 503 normalised name. */
export const pypiName = (n: string) => n.toLowerCase().replace(/[-_.]+/g, '-');

export function pypiFinding(name: string, version: string, how: string, inner?: string): BinaryFinding {
  const n = pypiName(name);
  return { ecosystem: 'pypi', name: n, version, purl: `pkg:pypi/${purlSegment(n)}@${purlSegment(version)}`, certainty: 'exact', how, ...(inner ? { inner } : {}), matchable: true };
}

/** Wheel or egg archive. */
export function identifyPythonArchive(path: string, bytes: Uint8Array): BinaryIdentification {
  let zip: ZipReader;
  try { zip = new ZipReader(bytes); } catch {
    return { findings: [], gaps: [`binary: ${path} is not a readable archive`] };
  }
  const meta = zip.entries.find((e) => /^[^/]+\.dist-info\/METADATA$/.test(e.name)) ?? zip.find('EGG-INFO/PKG-INFO');
  const h = meta ? parseMetadataHeaders(zip.readText(meta) ?? '') : null;
  const name = h?.get('name'), version = h?.get('version');
  if (!meta || !name || !version) return { findings: [], gaps: [`binary: ${path} has no readable Python metadata; not matched`] };
  return { findings: [pypiFinding(name, version, WHEEL_EXT.test(path) ? 'wheel:METADATA' : 'egg:PKG-INFO', meta.name)], gaps: [] };
}

/** <id> and <version> of a .nuspec (first occurrence inside <metadata>). */
export function parseNuspec(xml: string): { id: string; version: string } | null {
  const md = /<metadata[^>]*>([\s\S]*?)<\/metadata>/i.exec(xml)?.[1] ?? xml;
  const id = /<id>\s*([^<\s]+)\s*<\/id>/i.exec(md)?.[1];
  const version = /<version>\s*([^<\s]+)\s*<\/version>/i.exec(md)?.[1];
  return id && version ? { id, version } : null;
}

export function identifyNupkg(path: string, bytes: Uint8Array): BinaryIdentification {
  let zip: ZipReader;
  try { zip = new ZipReader(bytes); } catch {
    return { findings: [], gaps: [`binary: ${path} is not a readable archive`] };
  }
  const spec = zip.entries.find((e) => /^[^/]+\.nuspec$/i.test(e.name));
  const r = spec ? parseNuspec(zip.readText(spec) ?? '') : null;
  if (!spec || !r) return { findings: [], gaps: [`binary: ${path} has no readable .nuspec; not matched`] };
  return {
    findings: [{ ecosystem: 'nuget', name: r.id, version: r.version, purl: `pkg:nuget/${purlSegment(r.id)}@${purlSegment(r.version)}`, certainty: 'exact', how: 'nupkg:nuspec', inner: spec.name, matchable: true }],
    gaps: [],
  };
}


