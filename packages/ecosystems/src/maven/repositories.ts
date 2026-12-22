import type { HttpClient } from '@cvecatcher/contracts';
import { MAVEN_CENTRAL } from './adapter.js';
import type { MavenProjectResolverDeps } from './pom-project.js';
import type { RawPom } from './pom-model.js';
import { publicRepositoryUrl, withRepositoryFallback } from './sbt.js';

/** Google's Maven repository (`google()`, `https://dl.google.com/dl/android/maven2`): AndroidX, Firebase, Play services, AGP. */
const GOOGLE_MAVEN_URL = 'https://maven.google.com';

/**
 * The HttpClient for resolveMavenGraph / resolveMavenTree when the build declares public repositories besides Central:
 * deps.dev's 404s for an artifact's requirements are answered from its POM (withRepositoryFallback), and a Maven
 * Central GET that 404s (BOM POMs, maven-metadata.xml) is retried on each declared repository with the same path.
 * (WP-58 for Gradle; WP-134 shares it with pom.xml builds.)
 */
export function declaredRepositoriesHttp(http: HttpClient, repositories: string[], deps: Pick<MavenProjectResolverDeps, 'depsDevBase' | 'logger' | 'timeoutMs' | 'sleep' | 'mavenRepo'>): HttpClient {
  if (!repositories.length) return http;
  const fallback = withRepositoryFallback({
    http, repositories: [MAVEN_CENTRAL, ...repositories], requirementsOnly: false,
    ...(deps.depsDevBase ? { depsDevBase: deps.depsDevBase } : {}), ...(deps.logger ? { logger: deps.logger } : {}),
    ...(deps.timeoutMs ? { timeoutMs: deps.timeoutMs } : {}), ...(deps.sleep ? { sleep: deps.sleep } : {}),
  });
  const central = (deps.mavenRepo ?? MAVEN_CENTRAL).replace(/\/+$/, '');
  return {
    async request(req) {
      const res = await fallback.http.request(req);
      if (req.method !== 'GET' || res.status !== 404 || !req.url.startsWith(`${central}/`)) return res;
      const path = req.url.slice(central.length);
      for (const r of repositories) {
        const alt = await http.request({ ...req, url: `${r}${path}` });
        if (alt.status === 200) return alt;
      }
      return res;
    },
  };
}

/**
 * Public repositories the pom.xml files of a checkout declare in `<repositories>`, besides Maven Central, in
 * path order (Android/Firebase Maven builds declare Google Maven; Apache projects their snapshots repository).
 * `https://dl.google.com/dl/android/maven2` is Google Maven. A URL that is not a known public repository (internal
 * Nexus, credentials, `${...}`, http) is never contacted: it is listed in `skipped` (repo-relative pom path, host only),
 * so the caller names it as a gap instead of dropping it silently.
 */
export function pomRepositories(raws: ReadonlyMap<string, RawPom>): { repositories: string[]; skipped: { relPath: string; host: string }[] } {
  const repositories: string[] = [];
  const skipped: { relPath: string; host: string }[] = [];
  const central = MAVEN_CENTRAL.replace(/\/+$/, '');
  for (const [relPath, raw] of [...raws].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))) {
    for (const url of raw.repositories ?? []) {
      const pub = publicRepositoryUrl(url);
      if (!pub) {
        // Only the host is named (a URL can carry credentials or internal paths); `${...}` and unparsable URLs: "unknown".
        let host = 'unknown host';
        try { if (!url.includes('${')) host = new URL(url).hostname || host; } catch { /* keep "unknown host" */ }
        skipped.push({ relPath, host });
        continue;
      }
      const norm = pub === 'https://dl.google.com/dl/android/maven2' ? GOOGLE_MAVEN_URL : pub;
      if (norm === central || norm === 'https://repo.maven.apache.org/maven2' || repositories.includes(norm)) continue;
      repositories.push(norm);
    }
  }
  return { repositories, skipped };
}
