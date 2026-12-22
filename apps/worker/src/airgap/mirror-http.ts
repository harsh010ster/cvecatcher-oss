import { readFile } from 'node:fs/promises';
import { relative, resolve, sep } from 'node:path';
import type { HttpClient } from '@cvecatcher/contracts';

/** Base URL that MirrorHttpClient serves. `.invalid` can never resolve, so a mis-wired feed fails closed offline. */
export const MIRROR_BASE_URL = 'http://feed-mirror.invalid/';

/**
 * Read-only HttpClient over the air-gap feed bundle (deploy/airgap, format cvecatcher-feeds/v1).
 * `GET http://feed-mirror.invalid/<path>` returns `<root>/<path>`; anything else is a 404 (no network, ever).
 * `rewrite` maps a request path to another bundle path (e.g. EPSS dated files -> epss_scores-current.csv.gz).
 */
export class MirrorHttpClient implements HttpClient {
  readonly requests: string[] = [];
  private readonly root: string;
  constructor(root: string, private readonly rewrite: (path: string) => string = (p) => p) {
    this.root = resolve(root);
  }

  async request(req: Parameters<HttpClient['request']>[0]) {
    const notFound = { status: 404, headers: {}, body: new Uint8Array() };
    if (req.method !== 'GET' || !req.url.startsWith(MIRROR_BASE_URL)) return notFound;
    const path = this.rewrite(decodeURIComponent(new URL(req.url).pathname.replace(/^\/+/, '')));
    const file = resolve(this.root, path);
    const rel = relative(this.root, file);
    if (!rel || rel.startsWith('..') || rel.startsWith(sep)) return notFound; // no traversal out of the bundle
    this.requests.push(path);
    try {
      return { status: 200, headers: {}, body: new Uint8Array(await readFile(file)) };
    } catch {
      return notFound;
    }
  }
}

/** The bundle has one EPSS snapshot; EpssFeed asks for `epss_scores-<date>.csv.gz` when resuming a paged day. */
export function epssMirrorRewrite(path: string): string {
  return /^epss\/epss_scores-\d{4}-\d{2}-\d{2}\.csv\.gz$/.test(path) ? 'epss/epss_scores-current.csv.gz' : path;
}
