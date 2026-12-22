/**
 * The resolver sandbox's egress proxy. The sandbox sits on an --internal Docker network with no route out; this
 * proxy (attached to that network and to an egress network) is its only way to the internet.
 *
 * Policy: HTTPS CONNECT to port 443 of an exact allow-listed public registry host. Everything else is 403: plain HTTP,
 * other ports, IP literals, other hosts. The proxy resolves the name itself and refuses when ANY address is
 * loopback/private/link-local (cloud metadata 169.254.169.254)/CGNAT/multicast/reserved/ULA/mapped, then connects to the
 * address it checked (no second lookup, so no DNS rebinding between check and connect).
 *
 * Self-contained on purpose (node: imports only, erasable TypeScript): the proxy image runs this file directly with
 * `node --experimental-strip-types` (deploy/resolver-sandbox/proxy.Dockerfile).
 */
import { lookup } from 'node:dns/promises';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import { BlockList, connect, isIP, type Socket } from 'node:net';
import { pathToFileURL } from 'node:url';

/** Public registries the pinned resolvers need (PyPI, Maven Central, Google Maven, Gradle plugin portal). */
export const DEFAULT_ALLOWED_HOSTS: readonly string[] = [
  'pypi.org',
  'files.pythonhosted.org',
  'repo1.maven.org',
  'repo.maven.apache.org',
  'maven.google.com',
  'dl.google.com',
  'plugins.gradle.org',
  'plugins-artifacts.gradle.org',
];

const BLOCKED = new BlockList();
for (const [net, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12],
  ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
] as const) BLOCKED.addSubnet(net, prefix, 'ipv4');
for (const [net, prefix] of [
  ['::', 128], ['::1', 128], ['::', 96], ['64:ff9b::', 96], ['64:ff9b:1::', 48], ['100::', 64], ['2001::', 23], ['2001:db8::', 32],
  ['2002::', 16], ['fc00::', 7], ['fe80::', 10], ['fec0::', 10], ['ff00::', 8],
] as const) BLOCKED.addSubnet(net, prefix, 'ipv6');

/** True for any address the sandbox must never reach (including IPv4-mapped IPv6 forms of those). */
export function isBlockedAddress(ip: string): boolean {
  const v = isIP(ip);
  if (v === 4) return BLOCKED.check(ip, 'ipv4');
  if (v !== 6) return true;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
  if (mapped) return isBlockedAddress(mapped[1] ?? '');
  if (/^::ffff:/i.test(ip)) return true; // hex-form mapped addresses: refuse rather than decode
  return BLOCKED.check(ip, 'ipv6');
}

export type ConnectDecision = { allow: true; host: string; port: number } | { allow: false; reason: string };

/** Decision for a CONNECT target ("host:port"), before DNS. */
export function decideConnect(target: string, allowed: readonly string[] = DEFAULT_ALLOWED_HOSTS): ConnectDecision {
  const m = /^([A-Za-z0-9.-]{1,253}):(\d{1,5})$/.exec(target);
  if (!m) return { allow: false, reason: 'malformed target' };
  const host = (m[1] ?? '').toLowerCase().replace(/\.$/, '');
  const port = Number(m[2]);
  if (isIP(host)) return { allow: false, reason: 'IP literal' };
  if (port !== 443) return { allow: false, reason: 'port not 443' };
  if (!allowed.includes(host)) return { allow: false, reason: 'host not allowed' };
  return { allow: true, host, port };
}

export interface EgressProxyOptions {
  allowedHosts?: readonly string[];
  /** Optional upstream HTTP proxy ("http://host:port") for networks that only allow egress through one (development). */
  upstream?: string;
  /** Resolver; tests inject one. */
  resolve?: (host: string) => Promise<string[]>;
  /** Connect; tests inject one. */
  dial?: (host: string, port: number) => Socket;
  idleTimeoutMs?: number;
  maxConnections?: number;
  log?: (line: Record<string, unknown>) => void;
}

const defaultResolve = async (host: string) => (await lookup(host, { all: true, verbatim: true })).map((a) => a.address);

function deny(socket: Socket, status: number, text: string) {
  socket.end(`HTTP/1.1 ${status} ${text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
}

/** The proxy server (not listening yet). */
export function createEgressProxy(o: EgressProxyOptions = {}): Server {
  const allowed = o.allowedHosts ?? DEFAULT_ALLOWED_HOSTS;
  const resolve = o.resolve ?? defaultResolve;
  const dial = o.dial ?? ((host: string, port: number) => connect({ host, port }));
  const log = o.log ?? ((l: Record<string, unknown>) => process.stdout.write(`${JSON.stringify(l)}\n`));
  const idle = o.idleTimeoutMs ?? 120_000;
  const upstream = o.upstream ? new URL(o.upstream) : null;
  let open = 0;

  const server = createServer((req, res) => {
    log({ decision: 'deny', reason: 'plain HTTP', method: req.method });
    res.writeHead(403, { Connection: 'close' }).end();
  });
  server.on('connect', (req: IncomingMessage, client: Socket, head: Buffer) => {
    client.on('error', () => undefined);
    const target = req.url ?? '';
    const d = decideConnect(target, allowed);
    if (!d.allow) {
      log({ decision: 'deny', reason: d.reason, target: target.slice(0, 260) });
      return deny(client, 403, 'Forbidden');
    }
    if (open >= (o.maxConnections ?? 128)) {
      log({ decision: 'deny', reason: 'too many connections', host: d.host });
      return deny(client, 503, 'Busy');
    }
    open++;
    client.once('close', () => open--);
    client.setTimeout(idle, () => client.destroy());
    void (async () => {
      let upstreamSocket: Socket;
      if (upstream) {
        upstreamSocket = dial(upstream.hostname, Number(upstream.port || 80));
        await new Promise<void>((ok, bad) => {
          upstreamSocket.once('connect', ok).once('error', bad);
        });
        upstreamSocket.write(`CONNECT ${d.host}:${d.port} HTTP/1.1\r\nHost: ${d.host}:${d.port}\r\n\r\n`);
        const reply = await readHead(upstreamSocket);
        if (!/^HTTP\/1\.[01] 200/.test(reply)) throw new Error('upstream refused');
      } else {
        const addrs = await resolve(d.host);
        if (addrs.length === 0 || addrs.some(isBlockedAddress)) {
          log({ decision: 'deny', reason: 'resolves to a blocked address', host: d.host });
          return deny(client, 403, 'Forbidden');
        }
        upstreamSocket = dial(addrs[0] ?? '', d.port);
        await new Promise<void>((ok, bad) => {
          upstreamSocket.once('connect', ok).once('error', bad);
        });
      }
      upstreamSocket.setTimeout(idle, () => upstreamSocket.destroy());
      upstreamSocket.on('error', () => client.destroy());
      client.on('close', () => upstreamSocket.destroy());
      upstreamSocket.on('close', () => client.destroy());
      log({ decision: 'allow', host: d.host });
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstreamSocket.write(head);
      upstreamSocket.pipe(client);
      client.pipe(upstreamSocket);
    })().catch(() => {
      log({ decision: 'error', host: d.host });
      if (!client.destroyed) deny(client, 502, 'Bad Gateway');
    });
  });
  return server;
}

/** Reads an HTTP response head (up to the blank line) from a socket; leaves the rest unread. */
function readHead(s: Socket): Promise<string> {
  return new Promise((ok, bad) => {
    let buf = Buffer.alloc(0);
    const onData = (b: Buffer) => {
      buf = Buffer.concat([buf, b]);
      const end = buf.indexOf('\r\n\r\n');
      if (end >= 0) {
        s.off('data', onData);
        const rest = buf.subarray(end + 4);
        if (rest.length) s.unshift(rest);
        ok(buf.subarray(0, end).toString('latin1'));
      } else if (buf.length > 16 * 1024) bad(new Error('upstream head too large'));
    };
    s.on('data', onData);
    s.once('error', bad);
  });
}

// `node --experimental-strip-types proxy.ts`: listen on $PORT (default 3128).
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const extra = (process.env.CVC_EXTRA_ALLOWED_HOSTS ?? '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean);
  const upstream = process.env.CVC_UPSTREAM_PROXY;
  const server = createEgressProxy({ allowedHosts: [...DEFAULT_ALLOWED_HOSTS, ...extra], ...(upstream ? { upstream } : {}) });
  server.listen(Number(process.env.PORT ?? 3128), '0.0.0.0');
}
