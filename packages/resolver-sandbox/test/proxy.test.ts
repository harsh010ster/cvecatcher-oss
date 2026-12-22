import { connect, createServer, type AddressInfo, type Server } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { createEgressProxy, decideConnect, isBlockedAddress } from '../src/index.js';

describe('egress policy', () => {
  it.each([
    '169.254.169.254', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '127.0.0.1', '0.0.0.0', '100.64.0.1', '224.0.0.1', '255.255.255.255',
    '198.18.0.1', '::1', '::', 'fe80::1', 'fd00::1', 'fc00::1', 'ff02::1', '::ffff:169.254.169.254', '::ffff:10.0.0.1', '::ffff:a9fe:a9fe', '64:ff9b::a9fe:a9fe',
    '::a9fe:a9fe', 'not-an-ip',
  ])('blocks %s', (ip) => expect(isBlockedAddress(ip)).toBe(true));

  it.each(['151.101.0.223', '199.232.192.209', '2a04:4e42::223', '142.250.74.110'])('allows public %s', (ip) => expect(isBlockedAddress(ip)).toBe(false));

  it('allows CONNECT only to allow-listed registry hosts on 443', () => {
    expect(decideConnect('pypi.org:443')).toEqual({ allow: true, host: 'pypi.org', port: 443 });
    expect(decideConnect('Repo1.Maven.Org.:443')).toEqual({ allow: true, host: 'repo1.maven.org', port: 443 });
    expect(decideConnect('pypi.org:80')).toMatchObject({ allow: false, reason: 'port not 443' });
    expect(decideConnect('example.com:443')).toMatchObject({ allow: false, reason: 'host not allowed' });
    expect(decideConnect('evil.pypi.org:443')).toMatchObject({ allow: false, reason: 'host not allowed' });
    expect(decideConnect('pypi.org.evil.com:443')).toMatchObject({ allow: false, reason: 'host not allowed' });
    expect(decideConnect('169.254.169.254:443')).toMatchObject({ allow: false, reason: 'IP literal' });
    expect(decideConnect('[::1]:443')).toMatchObject({ allow: false });
    expect(decideConnect('pypi.org@evil.com:443')).toMatchObject({ allow: false });
  });
});

describe('egress proxy server (loopback only)', () => {
  const servers: Server[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
  });
  const listen = (s: Server) => new Promise<number>((r) => { servers.push(s); s.listen(0, '127.0.0.1', () => r((s.address() as AddressInfo).port)); });

  /** Sends a raw request to the proxy and returns the first response line, and the echo when tunnelled. */
  async function ask(port: number, request: string, payload = ''): Promise<string> {
    return new Promise((resolve) => {
      const c = connect(port, '127.0.0.1');
      let buf = '';
      c.on('data', (d) => {
        buf += d.toString('latin1');
        if (buf.includes('\r\n\r\n') && payload && buf.startsWith('HTTP/1.1 200') && !buf.includes(payload)) c.write(payload);
        if (!payload || buf.includes(payload) || !buf.startsWith('HTTP/1.1 200')) {
          if (buf.includes('\r\n\r\n')) { c.destroy(); resolve(buf); }
        }
      });
      c.on('close', () => resolve(buf));
      c.write(request);
    });
  }

  it('tunnels an allowed host to the address it checked, and refuses private resolutions, other hosts and plain HTTP', async () => {
    const echo = createServer((s) => s.pipe(s));
    const echoPort = await listen(echo);
    const dialled: string[] = [];
    const logs: Record<string, unknown>[] = [];
    const proxy = createEgressProxy({
      allowedHosts: ['pypi.org', 'internal.example'],
      resolve: async (h) => (h === 'pypi.org' ? ['151.101.0.223'] : ['151.101.0.1', '10.0.0.5']),
      dial: (host) => { dialled.push(host); return connect(echoPort, '127.0.0.1'); },
      log: (l) => logs.push(l),
    });
    const port = await listen(proxy);
    const ok = await ask(port, 'CONNECT pypi.org:443 HTTP/1.1\r\nHost: pypi.org:443\r\n\r\n', 'ping');
    expect(ok).toMatch(/^HTTP\/1\.1 200 Connection Established\r\n\r\nping/);
    expect(dialled).toEqual(['151.101.0.223']);
    expect(await ask(port, 'CONNECT internal.example:443 HTTP/1.1\r\n\r\n')).toMatch(/^HTTP\/1\.1 403/);
    expect(await ask(port, 'CONNECT example.com:443 HTTP/1.1\r\n\r\n')).toMatch(/^HTTP\/1\.1 403/);
    expect(await ask(port, 'GET http://pypi.org/ HTTP/1.1\r\nHost: pypi.org\r\n\r\n')).toMatch(/^HTTP\/1\.1 403/);
    expect(dialled).toEqual(['151.101.0.223']);
    expect(logs.map((l) => `${l.decision}:${l.reason ?? l.host}`)).toEqual(['allow:pypi.org', 'deny:resolves to a blocked address', 'deny:host not allowed', 'deny:plain HTTP']);
  });

  it('chains through an upstream proxy when configured', async () => {
    const seen: string[] = [];
    const upstream = createServer((s) => {
      s.once('data', (d) => { seen.push(d.toString().split('\r\n')[0] ?? ''); s.write('HTTP/1.1 200 OK\r\n\r\n'); s.pipe(s); });
    });
    const upPort = await listen(upstream);
    const proxy = createEgressProxy({ upstream: `http://127.0.0.1:${upPort}`, log: () => undefined, resolve: async () => { throw new Error('no DNS here'); } });
    const port = await listen(proxy);
    expect(await ask(port, 'CONNECT repo1.maven.org:443 HTTP/1.1\r\n\r\n', 'pong')).toMatch(/200 Connection Established\r\n\r\npong/);
    expect(seen).toEqual(['CONNECT repo1.maven.org:443 HTTP/1.1']);
  });
});
