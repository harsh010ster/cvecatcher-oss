import { execFile } from 'node:child_process';
import type { CommandRunner } from '@cvecatcher/contracts';

/**
 * Non-secret process settings a tool needs to work in the deployment's network: egress proxy, CA trust, home
 * (git config), temp dir, locale, JVM options. Everything else (tokens, DATABASE_URL, KMS keys) is never inherited;
 * a tool gets a secret only through `cmd.env`. Dogfood D4: Renovate behind an egress proxy failed with
 * "Initialization error" because HTTPS_PROXY and the CA bundle were dropped.
 */
export const INHERITED_ENV = [
  'PATH', 'HOME', 'TMPDIR', 'LANG', 'LC_ALL', 'TZ',
  'HTTPS_PROXY', 'https_proxy', 'HTTP_PROXY', 'http_proxy', 'NO_PROXY', 'no_proxy', 'GLOBAL_AGENT_HTTPS_PROXY',
  'NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE', 'GIT_SSL_CAINFO',
  'JAVA_TOOL_OPTIONS',
] as const;

export function inheritedEnv(env: NodeJS.ProcessEnv = process.env): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of INHERITED_ENV) {
    const v = env[k];
    if (v !== undefined) out[k] = v;
  }
  if (out.PATH === undefined) out.PATH = '';
  return out;
}

/** Runs CLIs without a shell (no injection). Tool versions are pinned in the worker image (deploy/). */
export class NodeCommandRunner implements CommandRunner {
  async run(cmd: Parameters<CommandRunner['run']>[0]) {
    return new Promise<{ exitCode: number; stdout: string; stderr: string }>((resolve) => {
      const child = execFile(cmd.bin, cmd.args, { cwd: cmd.cwd, env: { ...inheritedEnv(), ...cmd.env }, timeout: cmd.timeoutMs ?? 600_000, maxBuffer: 256 * 1024 * 1024 },
        (err, stdout, stderr) => resolve({ exitCode: err ? (typeof err.code === 'number' ? err.code : 1) : 0, stdout, stderr }));
      if (cmd.stdin !== undefined) { child.stdin?.write(cmd.stdin); child.stdin?.end(); }
    });
  }
}

/** Test double: map "bin arg1 arg2" -> result. */
export class ScriptedCommandRunner implements CommandRunner {
  readonly calls: string[] = [];
  constructor(private readonly script: Record<string, { exitCode?: number; stdout?: string; stderr?: string }>) {}
  async run(cmd: Parameters<CommandRunner['run']>[0]) {
    const key = [cmd.bin, ...cmd.args].join(' ');
    this.calls.push(key);
    const hit = this.script[key] ?? Object.entries(this.script).find(([k]) => k.endsWith('*') && key.startsWith(k.slice(0, -1)))?.[1];
    if (!hit) throw new Error(`ScriptedCommandRunner: unexpected command ${key}`);
    return { exitCode: hit.exitCode ?? 0, stdout: hit.stdout ?? '', stderr: hit.stderr ?? '' };
  }
}
