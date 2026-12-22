import type { CommandRunner } from '@cvecatcher/contracts';

/** One finding from `gitleaks ... --report-format json`. Only the fields we use. */
export interface GitleaksFinding {
  RuleID?: string;
  Secret?: string;
  Match?: string;
  StartLine?: number;
}

export type GitleaksScan = { ok: true; secrets: string[] } | { ok: false; reason: string };

export const GITLEAKS_SCAN_ARGS = ['stdin', '--report-format', 'json', '--report-path', '-', '--exit-code', '0', '--no-banner', '--log-level', 'error'] as const;

/**
 * Thin wrapper over the gitleaks CLI through a CommandRunner (no shell; content goes via stdin, never argv).
 * `available()` probes `gitleaks version` once and caches the answer.
 */
export class Gitleaks {
  private availability: Promise<boolean> | null = null;

  constructor(
    private readonly runner: CommandRunner,
    private readonly opts: { bin?: string; timeoutMs?: number } = {},
  ) {}

  private get bin(): string {
    return this.opts.bin ?? 'gitleaks';
  }

  available(): Promise<boolean> {
    this.availability ??= this.runner
      .run({ bin: this.bin, args: ['version'], timeoutMs: 10_000 })
      .then((r) => r.exitCode === 0)
      .catch(() => false);
    return this.availability;
  }

  /** Returns the distinct secret strings gitleaks found, longest first. Never logs or echoes them. */
  async scan(content: string): Promise<GitleaksScan> {
    let res: { exitCode: number; stdout: string; stderr: string };
    try {
      res = await this.runner.run({ bin: this.bin, args: [...GITLEAKS_SCAN_ARGS], stdin: content, timeoutMs: this.opts.timeoutMs ?? 60_000 });
    } catch {
      return { ok: false, reason: 'gitleaks failed to run' };
    }
    if (res.exitCode !== 0) return { ok: false, reason: `gitleaks exited with code ${res.exitCode}` };
    const raw = res.stdout.trim();
    if (raw === '') return { ok: true, secrets: [] };
    let findings: unknown;
    try {
      findings = JSON.parse(raw);
    } catch {
      return { ok: false, reason: 'gitleaks report is not valid JSON' };
    }
    if (findings === null) return { ok: true, secrets: [] };
    if (!Array.isArray(findings)) return { ok: false, reason: 'gitleaks report is not an array' };
    const secrets = new Set<string>();
    for (const f of findings as GitleaksFinding[]) {
      const s = (f?.Secret || f?.Match || '').trim();
      if (!s) return { ok: false, reason: 'gitleaks finding without Secret/Match' };
      secrets.add(s);
    }
    return { ok: true, secrets: [...secrets].sort((a, b) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0)) };
  }
}
