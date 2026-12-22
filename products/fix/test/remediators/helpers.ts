import { readFileSync } from 'node:fs';
import type { CommandRunner } from '@cvecatcher/contracts';
import { ScriptedCommandRunner } from '@cvecatcher/platform-core';
import { RENOVATE_VERSION } from '../../src/remediators/renovate-config.js';

export function fixture(name: string): string {
  return readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');
}

type Cmd = Parameters<CommandRunner['run']>[0];

/** ScriptedCommandRunner that also records env/cwd/timeout (the scripted runner only keys on bin+args). */
export class RecordingRunner implements CommandRunner {
  readonly cmds: Cmd[] = [];
  readonly inner: ScriptedCommandRunner;
  constructor(script: ConstructorParameters<typeof ScriptedCommandRunner>[0]) {
    this.inner = new ScriptedCommandRunner(script);
  }
  run(cmd: Cmd) {
    this.cmds.push(cmd);
    return this.inner.run(cmd);
  }
  /** The parsed RENOVATE_CONFIG of the main run. */
  config(): Record<string, unknown> {
    const main = this.cmds.find((c) => c.env?.['RENOVATE_CONFIG']);
    if (!main) throw new Error('no renovate run recorded');
    return JSON.parse(main.env!['RENOVATE_CONFIG']!) as Record<string, unknown>;
  }
}

export const VERSION_OK = { 'renovate --version': { stdout: `${RENOVATE_VERSION}\n` } };
