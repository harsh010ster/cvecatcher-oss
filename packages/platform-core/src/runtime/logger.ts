import type { LogScrubber, Logger } from '@cvecatcher/contracts';
import { ProductionLogScrubber } from '../governance/scrubber.js';

/** Structured JSON logger. Every line passes through the LogScrubber (WP-03 provides the production scrubber). */
export class JsonLogger implements Logger {
  constructor(
    private readonly base: Record<string, unknown> = {},
    private readonly scrubber: LogScrubber = new ProductionLogScrubber(),
    private readonly write: (line: string) => void = (l) => process.stdout.write(l + '\n'),
  ) {}
  private log(level: string, msg: string, fields?: Record<string, unknown>) {
    this.write(JSON.stringify({ ts: new Date().toISOString(), level, msg, ...this.scrubber.scrub({ ...this.base, ...fields }) }));
  }
  debug(m: string, f?: Record<string, unknown>) { if (process.env.LOG_LEVEL === 'debug') this.log('debug', m, f); }
  info(m: string, f?: Record<string, unknown>) { this.log('info', m, f); }
  warn(m: string, f?: Record<string, unknown>) { this.log('warn', m, f); }
  error(m: string, f?: Record<string, unknown>) { this.log('error', m, f); }
  child(fields: Record<string, unknown>): Logger { return new JsonLogger({ ...this.base, ...fields }, this.scrubber, this.write); }
}
