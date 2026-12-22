import type { HttpClient } from '@cvecatcher/contracts';
import { RecordedHttpClient } from '@cvecatcher/platform-core';

export const SLACK = 'https://slack.com/api';
export const TOKEN = 'xoxb-test-0000000000-secret';

type Recording = ConstructorParameters<typeof RecordedHttpClient>[0][string];

/** RecordedHttpClient keyed by method+url; this wrapper also captures headers and JSON bodies for assertions. */
export class CapturingSlack implements HttpClient {
  readonly inner: RecordedHttpClient;
  readonly calls: { url: string; headers: Record<string, string>; json: Record<string, unknown> }[] = [];
  constructor(recordings: Record<string, Recording> = defaultRecordings()) {
    this.inner = new RecordedHttpClient(recordings);
  }
  async request(req: Parameters<HttpClient['request']>[0]) {
    const body = typeof req.body === 'string' ? req.body : new TextDecoder().decode(req.body ?? new Uint8Array());
    this.calls.push({ url: req.url, headers: req.headers ?? {}, json: JSON.parse(body) as Record<string, unknown> });
    return this.inner.request(req);
  }
  get posts() { return this.calls.filter((c) => c.url.endsWith('/chat.postMessage')); }
  get updates() { return this.calls.filter((c) => c.url.endsWith('/chat.update')); }
}

export function defaultRecordings(): Record<string, Recording> {
  return {
    [`POST ${SLACK}/chat.postMessage`]: { body: { ok: true, channel: 'C0PAYMENTS', ts: '1700000000.000100', message: { type: 'message' } } },
    [`POST ${SLACK}/chat.update`]: { body: { ok: true, channel: 'C0PAYMENTS', ts: '1700000000.000100', text: 'x' } },
  };
}
