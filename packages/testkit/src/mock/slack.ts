/**
 * Mock Slack Web API (https://api.slack.com/web). Point a Slack client at `${server.apiUrl}` (it ends in "/api/").
 * Every method is POST /api/<method>, takes JSON or form bodies, and answers HTTP 200 with { ok, ... }.
 */
import { sha256Hex } from '@cvecatcher/contracts';
import { MockHttpServer, type MockRequest, type MockResponse, type RecordedCall } from './http-server.js';

export interface SlackMessage {
  channel: string;
  ts: string;
  text: string;
  blocks?: unknown[];
  threadTs?: string;
  /** Number of chat.update calls applied to this message. */
  edits: number;
}

export interface MockSlackOptions {
  /** If set, requests with another token get invalid_auth. Requests without a token always get not_authed. */
  token?: string;
  teamId?: string;
  /** Slack user groups returned by usergroups.list ({ handle -> id }). */
  userGroups?: Record<string, string>;
}

type Params = Record<string, unknown>;
type SlackHandler = (p: Params, req: MockRequest) => Record<string, unknown>;

export class MockSlackServer extends MockHttpServer {
  /** Current state of every message, keyed `${channelId}:${ts}` (updates edit in place). */
  readonly messages = new Map<string, SlackMessage>();
  private seq = 0;
  private readonly methods = new Map<string, SlackHandler>();

  private constructor(private readonly opts: MockSlackOptions) {
    super('mock-slack');
    this.route('POST', '/api/:method', (req) => this.dispatch(req));
    this.method('auth.test', () => ({ url: 'https://acme-test.slack.com/', team: 'Acme', user: 'cvecatcher', team_id: this.opts.teamId ?? 'T0TESTKIT', user_id: 'U0VULNBOT', bot_id: 'B0VULNBOT', is_enterprise_install: false }));
    this.method('chat.postMessage', (p) => {
      const channel = this.channelId(p['channel']);
      const ts = this.nextTs();
      const msg: SlackMessage = { channel, ts, text: String(p['text'] ?? ''), ...(p['blocks'] ? { blocks: this.blocks(p['blocks']) } : {}), ...(p['thread_ts'] ? { threadTs: String(p['thread_ts']) } : {}), edits: 0 };
      this.messages.set(`${channel}:${ts}`, msg);
      return { channel, ts, message: { type: 'message', subtype: 'bot_message', text: msg.text, ts, bot_id: 'B0VULNBOT', ...(msg.blocks ? { blocks: msg.blocks } : {}) } };
    });
    this.method('chat.update', (p) => {
      const channel = this.channelId(p['channel']);
      const ts = String(p['ts'] ?? '');
      const msg = this.messages.get(`${channel}:${ts}`);
      if (!msg) return { ok: false, error: 'message_not_found' };
      msg.text = String(p['text'] ?? msg.text);
      if (p['blocks']) msg.blocks = this.blocks(p['blocks']);
      msg.edits++;
      return { channel, ts, text: msg.text, message: { text: msg.text, ...(msg.blocks ? { blocks: msg.blocks } : {}) } };
    });
    this.method('chat.postEphemeral', () => ({ message_ts: this.nextTs() }));
    this.method('chat.getPermalink', (p) => {
      const channel = this.channelId(p['channel']);
      return { channel, permalink: `https://acme-test.slack.com/archives/${channel}/p${String(p['message_ts'] ?? '').replace('.', '')}` };
    });
    this.method('conversations.info', (p) => {
      const id = this.channelId(p['channel']);
      return { channel: { id, name: this.channelNames.get(id) ?? id.toLowerCase(), is_channel: true, is_private: false, is_archived: false } };
    });
    this.method('usergroups.list', () => ({
      usergroups: Object.entries(this.opts.userGroups ?? { 'payments-oncall': 'S0PAYONCALL', 'security-oncall': 'S0SECONCALL' })
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([handle, id]) => ({ id, team_id: this.opts.teamId ?? 'T0TESTKIT', handle, name: handle, is_usergroup: true })),
    }));
    this.method('reactions.add', () => ({}));
    this.method('views.open', () => ({ view: { id: `V${this.seqId()}`, type: 'modal' } }));
  }

  /** Starts the server on a random port. */
  static async start(opts: MockSlackOptions = {}): Promise<MockSlackServer> {
    return new MockSlackServer(opts).start();
  }

  /** Base URL for Slack Web API clients, ending in "/api/". */
  get apiUrl(): string {
    return `${this.url}/api/`;
  }

  /** Overrides (or adds) a Slack method. The handler returns the payload; `ok: true` is added unless set. */
  method(name: string, handler: SlackHandler): this {
    this.methods.set(name, handler);
    return this;
  }

  /** Makes the next `times` calls of `method` fail. "ratelimited" also sets HTTP 429 + Retry-After like Slack does. */
  failMethod(method: string, error: string, times = 1): this {
    const response: MockResponse = error === 'ratelimited'
      ? { status: 429, headers: { 'retry-after': '1' }, body: { ok: false, error } }
      : { status: 200, body: { ok: false, error } };
    return this.failNextPath(method, response, times);
  }

  /** Recorded calls of one Slack method, e.g. callsOf('chat.update'). */
  callsOf(method: string): (RecordedCall & { params: Params })[] {
    return this.calls.filter((c) => c.path === `/api/${method}`).map((c) => ({ ...c, params: (c.body ?? {}) as Params }));
  }

  /** Messages posted to a channel (by id or "#name"), in posting order. */
  messagesIn(channel: string): SlackMessage[] {
    const id = this.channelId(channel);
    return [...this.messages.values()].filter((m) => m.channel === id);
  }

  /** Deterministic channel id for a "#name" or "name" (Slack returns ids, not names). Ids pass through. */
  channelId(channel: unknown): string {
    const c = String(channel ?? '');
    if (/^[CDG][A-Z0-9]{8,}$/.test(c)) return c;
    const name = c.replace(/^#/, '');
    const id = `C${sha256Hex(`slack-channel:${name}`).slice(0, 10).toUpperCase()}`;
    this.channelNames.set(id, name);
    return id;
  }

  private readonly channelNames = new Map<string, string>();
  private readonly pending: { method: string; response: MockResponse; remaining: number }[] = [];

  private failNextPath(method: string, response: MockResponse, times: number): this {
    this.pending.push({ method, response, remaining: times });
    return this;
  }

  private seqId(): string {
    return String(++this.seq).padStart(8, '0');
  }

  private nextTs(): string {
    this.seq++;
    return `${1767225600 + this.seq}.${String(this.seq * 100).padStart(6, '0')}`;
  }

  private blocks(v: unknown): unknown[] {
    if (typeof v === 'string') { try { return JSON.parse(v) as unknown[]; } catch { return []; } }
    return Array.isArray(v) ? v : [];
  }

  private dispatch(req: MockRequest): MockResponse {
    const name = req.params['method']!;
    const pending = this.pending.find((p) => p.method === name && p.remaining > 0);
    if (pending) { pending.remaining--; return pending.response; }
    const headers = { 'x-slack-req-id': sha256Hex(`req:${this.calls.length}`).slice(0, 24) };
    if (!req.token) return { headers, body: { ok: false, error: 'not_authed' } };
    if (this.opts.token && req.token !== this.opts.token) return { headers, body: { ok: false, error: 'invalid_auth' } };
    const handler = this.methods.get(name);
    if (!handler) return { headers, body: { ok: false, error: 'unknown_method', req_method: name } };
    const params = { ...req.query, ...((req.body && typeof req.body === 'object' ? req.body : {}) as Params) };
    const out = handler(params, req);
    return { headers, body: { ok: true, ...out } };
  }
}
